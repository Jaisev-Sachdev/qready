// Package sshprobe implements `qready ssh host[:port]`: which key-exchange
// methods an SSH server offers, read from the first steps of an ordinary
// client connection.
//
// One TCP connection per host: send our identification string, read the
// server's, read the server's SSH_MSG_KEXINIT (sent in the clear before any
// key exchange, RFC 4253 §7.1), then close. No key exchange is performed, no
// authentication is attempted and nothing else is sent: no port scans, no
// retries, no malformed messages.
package sshprobe

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Jaisev-Sachdev/qready/internal/model"
)

// Options control a probe.
type Options struct {
	Timeout time.Duration                                                     // whole probe; 0 = 10s
	Dial    func(ctx context.Context, network, addr string) (net.Conn, error) // nil = net.Dialer
}

const (
	defaultTimeout = 10 * time.Second
	clientIdent    = "SSH-2.0-qready_probe"
	// RFC 4253 §4.2: the identification line is at most 255 bytes including
	// CR LF, and other lines may come before it.
	maxLine     = 255
	maxPreLines = 32
	// RFC 4253 §6.1: every implementation handles packets of 35000 bytes.
	maxPacket = 35000
	// SSH_MSG_IGNORE / DEBUG packets tolerated before KEXINIT.
	maxSkip    = 8
	msgKexInit = 20
	maxNameLen = 64 // RFC 4251 §6: algorithm names are at most 64 characters
	maxNames   = 128
)

// pqKEX are the post-quantum hybrid key-exchange methods qready recognises
// (all hybrids with a classical curve):
//   - mlkem768x25519-sha256: OpenSSH 9.9+, the default from 10.0
//   - sntrup761x25519-sha512 (@openssh.com before 9.9): the default from 9.0
//   - mlkem768nistp256-sha256, mlkem1024nistp384-sha384: the IETF draft
//     hybrids with NIST curves
//
// Any other method whose name contains "mlkem" or "sntrup" is also counted.
var pqKEX = map[string]bool{
	"mlkem768x25519-sha256":              true,
	"sntrup761x25519-sha512":             true,
	"sntrup761x25519-sha512@openssh.com": true,
	"mlkem768nistp256-sha256":            true,
	"mlkem1024nistp384-sha384":           true,
}

// IsPQ reports whether an SSH key-exchange method name is post-quantum.
func IsPQ(name string) bool {
	return pqKEX[name] || strings.Contains(name, "mlkem") || strings.Contains(name, "sntrup")
}

// parseTarget splits host[:port] (IPv6 literals bracketed or bare) and
// defaults the port to 22.
func parseTarget(target string) (host, port string, err error) {
	t := strings.TrimSpace(target)
	t = strings.TrimPrefix(t, "ssh://")
	t = strings.TrimSuffix(t, "/")
	if i := strings.LastIndex(t, "@"); i >= 0 {
		t = t[i+1:] // user@host: the user is never used
	}
	if t == "" {
		return "", "", errors.New("empty target")
	}
	if h, p, e := net.SplitHostPort(t); e == nil {
		host, port = h, p
	} else if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
		host, port = t[1:len(t)-1], "22"
	} else if strings.Count(t, ":") > 1 {
		host, port = t, "22" // bare IPv6 literal
	} else if !strings.Contains(t, ":") {
		host, port = t, "22"
	} else {
		return "", "", fmt.Errorf("invalid target %q: %v", target, e)
	}
	if host == "" {
		return "", "", fmt.Errorf("invalid target %q: empty host", target)
	}
	n, perr := strconv.Atoi(port)
	if perr != nil || n < 1 || n > 65535 {
		return "", "", fmt.Errorf("invalid target %q: bad port %q", target, port)
	}
	return host, port, nil
}

// readIdent reads lines until the server's "SSH-" identification line.
func readIdent(r *bufio.Reader) (string, error) {
	for i := 0; i <= maxPreLines; i++ {
		line, err := readLine(r)
		if err != nil {
			return "", err
		}
		if !strings.HasPrefix(line, "SSH-") {
			continue
		}
		if strings.HasPrefix(line, "SSH-2.0-") || strings.HasPrefix(line, "SSH-1.99-") {
			return line, nil
		}
		return line, fmt.Errorf("server speaks only %s", printable(strings.SplitN(line, "-", 3)[:2]...))
	}
	return "", fmt.Errorf("no SSH identification line in the first %d lines", maxPreLines+1)
}

func readLine(r *bufio.Reader) (string, error) {
	var b []byte
	for {
		c, err := r.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return "", errors.New("connection closed before an SSH identification line")
			}
			return "", err
		}
		if c == '\n' {
			return strings.TrimSuffix(string(b), "\r"), nil
		}
		b = append(b, c)
		if len(b) > maxLine {
			return "", errors.New("line longer than 255 bytes: not an SSH server")
		}
	}
}

// readPacket reads one unencrypted binary packet and returns its payload.
func readPacket(r io.Reader) ([]byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, fmt.Errorf("reading packet: %w", err)
	}
	n := binary.BigEndian.Uint32(hdr[:4])
	pad := uint32(hdr[4])
	if n < 6 || n > maxPacket {
		return nil, fmt.Errorf("bad packet length %d", n)
	}
	if pad < 4 || pad+1 >= n {
		return nil, fmt.Errorf("bad padding length %d for packet length %d", pad, n)
	}
	body := make([]byte, n-1)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, fmt.Errorf("reading packet: %w", err)
	}
	return body[:n-1-pad], nil
}

// kexInit holds the parts of SSH_MSG_KEXINIT the probe reports.
type kexInit struct {
	kex, hostKeys []string
	dropped       int // names that were not valid algorithm names
}

// parseKexInit parses an SSH_MSG_KEXINIT payload (RFC 4253 §7.1).
func parseKexInit(p []byte) (kexInit, error) {
	var k kexInit
	if len(p) < 17 || p[0] != msgKexInit {
		return k, errors.New("not a KEXINIT message")
	}
	p = p[17:] // type + 16-byte cookie
	for i := 0; i < 10; i++ {
		names, rest, dropped, err := nameList(p)
		if err != nil {
			return k, fmt.Errorf("KEXINIT name-list %d: %w", i+1, err)
		}
		switch i {
		case 0:
			k.kex = names
			k.dropped += dropped
		case 1:
			k.hostKeys = names
			k.dropped += dropped
		}
		p = rest
	}
	return k, nil
}

func nameList(p []byte) (names []string, rest []byte, dropped int, err error) {
	if len(p) < 4 {
		return nil, nil, 0, errors.New("truncated")
	}
	n := binary.BigEndian.Uint32(p)
	if uint64(n) > uint64(len(p)-4) {
		return nil, nil, 0, errors.New("length past the end of the message")
	}
	s, rest := p[4:4+n], p[4+n:]
	if len(s) == 0 {
		return nil, rest, 0, nil
	}
	for _, name := range strings.Split(string(s), ",") {
		if !validName(name) || len(names) >= maxNames {
			dropped++
			continue
		}
		names = append(names, name)
	}
	return names, rest, dropped, nil
}

func validName(s string) bool {
	if s == "" || len(s) > maxNameLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] > '~' {
			return false
		}
	}
	return true
}

// printable joins s with "-" keeping printable ASCII only (server text is
// untrusted and ends up in terminals and reports).
func printable(s ...string) string {
	var b strings.Builder
	for i, x := range s {
		if i > 0 {
			b.WriteByte('-')
		}
		for j := 0; j < len(x) && b.Len() < maxLine; j++ {
			if x[j] >= ' ' && x[j] <= '~' {
				b.WriteByte(x[j])
			}
		}
	}
	return b.String()
}

var reOpenSSH = regexp.MustCompile(`^OpenSSH_(\d+)\.(\d+)(p\d+)?`)

// software extracts the server software from an identification line
// ("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5" -> "OpenSSH 9.6p1") and, for
// OpenSSH, the post-quantum method its default server configuration offers.
func software(ident string) (sw, defaultPQ string) {
	rest := ident[strings.Index(ident, "-")+1:]
	rest = rest[strings.Index(rest, "-")+1:]
	if i := strings.IndexByte(rest, ' '); i >= 0 {
		rest = rest[:i]
	}
	m := reOpenSSH.FindStringSubmatch(rest)
	if m == nil {
		return printable(rest), ""
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	sw = "OpenSSH " + m[1] + "." + m[2] + m[3]
	switch {
	case major >= 10:
		defaultPQ = "mlkem768x25519-sha256"
	case major == 9 && minor >= 9:
		defaultPQ = "sntrup761x25519-sha512"
	case major == 9:
		// 9.0-9.8 know only the vendor name; sshd rejects the bare one.
		defaultPQ = "sntrup761x25519-sha512@openssh.com"
	}
	return sw, defaultPQ
}

// Probe reads the key-exchange methods target (host[:port], default 22)
// offers. An error means the endpoint was not measured.
func Probe(ctx context.Context, target string, opts Options) (model.SSHProbeResult, []model.Finding, error) {
	host, port, err := parseTarget(target)
	if err != nil {
		return model.SSHProbeResult{Target: target}, nil, err
	}
	addr := net.JoinHostPort(host, port)
	res := model.SSHProbeResult{Target: addr}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	dial := opts.Dial
	if dial == nil {
		d := &net.Dialer{Timeout: timeout}
		dial = d.DialContext
	}
	start := time.Now()
	defer func() { res.Millis = time.Since(start).Milliseconds() }()

	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := dial(pctx, "tcp", addr)
	if err != nil {
		return res, nil, fmt.Errorf("ssh probe %s: connect failed: %w", addr, err)
	}
	defer func() { _ = conn.Close() }()
	if dl, ok := pctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	// The context can end before the deadline (Ctrl-C): unblock reads.
	stop := context.AfterFunc(pctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	res.Address = conn.RemoteAddr().String()

	if _, err := io.WriteString(conn, clientIdent+"\r\n"); err != nil {
		return res, nil, fmt.Errorf("ssh probe %s: %w", addr, err)
	}
	r := bufio.NewReaderSize(conn, 4096)
	ident, err := readIdent(r)
	res.Banner = printable(ident)
	if err != nil {
		return res, nil, fmt.Errorf("ssh probe %s: %w", addr, err)
	}
	var defaultPQ string
	res.Software, defaultPQ = software(ident)

	var payload []byte
	for i := 0; ; i++ {
		payload, err = readPacket(r)
		if err != nil {
			return res, nil, fmt.Errorf("ssh probe %s: no KEXINIT: %w", addr, err)
		}
		if len(payload) > 0 && payload[0] == msgKexInit {
			break
		}
		if i >= maxSkip {
			return res, nil, fmt.Errorf("ssh probe %s: no KEXINIT in the first %d packets", addr, maxSkip+1)
		}
	}
	k, err := parseKexInit(payload)
	if err != nil {
		return res, nil, fmt.Errorf("ssh probe %s: %w", addr, err)
	}
	if len(k.kex) == 0 {
		return res, nil, fmt.Errorf("ssh probe %s: KEXINIT lists no key-exchange methods", addr)
	}
	res.KEX, res.HostKeys = k.kex, k.hostKeys
	for _, n := range k.kex {
		if IsPQ(n) {
			res.PQKEX = append(res.PQKEX, n)
		}
	}
	if k.dropped > 0 {
		res.Notes = append(res.Notes, fmt.Sprintf("%d malformed algorithm names in KEXINIT were ignored", k.dropped))
	}
	if defaultPQ != "" && len(res.PQKEX) == 0 {
		res.Notes = append(res.Notes, fmt.Sprintf("The banner says %s, whose default server configuration offers %s; this server's KexAlgorithms setting removes it (or the banner is not accurate).", res.Software, defaultPQ))
	}
	return res, findings(res), nil
}

// findings turns a probe result into a QR603 (PQ offered) or QR312 finding.
func findings(res model.SSHProbeResult) []model.Finding {
	loc := model.Location{File: "ssh://" + res.Target}
	mk := func(rule, alg, params, msg string) model.Finding {
		return model.Finding{
			RuleID: rule, Algorithm: alg, Params: params, Symbol: "ssh.kexinit", Message: msg,
			Tier: model.TierProbe, Confidence: model.ConfHigh, Loc: loc, Context: model.CtxProd,
		}
	}
	sw := ""
	if res.Software != "" {
		sw = " (" + res.Software + ")"
	}
	if len(res.PQKEX) > 0 {
		f := mk("QR603", res.PQKEX[0], strings.Join(res.PQKEX, ","),
			fmt.Sprintf("SSH server%s offers post-quantum hybrid key exchange: %s; a client that offers one of them negotiates it (OpenSSH clients do by default from 9.0)",
				sw, strings.Join(res.PQKEX, ", ")))
		f.Status = model.StatusHybrid
		return []model.Finding{f}
	}
	offered := res.KEX
	more := ""
	if len(offered) > 6 {
		offered, more = offered[:6], fmt.Sprintf(" and %d more", len(res.KEX)-6)
	}
	msg := fmt.Sprintf("SSH server%s offers no post-quantum key exchange (offered: %s%s)", sw, strings.Join(offered, ", "), more)
	return []model.Finding{mk("QR312", "SSH-kex", res.KEX[0], msg)}
}

// Notice is printed the first time the probe runs on a machine.
func Notice() string {
	return strings.TrimSpace(`
qready ssh: what this probe does
  - Opens one ordinary TCP connection to the SSH server you named, sends
    an SSH identification string and reads the server's list of
    key-exchange methods (sent in the clear before any key exchange).
  - Then closes the connection: no key exchange, no login attempt, no
    port scanning, no retries.
  - Only probe hosts you own or are allowed to test.
  - Missing PQ key exchange is a configuration state, not a vulnerability.`)
}

// configDir is replaceable in tests.
var configDir = os.UserConfigDir

// FirstUse reports whether the notice has not been shown on this machine
// yet, and records that it has. Best effort.
func FirstUse() bool {
	dir, err := configDir()
	if err != nil {
		return true
	}
	marker := filepath.Join(dir, "qready", "ssh-probe-notice-shown")
	if _, err := os.Stat(marker); err == nil {
		return false
	}
	if err := os.MkdirAll(filepath.Dir(marker), 0o755); err == nil {
		_ = os.WriteFile(marker, []byte(time.Now().UTC().Format(time.RFC3339)+"\n"), 0o644)
	}
	return true
}
