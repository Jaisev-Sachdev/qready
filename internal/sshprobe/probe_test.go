package sshprobe

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Jaisev-Sachdev/qready/internal/model"
	"github.com/Jaisev-Sachdev/qready/internal/ruleset"
)

func kexinit(kex, hostKeys []string) []byte {
	b := append([]byte{msgKexInit}, make([]byte, 16)...)
	lists := [][]string{kex, hostKeys, {"aes128-ctr"}, {"aes128-ctr"}, {"hmac-sha2-256"}, {"hmac-sha2-256"}, {"none"}, {"none"}, nil, nil}
	for _, l := range lists {
		s := strings.Join(l, ",")
		b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
		b = append(b, s...)
	}
	return append(b, 0, 0, 0, 0, 0)
}

func packet(payload []byte) []byte {
	pad := 8 - (len(payload)+5)%8
	if pad < 4 {
		pad += 8
	}
	b := binary.BigEndian.AppendUint32(nil, uint32(len(payload)+pad+1))
	b = append(b, byte(pad))
	b = append(b, payload...)
	return append(b, make([]byte, pad)...)
}

// fakeServer returns a Dial that connects to an in-memory server writing
// script, and a func returning what the client sent.
func fakeServer(script []byte, hang bool) (func(context.Context, string, string) (net.Conn, error), func() []byte) {
	var mu sync.Mutex
	var got bytes.Buffer
	done := make(chan struct{})
	dial := func(context.Context, string, string) (net.Conn, error) {
		cli, srv := net.Pipe()
		go func() {
			buf := make([]byte, 512)
			for {
				n, err := srv.Read(buf)
				mu.Lock()
				got.Write(buf[:n])
				mu.Unlock()
				if err != nil {
					close(done)
					return
				}
			}
		}()
		go func() {
			if hang {
				return // never answer; the client's deadline ends it
			}
			_, _ = srv.Write(script)
			_ = srv.Close()
		}()
		return cli, nil
	}
	sent := func() []byte {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
		mu.Lock()
		defer mu.Unlock()
		return append([]byte(nil), got.Bytes()...)
	}
	return dial, sent
}

func script(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

var (
	openssh10 = []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256",
		"curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "ext-info-s", "kex-strict-s-v00@openssh.com"}
	classical = []string{"curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384",
		"ecdh-sha2-nistp521", "diffie-hellman-group16-sha512", "diffie-hellman-group14-sha256", "kex-strict-s-v00@openssh.com"}
	hostKeys = []string{"rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256", "ssh-ed25519"}
)

func TestProbePQOffered(t *testing.T) {
	dial, sent := fakeServer(script([]byte("SSH-2.0-OpenSSH_10.0p2 Debian-7\r\n"), packet(kexinit(openssh10, hostKeys))), false)
	res, fs, err := Probe(context.Background(), "ssh.example.test", Options{Dial: dial, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if res.Target != "ssh.example.test:22" || res.Software != "OpenSSH 10.0p2" || res.Banner != "SSH-2.0-OpenSSH_10.0p2 Debian-7" ||
		len(res.KEX) != len(openssh10) || len(res.HostKeys) != 4 || len(res.Notes) != 0 {
		t.Errorf("result %+v", res)
	}
	if strings.Join(res.PQKEX, ",") != "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com" {
		t.Errorf("pq = %v", res.PQKEX)
	}
	if len(fs) != 1 || fs[0].RuleID != "QR603" || fs[0].Algorithm != "mlkem768x25519-sha256" || fs[0].Status != model.StatusHybrid ||
		fs[0].Loc.File != "ssh://ssh.example.test:22" || fs[0].Tier != model.TierProbe || fs[0].Confidence != model.ConfHigh {
		t.Fatalf("findings %+v", fs)
	}
	f := fs[0]
	if err := ruleset.Default().Apply(&f); err != nil {
		t.Fatal(err)
	}
	if !f.IsPositive() || f.Penalisable() {
		t.Errorf("QR603 must be a positive, unpenalised finding: %+v", f)
	}
	// The probe sends its identification line and nothing else.
	if got := string(sent()); got != clientIdent+"\r\n" {
		t.Errorf("client sent %q", got)
	}
}

func TestProbeNoPQ(t *testing.T) {
	// OpenSSH 9.6 offers sntrup761x25519 by default: an explicit
	// KexAlgorithms removed it, which the probe notes.
	dial, _ := fakeServer(script([]byte("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n"), packet(kexinit(classical, hostKeys))), false)
	res, fs, err := Probe(context.Background(), "user@[2001:db8::1]:2222", Options{Dial: dial, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	// 9.6 knows only the @openssh.com name; the bare one would not load.
	if res.Target != "[2001:db8::1]:2222" || len(res.PQKEX) != 0 || len(res.Notes) != 1 || !strings.Contains(res.Notes[0], "KexAlgorithms") ||
		!strings.Contains(res.Notes[0], "offers sntrup761x25519-sha512@openssh.com;") {
		t.Errorf("result %+v", res)
	}
	if len(fs) != 1 || fs[0].RuleID != "QR312" || fs[0].Params != "curve25519-sha256" ||
		!strings.Contains(fs[0].Message, "offers no post-quantum key exchange") || !strings.Contains(fs[0].Message, "and 2 more") {
		t.Fatalf("findings %+v", fs)
	}
	f := fs[0]
	if err := ruleset.Default().Apply(&f); err != nil {
		t.Fatal(err)
	}
	if !f.Penalisable() || f.Class != model.ClassSSHEndpointNoPQ || f.Exposure != model.ExposureHNDL {
		t.Errorf("QR312 must be penalised as an SSH endpoint without PQ: %+v", f)
	}

	// OpenSSH 8.2 never offered PQ by default: no note.
	dial, _ = fakeServer(script([]byte("SSH-2.0-OpenSSH_8.2p1\r\n"), packet(kexinit(classical, hostKeys))), false)
	res, _, err = Probe(context.Background(), "old.example.test", Options{Dial: dial, Timeout: 2 * time.Second})
	if err != nil || len(res.Notes) != 0 || res.Software != "OpenSSH 8.2p1" {
		t.Errorf("8.2: %+v %v", res, err)
	}
}

func TestProbeTolerated(t *testing.T) {
	ignore := packet(append([]byte{2}, make([]byte, 4)...)) // SSH_MSG_IGNORE
	bad := append([]string{"sntrup761x25519-sha512", "bad\x1bname"}, classical...)
	dial, _ := fakeServer(script(
		[]byte("Welcome to the box\r\nauthorised use only\n"),
		[]byte("SSH-2.0-dropbear_2025.88\x1b[31m\r\n"),
		ignore, packet(kexinit(bad, hostKeys))), false)
	res, fs, err := Probe(context.Background(), "ssh://box.example.test:22/", Options{Dial: dial, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if res.Software != "dropbear_2025.88[31m" || strings.ContainsRune(res.Banner, 0x1b) {
		t.Errorf("banner not sanitised: %q / %q", res.Banner, res.Software)
	}
	if len(res.Notes) != 1 || !strings.Contains(res.Notes[0], "1 malformed") || len(fs) != 1 || fs[0].RuleID != "QR603" {
		t.Errorf("%+v %+v", res, fs)
	}
}

func TestProbeFailures(t *testing.T) {
	long := bytes.Repeat([]byte("x"), 300)
	huge := binary.BigEndian.AppendUint32(nil, 1<<20)
	for name, c := range map[string]struct {
		script []byte
		want   string
	}{
		"ssh1":        {[]byte("SSH-1.5-OldServer\r\n"), "speaks only SSH-1.5"},
		"http":        {[]byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"), "connection closed"},
		"banner-only": {[]byte("SSH-2.0-OpenSSH_9.9\r\n"), "no KEXINIT"},
		"long-line":   {append(long, '\n'), "longer than 255"},
		"huge-packet": {script([]byte("SSH-2.0-x\r\n"), huge, []byte{4}), "bad packet length"},
		"bad-padding": {script([]byte("SSH-2.0-x\r\n"), binary.BigEndian.AppendUint32(nil, 12), []byte{12}, make([]byte, 11)), "bad padding"},
		"no-kex":      {script([]byte("SSH-2.0-x\r\n"), packet(kexinit(nil, hostKeys))), "no key-exchange methods"},
		"truncated":   {script([]byte("SSH-2.0-x\r\n"), packet(kexinit(classical, hostKeys)[:30])), "name-list"},
		"not-ssh":     {bytes.Repeat([]byte("hello\n"), 40), "no SSH identification line"},
	} {
		dial, _ := fakeServer(c.script, false)
		_, fs, err := Probe(context.Background(), "x.example.test", Options{Dial: dial, Timeout: 2 * time.Second})
		if err == nil || !strings.Contains(err.Error(), c.want) || fs != nil {
			t.Errorf("%s: err = %v, findings %v; want error containing %q", name, err, fs, c.want)
		}
	}
	// A silent server times out instead of hanging.
	dial, _ := fakeServer(nil, true)
	start := time.Now()
	_, _, err := Probe(context.Background(), "x.example.test", Options{Dial: dial, Timeout: 200 * time.Millisecond})
	if err == nil || time.Since(start) > 2*time.Second {
		t.Errorf("silent server: err = %v after %v", err, time.Since(start))
	}
	// Cancelling the context unblocks the read.
	dial, _ = fakeServer(nil, true)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	if _, _, err := Probe(ctx, "x.example.test", Options{Dial: dial, Timeout: 10 * time.Second}); err == nil {
		t.Error("cancelled probe succeeded")
	}
}

func TestParseTarget(t *testing.T) {
	for in, want := range map[string]string{
		"host":                 "host:22",
		"host:2222":            "host:2222",
		"git@github.com":       "github.com:22",
		"ssh://u@h.example:23": "h.example:23",
		"[::1]":                "::1:22",
		"[::1]:2200":           "::1:2200",
		"2001:db8::5":          "2001:db8::5:22",
	} {
		h, p, err := parseTarget(in)
		if err != nil || h+":"+p != want {
			t.Errorf("parseTarget(%q) = %q %q %v, want %q", in, h, p, err, want)
		}
	}
	for _, bad := range []string{"", "host:0", "host:70000", "host:ssh", "@"} {
		if _, _, err := parseTarget(bad); err == nil {
			t.Errorf("parseTarget(%q) accepted", bad)
		}
	}
}

func TestSoftwareDefaults(t *testing.T) {
	for ident, want := range map[string][2]string{
		"SSH-2.0-OpenSSH_10.2":                  {"OpenSSH 10.2", "mlkem768x25519-sha256"},
		"SSH-2.0-OpenSSH_9.0p1":                 {"OpenSSH 9.0p1", "sntrup761x25519-sha512@openssh.com"},
		"SSH-2.0-OpenSSH_9.8p1":                 {"OpenSSH 9.8p1", "sntrup761x25519-sha512@openssh.com"},
		"SSH-2.0-OpenSSH_9.9p2":                 {"OpenSSH 9.9p2", "sntrup761x25519-sha512"},
		"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0": {"OpenSSH 8.9p1", ""},
		"SSH-1.99-OpenSSH_3.9p1":                {"OpenSSH 3.9p1", ""},
		"SSH-2.0-Go":                            {"Go", ""},
		"SSH-2.0-":                              {"", ""},
	} {
		sw, def := software(ident)
		if sw != want[0] || def != want[1] {
			t.Errorf("software(%q) = %q %q, want %q %q", ident, sw, def, want[0], want[1])
		}
	}
}

func TestIsPQ(t *testing.T) {
	for _, n := range []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com", "mlkem1024nistp384-sha384", "mlkem768x25519-sha256@example.org"} {
		if !IsPQ(n) {
			t.Errorf("%s should be PQ", n)
		}
	}
	for _, n := range []string{"curve25519-sha256", "ecdh-sha2-nistp256", "kex-strict-s-v00@openssh.com", "ext-info-s"} {
		if IsPQ(n) {
			t.Errorf("%s should not be PQ", n)
		}
	}
}

func TestFirstUse(t *testing.T) {
	dir := t.TempDir()
	old := configDir
	configDir = func() (string, error) { return dir, nil }
	defer func() { configDir = old }()
	if !FirstUse() || FirstUse() {
		t.Error("notice should show once")
	}
	if !strings.Contains(Notice(), "no login attempt") {
		t.Error("notice text")
	}
}

func FuzzReadKexInit(f *testing.F) {
	f.Add(script([]byte("SSH-2.0-OpenSSH_10.0\r\n"), packet(kexinit(openssh10, hostKeys))))
	f.Add(script([]byte("pre\nSSH-2.0-x\n"), packet([]byte{2, 0}), packet(kexinit(classical, nil))))
	f.Add([]byte("SSH-2.0-x\r\n\x00\x00\x00\x0c\x04\x14"))
	f.Fuzz(func(t *testing.T, b []byte) {
		dial := func(context.Context, string, string) (net.Conn, error) {
			cli, srv := net.Pipe()
			go func() { _, _ = io.Copy(io.Discard, srv) }()
			go func() { _, _ = srv.Write(b); _ = srv.Close() }()
			return cli, nil
		}
		res, fs, err := Probe(context.Background(), "f.example.test", Options{Dial: dial, Timeout: time.Second})
		if err != nil {
			if fs != nil {
				t.Fatalf("findings with an error: %v", fs)
			}
			return
		}
		if len(fs) != 1 || len(res.KEX) == 0 || len(res.Banner) > maxLine {
			t.Fatalf("bad result %+v %+v", res, fs)
		}
		for _, n := range append(res.KEX, res.HostKeys...) {
			if !validName(n) {
				t.Fatalf("invalid name kept: %q", n)
			}
		}
	})
}
