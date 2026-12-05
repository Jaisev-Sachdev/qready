// Package tlsprobe implements `qready tls host[:port]`: a post-quantum key
// exchange probe built from ordinary TLS client handshakes (spec §5.4).
//
// Principle: a handful of serial connections per host, each with a timeout,
// offering one key-exchange group at a time so that "the server accepts
// X25519MLKEM768" can be told apart from "the server prefers it". No port
// scans, no fuzzing, no malformed messages. The only application data ever
// sent is one optional HTTP HEAD request used for the CDN heuristic.
package tlsprobe

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Jaisev-Sachdev/qready/internal/model"
)

// Options control a probe.
type Options struct {
	Timeout    time.Duration                                                     // per handshake; 0 = 10s
	RootCAs    *x509.CertPool                                                    // nil = system roots (used only to report chain trust)
	ServerName string                                                            // SNI override; default = host part of target
	Dial       func(ctx context.Context, network, addr string) (net.Conn, error) // nil = net.Dialer
	HTTPHead   *bool                                                             // nil = only when port is 443
}

const defaultTimeout = 10 * time.Second

// attemptSpec is one handshake configuration.
type attemptSpec struct {
	name       string
	groups     []tls.CurveID // nil = Go's default offer
	minV, maxV uint16
	alpn       []string
	keep       bool // keep the connection open for the optional HEAD request
	pq         bool // a PQ/hybrid-only attempt
}

func t13Only(name string, g tls.CurveID, pq bool) attemptSpec {
	return attemptSpec{name: name, groups: []tls.CurveID{g}, minV: tls.VersionTLS13, maxV: tls.VersionTLS13, pq: pq}
}

// attempts is the fixed, ordered probe plan.
func attempts() []attemptSpec {
	return []attemptSpec{
		t13Only("x25519mlkem768-only", tls.X25519MLKEM768, true),
		t13Only("secp256r1mlkem768-only", tls.SecP256r1MLKEM768, true),
		t13Only("secp384r1mlkem1024-only", tls.SecP384r1MLKEM1024, true),
		t13Only("mlkem1024-only", mlkem1024, true),
		t13Only("x25519-only", tls.X25519, false),
		t13Only("p256-only", tls.CurveP256, false),
		{name: "tls12-only", minV: tls.VersionTLS12, maxV: tls.VersionTLS12},
		{name: "default-offer", minV: tls.VersionTLS12, maxV: tls.VersionTLS13, alpn: []string{"http/1.1"}, keep: true},
	}
}

func isHybrid(c tls.CurveID) bool {
	return c == tls.X25519MLKEM768 || c == tls.SecP256r1MLKEM768 || c == tls.SecP384r1MLKEM1024
}

func isPQ(c tls.CurveID) bool { return isHybrid(c) || c == mlkem1024 }

// attemptResult carries what one handshake produced.
type attemptResult struct {
	pa         model.ProbeAttempt
	state      tls.ConnectionState
	conn       *tls.Conn // open only for keep attempts that succeeded
	remote     string
	dialFailed bool
	group      tls.CurveID
}

func versionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS1.3"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS10:
		return "TLS1.0"
	case 0:
		return ""
	}
	return fmt.Sprintf("0x%04x", v)
}

// mlkem1024 is pure ML-KEM-1024 (IANA 0x0202, crypto/tls since Go 1.27).
const mlkem1024 = tls.MLKEM1024

func groupName(c tls.CurveID) string {
	switch c {
	case 0:
		return ""
	case mlkem1024:
		return "MLKEM1024"
	}
	return c.String()
}

// parseTarget splits host[:port] (IPv6 literals bracketed or bare) and
// defaults the port to 443.
func parseTarget(target string) (host, port string, err error) {
	t := strings.TrimSpace(target)
	t = strings.TrimPrefix(t, "tls://")
	t = strings.TrimPrefix(t, "https://")
	t = strings.TrimSuffix(t, "/")
	if t == "" {
		return "", "", errors.New("empty target")
	}
	if h, p, e := net.SplitHostPort(t); e == nil {
		host, port = h, p
	} else if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
		host, port = t[1:len(t)-1], "443"
	} else if strings.Count(t, ":") > 1 {
		host, port = t, "443" // bare IPv6 literal
	} else if !strings.Contains(t, ":") {
		host, port = t, "443"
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

func runAttempt(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error),
	addr, sni string, a attemptSpec, timeout time.Duration) attemptResult {

	r := attemptResult{pa: model.ProbeAttempt{Name: a.name, MaxVersion: versionName(a.maxV)}}
	if a.groups == nil {
		r.pa.Offered = []string{"Go default"}
	} else {
		for _, g := range a.groups {
			r.pa.Offered = append(r.pa.Offered, groupName(g))
		}
	}
	start := time.Now()
	defer func() { r.pa.Millis = time.Since(start).Milliseconds() }()

	actx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	raw, err := dial(actx, "tcp", addr)
	if err != nil {
		r.pa.Error = err.Error()
		r.dialFailed = true
		return r
	}
	_ = raw.SetDeadline(time.Now().Add(timeout))
	cfg := &tls.Config{
		ServerName: sni,
		// The probe sends no application data and verifies the captured chain
		// separately (verifyChain), so skipping verification here only lets
		// the handshake complete for untrusted or mismatched certificates.
		InsecureSkipVerify: true, // #nosec G402 -- probe only; chain verified separately
		MinVersion:         a.minV,
		MaxVersion:         a.maxV,
		CurvePreferences:   a.groups,
		NextProtos:         a.alpn,
	}
	conn := tls.Client(raw, cfg)
	if err := conn.HandshakeContext(actx); err != nil {
		_ = conn.Close()
		r.pa.Error = err.Error()
		return r
	}
	st := conn.ConnectionState()
	r.state, r.group, r.remote = st, st.CurveID, raw.RemoteAddr().String()
	r.pa.OK = true
	r.pa.Version = versionName(st.Version)
	r.pa.Group = groupName(st.CurveID)
	r.pa.Cipher = tls.CipherSuiteName(st.CipherSuite)
	if a.keep {
		r.conn = conn
	} else {
		_ = conn.Close()
	}
	return r
}

// Probe runs the probe plan against target (host[:port], default 443).
func Probe(ctx context.Context, target string, opts Options) (model.ProbeResult, []model.Finding, error) {
	host, port, err := parseTarget(target)
	if err != nil {
		return model.ProbeResult{Target: target}, nil, err
	}
	addr := net.JoinHostPort(host, port)
	sni := opts.ServerName
	if sni == "" {
		sni = host
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	dial := opts.Dial
	if dial == nil {
		d := &net.Dialer{Timeout: timeout}
		dial = d.DialContext
	}
	res := model.ProbeResult{Target: addr, ServerName: sni}

	var (
		chain   []*x509.Certificate
		keep    *tls.Conn
		anyOK   bool
		anyDial bool
		lastErr string
	)
	defer func() {
		if keep != nil {
			_ = keep.Close()
		}
	}()

	for _, a := range attempts() {
		if cerr := ctx.Err(); cerr != nil {
			return res, nil, cerr
		}
		r := runAttempt(ctx, dial, addr, sni, a, timeout)
		res.Connections++
		res.Attempts = append(res.Attempts, r.pa)
		if r.dialFailed {
			lastErr = r.pa.Error
			if !anyDial {
				// TCP connect failed before any connection worked: the host is
				// unreachable, so stop instead of repeating timeouts.
				return res, nil, fmt.Errorf("tls probe %s: connect failed: %s", addr, r.pa.Error)
			}
			continue
		}
		anyDial = true
		if !r.pa.OK {
			lastErr = r.pa.Error
			continue
		}
		anyOK = true
		if res.Address == "" {
			res.Address = r.remote
		}
		if r.pa.Version == "TLS1.3" {
			res.TLS13 = true
		}
		if r.pa.Version == "TLS1.2" {
			res.TLS12 = true
		}
		if a.pq {
			name := groupName(r.group)
			if name == "" {
				name = r.pa.Offered[0]
			}
			res.AcceptedPQ = append(res.AcceptedPQ, name)
			if isHybrid(r.group) || isHybrid(a.groups[0]) {
				res.HybridPQ = true
			}
		}
		if a.name == "default-offer" {
			res.Preferred = groupName(r.group)
			chain = r.state.PeerCertificates
			keep = r.conn
		} else if chain == nil {
			chain = r.state.PeerCertificates
		}
	}
	for i, a := range attempts() {
		if a.pq && i < len(res.Attempts) && !res.Attempts[i].OK {
			res.RejectedPQ = append(res.RejectedPQ, res.Attempts[i].Offered[0])
		}
	}
	if !anyOK {
		return res, nil, fmt.Errorf("tls probe %s: no handshake succeeded (last error: %s)", addr, lastErr)
	}
	// Certificate chain summary and trust.
	for _, c := range chain {
		res.Chain = append(res.Chain, summarizeCert(c))
	}
	res.ChainTrusted, res.TrustError = verifyChain(chain, sni, opts.RootCAs)

	// CDN heuristic: certificate names first, then optional HEAD headers.
	cdn, evidence := cdnFromCerts(chain)
	doHead := port == "443"
	if opts.HTTPHead != nil {
		doHead = *opts.HTTPHead
	}
	if doHead && keep != nil {
		np := keep.ConnectionState().NegotiatedProtocol
		if np == "" || np == "http/1.1" {
			hdr, herr := headRequest(keep, sni, port, timeout)
			if herr != nil {
				res.Notes = append(res.Notes, "HTTP HEAD for CDN detection failed: "+herr.Error())
			} else if cdn == "" {
				cdn, evidence = cdnFromHeaders(hdr)
			}
		}
	}
	res.CDN, res.CDNEvidence = cdn, evidence
	switch {
	case cdn != "":
		res.Scope = "edge"
		res.Notes = append(res.Notes, fmt.Sprintf("CDN detected by heuristic (%s): results describe the %s edge; the edge-to-origin leg is invisible to this probe.", evidence, cdn))
	case net.ParseIP(host) != nil:
		res.Scope = "direct"
	default:
		res.Scope = "origin unknown"
		res.Notes = append(res.Notes, "No CDN detected (heuristic based on certificate names and HTTP headers); if the domain is CDN-fronted, results describe the edge only.")
	}

	return res, findings(res), nil
}

// findings turns a probe result into QR6xx/QR3xx findings.
func findings(res model.ProbeResult) []model.Finding {
	loc := model.Location{File: "tls://" + res.Target}
	edge := ""
	if res.Scope == "edge" {
		edge = " (measured at the " + res.CDN + " edge)"
	}
	mk := func(rule, alg, params, symbol, msg string) model.Finding {
		return model.Finding{
			RuleID: rule, Algorithm: alg, Params: params, Symbol: symbol, Message: msg,
			Tier: model.TierProbe, Confidence: model.ConfHigh, Loc: loc, Context: model.CtxProd,
		}
	}
	var out []model.Finding
	for _, g := range res.AcceptedPQ {
		msg := fmt.Sprintf("Endpoint accepted a TLS 1.3 handshake offering only %s", g)
		if res.Preferred != "" {
			msg += fmt.Sprintf("; from Go's default offer it chose %s", res.Preferred)
		}
		msg += edge
		if g == groupName(mlkem1024) {
			f := mk("QR602", "ML-KEM", "ML-KEM-1024", "tls.handshake", msg)
			f.Status = model.StatusPQReady
			out = append(out, f)
			continue
		}
		f := mk("QR602", g, "TLS1.3", "tls.handshake", msg)
		f.Status = model.StatusHybrid
		out = append(out, f)
	}
	switch {
	case res.TLS13 && len(res.AcceptedPQ) == 0:
		msg := fmt.Sprintf("TLS 1.3 is supported, but handshakes offering only %s were rejected", strings.Join(res.RejectedPQ, ", "))
		if res.Preferred != "" {
			msg += fmt.Sprintf("; Go's default offer negotiated %s", res.Preferred)
		}
		out = append(out, mk("QR300", "TLS-groups", res.Preferred, "tls.handshake", msg+edge))
	case !res.TLS13 && res.TLS12:
		msg := "TLS 1.3 handshakes failed and TLS 1.2 succeeded, so hybrid ML-KEM cannot be negotiated"
		if res.Preferred != "" {
			msg += fmt.Sprintf("; negotiated group %s", res.Preferred)
		}
		out = append(out, mk("QR311", "TLS1.2", res.Preferred, "tls.handshake", msg+edge))
	}
	if len(res.Chain) > 0 {
		leaf := res.Chain[0]
		if !isPQCertAlg(leaf.KeyAlgorithm) && !isPQCertAlg(leaf.SigAlgorithm) {
			trusted := "untrusted"
			if res.ChainTrusted {
				trusted = "trusted"
			}
			key := strings.TrimSpace(leaf.KeyAlgorithm + " " + leaf.KeyParams)
			msg := fmt.Sprintf("Leaf certificate key %s, signature %s, issued by %s; chain of %d (%s)",
				key, leaf.SigAlgorithm, leaf.Issuer, len(res.Chain), trusted)
			out = append(out, mk("QR310", leaf.KeyAlgorithm, leaf.KeyParams, "certificate", msg))
		}
	}
	return out
}

func isPQCertAlg(s string) bool {
	u := strings.ToUpper(s)
	return strings.Contains(u, "ML-DSA") || strings.Contains(u, "MLDSA") || strings.Contains(u, "SLH-DSA")
}

func summarizeCert(c *x509.Certificate) model.ProbeCert {
	pc := model.ProbeCert{
		Subject:      c.Subject.String(),
		Issuer:       c.Issuer.String(),
		SigAlgorithm: c.SignatureAlgorithm.String(),
		NotBefore:    c.NotBefore.UTC(),
		NotAfter:     c.NotAfter.UTC(),
		IsCA:         c.IsCA,
	}
	switch pub := c.PublicKey.(type) {
	case *rsa.PublicKey:
		pc.KeyAlgorithm, pc.KeyParams = "RSA", strconv.Itoa(pub.N.BitLen())
	case *ecdsa.PublicKey:
		pc.KeyAlgorithm = "ECDSA"
		if pub.Curve != nil && pub.Curve.Params() != nil {
			pc.KeyParams = pub.Curve.Params().Name
		}
	case ed25519.PublicKey:
		pc.KeyAlgorithm = "Ed25519"
	default:
		pc.KeyAlgorithm = c.PublicKeyAlgorithm.String()
	}
	return pc
}

// verifyChain checks the presented chain against roots (nil = system).
func verifyChain(chain []*x509.Certificate, name string, roots *x509.CertPool) (bool, string) {
	if len(chain) == 0 {
		return false, "no certificate presented"
	}
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	_, err := chain[0].Verify(x509.VerifyOptions{DNSName: name, Roots: roots, Intermediates: inter})
	if err != nil {
		return false, err.Error()
	}
	return true, ""
}

// headRequest sends one HEAD / on an established connection and returns
// the response headers.
func headRequest(conn *tls.Conn, sni, port string, timeout time.Duration) (http.Header, error) {
	hostHdr := sni
	if port != "443" {
		hostHdr = net.JoinHostPort(sni, port)
	} else if strings.Contains(sni, ":") {
		hostHdr = "[" + sni + "]"
	}
	req, err := http.NewRequest(http.MethodHead, "https://"+hostHdr+"/", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "qready-probe (TLS post-quantum posture check)")
	req.Close = true
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if err := req.Write(conn); err != nil {
		return nil, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		return nil, err
	}
	_ = resp.Body.Close()
	return resp.Header, nil
}

// cdnFromCerts looks for CDN-specific names in the chain (heuristic).
func cdnFromCerts(chain []*x509.Certificate) (string, string) {
	for _, c := range chain {
		for _, org := range c.Issuer.Organization {
			l := strings.ToLower(org)
			switch {
			case strings.Contains(l, "cloudflare"):
				return "Cloudflare", "certificate issuer " + org
			case strings.Contains(l, "akamai"):
				return "Akamai", "certificate issuer " + org
			}
		}
	}
	if len(chain) == 0 {
		return "", ""
	}
	for _, san := range chain[0].DNSNames {
		l := strings.ToLower(san)
		switch {
		case strings.Contains(l, "cloudflaressl.com"):
			return "Cloudflare", "certificate name " + san
		case strings.HasSuffix(l, ".cloudfront.net"):
			return "CloudFront", "certificate name " + san
		case strings.Contains(l, "fastly.net") || strings.Contains(l, "fastlylb.net"):
			return "Fastly", "certificate name " + san
		case strings.Contains(l, "akamai") || strings.HasSuffix(l, ".edgekey.net") || strings.HasSuffix(l, ".akamaized.net"):
			return "Akamai", "certificate name " + san
		case strings.HasSuffix(l, ".googleusercontent.com") || strings.HasSuffix(l, ".appspot.com") ||
			strings.HasSuffix(l, ".run.app") || strings.HasSuffix(l, ".web.app") || strings.HasSuffix(l, ".firebaseapp.com"):
			return "Google front-end", "certificate name " + san
		}
	}
	return "", ""
}

// cdnFromHeaders looks for CDN-specific response headers (heuristic).
func cdnFromHeaders(h http.Header) (string, string) {
	server := strings.ToLower(h.Get("Server"))
	via := strings.ToLower(h.Get("Via"))
	switch {
	case server == "cloudflare" || strings.HasPrefix(server, "cloudflare"):
		return "Cloudflare", "Server: " + h.Get("Server") + " header"
	case h.Get("Cf-Ray") != "":
		return "Cloudflare", "CF-Ray header"
	case h.Get("X-Amz-Cf-Id") != "" || strings.Contains(via, "cloudfront") || server == "cloudfront":
		return "CloudFront", "CloudFront headers"
	case strings.Contains(server, "akamaighost") || strings.Contains(server, "akamai"):
		return "Akamai", "Server: " + h.Get("Server") + " header"
	case h.Get("X-Fastly-Request-Id") != "":
		return "Fastly", "Fastly headers"
	case strings.HasPrefix(strings.ToLower(h.Get("X-Served-By")), "cache-"):
		return "Fastly", "X-Served-By: " + h.Get("X-Served-By") + " header"
	case server == "gws" || server == "google frontend" || strings.Contains(via, "google"):
		return "Google front-end", "Google front-end headers"
	}
	return "", ""
}

// Notice is printed the first time the probe runs on a machine.
func Notice() string {
	return strings.TrimSpace(`
qready tls: what this probe does
  - Opens about 8 ordinary TLS client connections to the host you named,
    one at a time, each with a timeout. Each handshake offers one
    key-exchange group (e.g. only X25519MLKEM768) to see which ones the
    server accepts and which one it prefers.
  - Sends no application data, except one HTTP HEAD request on port 443
    (to read Server/CDN headers). No port scanning, no malformed packets,
    no brute force, no aggressive retries.
  - Only probe hosts you own or are allowed to test.
  - CDN caveat: for a CDN-fronted domain the result describes the CDN edge;
    the edge-to-origin leg is invisible to any external probe.
  - Missing PQ key exchange is a configuration state, not a vulnerability.`)
}

// configDir is replaceable in tests.
var configDir = os.UserConfigDir

// FirstUse reports whether the probe notice has not been shown on this
// machine yet, and records that it has. Best effort: errors never fail the
// probe (an unrecordable state just shows the notice again next time).
func FirstUse() bool {
	dir, err := configDir()
	if err != nil {
		return true
	}
	marker := filepath.Join(dir, "qready", "probe-notice-shown")
	if _, err := os.Stat(marker); err == nil {
		return false
	}
	if err := os.MkdirAll(filepath.Dir(marker), 0o755); err == nil {
		_ = os.WriteFile(marker, []byte(time.Now().UTC().Format(time.RFC3339)+"\n"), 0o644)
	}
	return true
}
