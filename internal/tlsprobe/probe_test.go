package tlsprobe

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/Jaisev-Sachdev/qready/internal/model"
)

// ---- test PKI ----

type testPKI struct {
	ca    *x509.Certificate
	caKey crypto.Signer
	pool  *x509.CertPool
}

func newPKI(t *testing.T) *testPKI {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "qready test CA", Organization: []string{"qready tests"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return &testPKI{ca: ca, caKey: key, pool: pool}
}

// leaf issues a server certificate for 127.0.0.1/localhost with an RSA-2048
// or ECDSA P-256 key; the chain presented is [leaf, CA].
func (p *testPKI) leaf(t *testing.T, kind string) tls.Certificate {
	t.Helper()
	var (
		priv crypto.Signer
		err  error
	)
	switch kind {
	case "rsa":
		priv, err = rsa.GenerateKey(rand.Reader, 2048)
	default:
		priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.ca, priv.Public(), p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der, p.ca.Raw}, PrivateKey: priv}
}

// startTLS runs a minimal TLS server: complete the handshake, drain until
// the client closes, close.
func startTLS(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				if err := c.(*tls.Conn).Handshake(); err != nil {
					return
				}
				_, _ = io.Copy(io.Discard, c)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func opts(pool *x509.CertPool) Options {
	return Options{Timeout: 3 * time.Second, RootCAs: pool}
}

func findRule(fs []model.Finding, rule string) *model.Finding {
	for i := range fs {
		if fs[i].RuleID == rule {
			return &fs[i]
		}
	}
	return nil
}

// ---- probe behaviour ----

func TestProbeDefaultServerHybrid(t *testing.T) {
	pki := newPKI(t)
	addr := startTLS(t, &tls.Config{Certificates: []tls.Certificate{pki.leaf(t, "ecdsa")}})

	res, fs, err := Probe(context.Background(), addr, opts(pki.pool))
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if !res.HybridPQ || !slices.Contains(res.AcceptedPQ, "X25519MLKEM768") {
		t.Fatalf("want hybrid accepted, got HybridPQ=%v AcceptedPQ=%v", res.HybridPQ, res.AcceptedPQ)
	}
	if res.Preferred != "X25519MLKEM768" {
		t.Errorf("Preferred = %q, want X25519MLKEM768", res.Preferred)
	}
	if !res.TLS13 || !res.TLS12 {
		t.Errorf("TLS13=%v TLS12=%v, want both true", res.TLS13, res.TLS12)
	}
	if res.Connections != len(attempts()) || len(res.Attempts) != len(attempts()) {
		t.Errorf("Connections=%d Attempts=%d, want %d", res.Connections, len(res.Attempts), len(attempts()))
	}
	if !res.ChainTrusted {
		t.Errorf("chain should be trusted with the test CA: %s", res.TrustError)
	}
	if len(res.Chain) != 2 || !res.Chain[1].IsCA {
		t.Errorf("want 2-cert chain ending in CA, got %+v", res.Chain)
	}
	if res.Scope != "direct" || res.CDN != "" {
		t.Errorf("Scope=%q CDN=%q, want direct/none for an IP literal", res.Scope, res.CDN)
	}
	f := findRule(fs, "QR602")
	if f == nil || f.Algorithm != "X25519MLKEM768" || f.Status != model.StatusHybrid {
		t.Fatalf("want QR602 X25519MLKEM768 HYBRID, got %+v", fs)
	}
	if f.Tier != model.TierProbe || f.Confidence != model.ConfHigh || f.Loc.File != "tls://"+addr {
		t.Errorf("bad finding metadata: %+v", f)
	}
	if findRule(fs, "QR300") != nil || findRule(fs, "QR311") != nil {
		t.Errorf("unexpected negative finding: %+v", fs)
	}
}

func TestProbeClassicalOnlyServer(t *testing.T) {
	pki := newPKI(t)
	addr := startTLS(t, &tls.Config{
		Certificates:     []tls.Certificate{pki.leaf(t, "ecdsa")},
		CurvePreferences: []tls.CurveID{tls.X25519},
	})
	res, fs, err := Probe(context.Background(), addr, opts(pki.pool))
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if len(res.AcceptedPQ) != 0 || res.HybridPQ {
		t.Fatalf("AcceptedPQ=%v HybridPQ=%v, want none", res.AcceptedPQ, res.HybridPQ)
	}
	if len(res.RejectedPQ) != 4 {
		t.Errorf("RejectedPQ=%v, want 4 groups", res.RejectedPQ)
	}
	if res.Preferred != "X25519" {
		t.Errorf("Preferred=%q, want X25519", res.Preferred)
	}
	f := findRule(fs, "QR300")
	if f == nil || f.Params != "X25519" {
		t.Fatalf("want QR300 with preferred X25519, got %+v", fs)
	}
	if findRule(fs, "QR602") != nil {
		t.Error("unexpected QR602")
	}
}

func TestProbeTLS12OnlyServer(t *testing.T) {
	pki := newPKI(t)
	addr := startTLS(t, &tls.Config{
		Certificates: []tls.Certificate{pki.leaf(t, "ecdsa")},
		MaxVersion:   tls.VersionTLS12,
	})
	res, fs, err := Probe(context.Background(), addr, opts(pki.pool))
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if res.TLS13 || !res.TLS12 {
		t.Fatalf("TLS13=%v TLS12=%v, want false/true", res.TLS13, res.TLS12)
	}
	if findRule(fs, "QR311") == nil {
		t.Fatalf("want QR311, got %+v", fs)
	}
	if findRule(fs, "QR300") != nil || findRule(fs, "QR602") != nil {
		t.Errorf("unexpected findings: %+v", fs)
	}
}

func TestProbeCertKeyReporting(t *testing.T) {
	pki := newPKI(t)
	for _, tc := range []struct{ kind, alg, params string }{
		{"rsa", "RSA", "2048"},
		{"ecdsa", "ECDSA", "P-256"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			addr := startTLS(t, &tls.Config{Certificates: []tls.Certificate{pki.leaf(t, tc.kind)}})
			res, fs, err := Probe(context.Background(), addr, opts(pki.pool))
			if err != nil {
				t.Fatal(err)
			}
			leaf := res.Chain[0]
			if leaf.KeyAlgorithm != tc.alg || leaf.KeyParams != tc.params {
				t.Errorf("leaf key = %s %s, want %s %s", leaf.KeyAlgorithm, leaf.KeyParams, tc.alg, tc.params)
			}
			if leaf.SigAlgorithm != "ECDSA-SHA256" { // signed by the ECDSA test CA
				t.Errorf("leaf sig alg = %s", leaf.SigAlgorithm)
			}
			f := findRule(fs, "QR310")
			if f == nil || f.Algorithm != tc.alg || f.Params != tc.params {
				t.Errorf("want QR310 %s %s, got %+v", tc.alg, tc.params, f)
			}
		})
	}
}

func TestProbeUntrustedChain(t *testing.T) {
	pki := newPKI(t)
	addr := startTLS(t, &tls.Config{Certificates: []tls.Certificate{pki.leaf(t, "ecdsa")}})
	res, _, err := Probe(context.Background(), addr, Options{Timeout: 3 * time.Second}) // system roots
	if err != nil {
		t.Fatal(err)
	}
	if res.ChainTrusted || res.TrustError == "" {
		t.Errorf("ChainTrusted=%v TrustError=%q, want untrusted with an error", res.ChainTrusted, res.TrustError)
	}
	if !res.HybridPQ {
		t.Error("an untrusted chain must not stop the handshake measurements")
	}
}

func TestProbeUnreachable(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	res, fs, err := Probe(context.Background(), addr, Options{Timeout: 3 * time.Second})
	if err == nil {
		t.Fatal("want error for a closed port")
	}
	if res.Connections != 1 {
		t.Errorf("Connections=%d, want 1 (stop after the first connect failure)", res.Connections)
	}
	if len(fs) != 0 {
		t.Errorf("want no findings, got %+v", fs)
	}
}

func TestProbeHTTPHeadCDN(t *testing.T) {
	pki := newPKI(t)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "cloudflare")
		w.Header().Set("CF-Ray", "8a1b2c3d4e5f-SIN")
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pki.leaf(t, "ecdsa")}}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)

	head := true
	o := opts(pki.pool)
	o.HTTPHead = &head
	res, fs, err := Probe(context.Background(), srv.Listener.Addr().String(), o)
	if err != nil {
		t.Fatal(err)
	}
	if res.CDN != "Cloudflare" || res.Scope != "edge" {
		t.Fatalf("CDN=%q Scope=%q evidence=%q, want Cloudflare/edge", res.CDN, res.Scope, res.CDNEvidence)
	}
	if len(res.Notes) == 0 {
		t.Error("want a heuristic note about the edge")
	}
	if f := findRule(fs, "QR602"); f == nil {
		t.Errorf("want QR602, got %+v", fs)
	}
}

func TestProbeContextCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := Probe(ctx, "127.0.0.1:1", Options{Timeout: time.Second}); err == nil {
		t.Fatal("want error for a cancelled context")
	}
}

// ---- helpers ----

func TestParseTarget(t *testing.T) {
	ok := []struct{ in, host, port string }{
		{"example.com", "example.com", "443"},
		{"example.com:8443", "example.com", "8443"},
		{"tls://example.com:444", "example.com", "444"},
		{"https://example.com/", "example.com", "443"},
		{"[::1]:443", "::1", "443"},
		{"[::1]", "::1", "443"},
		{"::1", "::1", "443"},
		{"2001:db8::1", "2001:db8::1", "443"},
		{"[2001:db8::1]:8443", "2001:db8::1", "8443"},
		{"127.0.0.1", "127.0.0.1", "443"},
	}
	for _, tc := range ok {
		h, p, err := parseTarget(tc.in)
		if err != nil || h != tc.host || p != tc.port {
			t.Errorf("parseTarget(%q) = %q, %q, %v; want %q, %q", tc.in, h, p, err, tc.host, tc.port)
		}
	}
	for _, bad := range []string{"", "host:abc", "host:0", "host:70000", ":443"} {
		if _, _, err := parseTarget(bad); err == nil {
			t.Errorf("parseTarget(%q) should fail", bad)
		}
	}
}

func TestCDNFromHeaders(t *testing.T) {
	cases := []struct {
		h    http.Header
		want string
	}{
		{http.Header{"Server": {"cloudflare"}}, "Cloudflare"},
		{http.Header{"Cf-Ray": {"x"}}, "Cloudflare"},
		{http.Header{"X-Amz-Cf-Id": {"x"}}, "CloudFront"},
		{http.Header{"Server": {"AkamaiGHost"}}, "Akamai"},
		{http.Header{"X-Served-By": {"cache-sin-1234"}}, "Fastly"},
		{http.Header{"Server": {"gws"}}, "Google front-end"},
		{http.Header{"Server": {"nginx"}}, ""},
	}
	for _, tc := range cases {
		if got, _ := cdnFromHeaders(tc.h); got != tc.want {
			t.Errorf("cdnFromHeaders(%v) = %q, want %q", tc.h, got, tc.want)
		}
	}
}

func TestFirstUse(t *testing.T) {
	dir := t.TempDir()
	old := configDir
	configDir = func() (string, error) { return dir, nil }
	t.Cleanup(func() { configDir = old })
	if !FirstUse() {
		t.Fatal("first call should report first use")
	}
	if FirstUse() {
		t.Fatal("second call should not report first use")
	}
	if Notice() == "" {
		t.Fatal("empty notice")
	}
}

func FuzzParseTarget(f *testing.F) {
	for _, s := range []string{"example.test", "example.test:8443", "[::1]:443", "::1", "https://x", "", ":", "a:b:c"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		host, port, err := parseTarget(s)
		if err == nil && (host == "" || port == "") {
			t.Fatalf("parseTarget(%q) = %q, %q with no error", s, host, port)
		}
	})
}
