package material

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"github.com/Jaisev-Sachdev/qready/internal/model"
	"github.com/Jaisev-Sachdev/qready/internal/ruleset"
)

func TestFindingsRuleForEachKind(t *testing.T) {
	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	edPub, _ := x509.MarshalPKIXPublicKey(edPriv.Public())
	xKey, _ := ecdh.X25519().GenerateKey(rand.Reader)
	xPub, _ := x509.MarshalPKIXPublicKey(xKey.PublicKey())
	p8, _ := x509.MarshalPKCS8PrivateKey(edPriv)
	cases := []struct {
		name string
		src  []byte
		rule string
		alg  string
	}{
		{"ca.crt", pemOf("CERTIFICATE", selfSigned(t, testRSA(t), "Example Root", true)), RuleCertificate, "RSA"},
		{"sign.pub", pemOf("PUBLIC KEY", edPub), RulePublicKey, "Ed25519"},
		{"kex.pem", pemOf("PUBLIC KEY", xPub), RuleKEXKey, "X25519"},
		{"deploy.key", pemOf("PRIVATE KEY", p8), RulePrivateKey, "Ed25519"},
		{"locked.key", pemOf("ENCRYPTED PRIVATE KEY", []byte{0x30, 0}), RulePrivateKey, "unknown"},
		{"trust.jks", []byte{0xFE, 0xED, 0xFE, 0xED, 0, 0, 0, 2}, RuleKeystore, ""},
	}
	rs := ruleset.Default()
	for _, c := range cases {
		fs := Findings("certs/"+c.name, "", Inspect(c.name, c.src))
		if len(fs) != 1 {
			t.Fatalf("%s: %d findings", c.name, len(fs))
		}
		f := fs[0]
		if f.RuleID != c.rule || f.Algorithm != c.alg || f.Tier != model.TierMaterial || f.Material == nil || f.Loc.File != "certs/"+c.name {
			t.Errorf("%s: %+v", c.name, f)
		}
		if err := rs.Apply(&f); err != nil {
			t.Fatal(err)
		}
		// Inventory only: never scored, never a verdict input.
		if f.Status != model.StatusInfo || f.Class != "" || f.Penalisable() || f.IsPositive() {
			t.Errorf("%s: status %s class %q: material must be unscored INFO", c.name, f.Status, f.Class)
		}
	}
}

func TestSummary(t *testing.T) {
	cases := []struct {
		it   Item
		want []string
		not  []string
	}{
		{Item{Kind: KindCertificate, Format: "PEM", Subject: "Example Root", Algorithm: "RSA", Params: "2048", SigAlg: "SHA256-RSA",
			NotAfter: time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC), IsCA: true, SelfSigned: true},
			[]string{`X.509 certificate "Example Root"`, "RSA-2048 key", "signed SHA256-RSA", "valid until 2036-01-01, past 2030", "self-signed CA"}, nil},
		{Item{Kind: KindCertificate, Format: "PEM", Algorithm: "ML-DSA-65", NotAfter: time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC), PQ: true},
			[]string{"ML-DSA-65 key", "valid until 2036-01-01"}, []string{"past 2030"}},
		{Item{Kind: KindCertificate, Format: "PEM", Algorithm: "ECDSA", Params: "P-256", NotAfter: time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)},
			[]string{"valid until 2027-06-01"}, []string{"past 2030"}},
		{Item{Kind: KindPrivateKey, Format: "PEM", Algorithm: "RSA", Params: "2048"}, []string{"private key", "RSA-2048", "unencrypted"}, nil},
		{Item{Kind: KindPrivateKey, Format: "PEM", Encrypted: true}, []string{"private key", "passphrase-protected"}, nil},
		{Item{Kind: KindKeystore, Format: "JKS", Encrypted: true}, []string{"JKS keystore", "contents not inspected"}, nil},
		{Item{Kind: KindPublicKey, Format: "OpenSSH", Algorithm: "Ed25519"}, []string{"SSH public key", "Ed25519"}, nil},
	}
	for i, c := range cases {
		got := Summary(c.it)
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("case %d: %q lacks %q", i, got, w)
			}
		}
		for _, n := range c.not {
			if strings.Contains(got, n) {
				t.Errorf("case %d: %q must not contain %q", i, got, n)
			}
		}
	}
}

// Two certificates with the same key type in one bundle stay apart after
// deduplication: the subject is part of the symbol.
func TestFindingsKeepBundleCertificatesApart(t *testing.T) {
	var src []byte
	src = append(src, pemOf("CERTIFICATE", selfSigned(t, testRSA(t), "one", false))...)
	src = append(src, pemOf("CERTIFICATE", selfSigned(t, testRSA(t), "two", false))...)
	fs := Findings("bundle.pem", "", Inspect("bundle.pem", src))
	if len(fs) != 2 || fs[0].Symbol == fs[1].Symbol || fs[0].Loc.StartLine == fs[1].Loc.StartLine {
		t.Fatalf("bundle findings not distinct: %+v", fs)
	}
}

// A certificate whose subject or issuer says test is test material; a
// word that merely contains "test" (Attestation) is not.
func TestNamesTest(t *testing.T) {
	cases := []struct {
		subject, issuer string
		want            bool
	}{
		{"Test CA (1024 bit)", "", true},
		{"Go platform verifier testing root", "Go platform verifier testing root", true},
		{"wolfssl-aia-test", "wolfssl-aia-test", true},
		{"backend1.svr3.test.signal.org", "", true},
		{"www.example.test", "wolfSSL Untrusted-Anchor Test Intermediate", true},
		{"TEST CA", "", true},
		{"test_user", "", true},
		{"Eric the Young", "Server test cert (512 bit)", true}, // the issuer alone
		{"FrodoKEM-976", "FrodoKEM Test ECC CA", true},

		{"ISRG Root X1", "ISRG Root X1", false}, // tailscale's baked-in roots
		{"Google Hardware Attestation Root", "", false},
		{"Testflight Distribution", "", false},
		{"latest-ca", "Contest Root", false},
		{"testserver.com", "", false}, // one word: rustls's test-ca is caught by its path
		{"UnitTest CA", "", false},
		{"", "", false},
	}
	for _, c := range cases {
		m := &model.MaterialInfo{Kind: "certificate", Subject: c.subject, Issuer: c.issuer}
		if got := NamesTest(m); got != c.want {
			t.Errorf("NamesTest(%q, %q) = %v, want %v", c.subject, c.issuer, got, c.want)
		}
	}
	if NamesTest(nil) {
		t.Error("NamesTest(nil) = true")
	}
}
