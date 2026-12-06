package material

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"math/big"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Jaisev-Sachdev/qready/internal/ruleset"
)

// A header mentioned in a comment does not lend its line to the real block,
// and headers that never close cost linear time, not a rescan each.
func TestPEMStrayAndUnclosedHeaders(t *testing.T) {
	cert := pemOf("CERTIFICATE", selfSigned(t, testRSA(t), "real", false))
	src := append([]byte("# holds -----BEGIN CERTIFICATE----- blocks\n# and -----END CERTIFICATE----- lines\n\n\n"), cert...)
	if it := one(t, "bundle.pem", src); it.Kind != KindCertificate || it.Line != 5 {
		t.Errorf("got %s at line %d, want the certificate at line 5", it.Kind, it.Line)
	}

	const n = 120000 // about 2 MiB, the file size cap
	for name, junk := range map[string][]byte{
		"unclosed":       bytes.Repeat([]byte("-----BEGIN X-----\n"), n),
		"one END at end": append(bytes.Repeat([]byte("-----BEGIN X-----\n"), n), "-----END X-----\n"...),
		"stray ENDs":     bytes.Repeat([]byte("-----BEGIN X-----\n-----END Y-----\n"), n/2),
	} {
		start := time.Now()
		if items := Inspect("junk.pem", junk); len(items) != 0 {
			t.Errorf("%s: %d items from junk", name, len(items))
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("%s: %s for 2 MiB; PEM scanning is not linear", name, d)
		}
	}
}

// An OpenSSH certificate's nonce comes before the key fields.
func TestOpenSSHRSACertificateKeySize(t *testing.T) {
	k := testRSA(t)
	blob := sshBlob([]byte("ssh-rsa-cert-v01@openssh.com"), bytes.Repeat([]byte{7}, 32),
		big.NewInt(int64(k.E)).Bytes(), append([]byte{0}, k.N.Bytes()...))
	src := "ssh-rsa-cert-v01@openssh.com " + base64.StdEncoding.EncodeToString(blob) + " user@example\n"
	it := one(t, "user-cert.pub", []byte(src))
	if it.Kind != KindCertificate || it.Algorithm != "RSA" || it.Params != "2048" {
		t.Errorf("got %+v, want an RSA-2048 certificate", it)
	}
}

func TestSSHKeyInQuotedSource(t *testing.T) {
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	key := "ssh-ed25519 " + base64.StdEncoding.EncodeToString(sshBlob([]byte("ssh-ed25519"), edPub))
	src := "package deploy\n\nconst deployKey = \"" + key + " ci@example\"\n\nvar keys = []string{`" + key + "`}\n"
	items := Inspect("deploy.go", []byte(src))
	if len(items) != 2 || items[0].Algorithm != "Ed25519" || items[0].Line != 3 || items[1].Line != 5 {
		t.Errorf("got %+v, want Ed25519 keys at lines 3 and 5", items)
	}
}

// Windows exports PKCS#12 as BER with indefinite or non-minimal lengths.
func TestKeystoresBER(t *testing.T) {
	for _, src := range [][]byte{
		{0x30, 0x80, 0x02, 0x01, 0x03, 0x30, 0x80, 0, 0, 0, 0},
		{0x30, 0x82, 0x01, 0x00, 0x02, 0x01, 0x03, 0x30},
	} {
		if it := one(t, "client.pfx", src); it.Kind != KindKeystore || it.Format != "PKCS12" {
			t.Errorf("% x: %+v", src[:4], it)
		}
		if items := Inspect("data.der", src); len(items) != 0 {
			t.Errorf("% x under .der: %+v", src[:4], items)
		}
	}
	if items := Inspect("client.pfx", []byte{0x30, 0x80, 0x02, 0x01, 0x02}); len(items) != 0 {
		t.Errorf("version 2 is not PFX: %+v", items)
	}
}

func TestNameTruncatesOnRuneBoundary(t *testing.T) {
	got := name(pkix.Name{CommonName: strings.Repeat("a", 119) + "é"})
	if !utf8.ValidString(got) || got != strings.Repeat("a", 119) {
		t.Errorf("got %q (%d bytes)", got, len(got))
	}
}

func TestPGPAndDERKeys(t *testing.T) {
	armor := func(kind string) string {
		return "-----BEGIN PGP " + kind + " BLOCK-----\n\nlQOYBF0AAAA=\n=abcd\n-----END PGP " + kind + " BLOCK-----\n"
	}
	items := Inspect("signing.key", []byte(armor("PRIVATE KEY")+armor("PUBLIC KEY")))
	if len(items) != 2 || items[0].Kind != KindPrivateKey || items[0].Format != "PGP" || items[0].Line != 1 ||
		items[1].Kind != KindPublicKey || items[1].Format != "PGP" || items[1].Line != 6 {
		t.Fatalf("PGP blocks: %+v", items)
	}
	if s := Summary(items[0]); !strings.Contains(s, "protection not checked") {
		t.Errorf("PGP private key summary %q", s)
	}

	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p8, _ := x509.MarshalPKCS8PrivateKey(edPriv)
	sec1, _ := x509.MarshalECPrivateKey(ecKey)
	enc, _ := asn1.Marshal(struct {
		Algorithm pkix.AlgorithmIdentifier
		Data      []byte
	}{pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}}, []byte{1, 2, 3}})
	for _, c := range []struct {
		der       []byte
		alg, prm  string
		encrypted bool
	}{
		{p8, "Ed25519", "", false},
		{x509.MarshalPKCS1PrivateKey(testRSA(t)), "RSA", "2048", false},
		{sec1, "ECDSA", "P-256", false},
		{enc, "", "", true},
	} {
		it := one(t, "tls.key", c.der)
		if it.Kind != KindPrivateKey || it.Format != "DER" || it.Algorithm != c.alg || it.Params != c.prm || it.Encrypted != c.encrypted {
			t.Errorf("DER key: %+v, want %s %s encrypted=%v", it, c.alg, c.prm, c.encrypted)
		}
	}

	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "req"}}, ecKey)
	if err != nil {
		t.Fatal(err)
	}
	if it := one(t, "req.csr", csr); it.Kind != KindCSR || it.Format != "DER" || it.Subject != "req" || it.Algorithm != "ECDSA" {
		t.Errorf("DER CSR: %+v", it)
	}
}

// A cross-signed intermediate appears twice with one subject and key.
func TestCrossSignedCertificatesStayApart(t *testing.T) {
	na := time.Date(2030, 6, 1, 0, 0, 0, 0, time.UTC)
	fs := Findings("chain.pem", "", []Item{
		{Kind: KindCertificate, Format: "PEM", Subject: "R3", Issuer: "ISRG Root X1", Algorithm: "RSA", Params: "2048", NotAfter: na, Line: 1},
		{Kind: KindCertificate, Format: "PEM", Subject: "R3", Issuer: "DST Root CA X3", Algorithm: "RSA", Params: "2048", NotAfter: na, Line: 30},
	})
	if fs[0].DedupeKey() == fs[1].DedupeKey() || fs[0].ComputeFingerprint() == fs[1].ComputeFingerprint() {
		t.Errorf("cross-signed certificates merge: %q", fs[0].Symbol)
	}
}

// An algorithm qready cannot name is not called classical.
func TestUnrecognisedAlgorithmTitles(t *testing.T) {
	rs := ruleset.Default()
	for _, c := range []struct {
		it    Item
		title string
	}{
		{Item{Kind: KindCertificate, Format: "PEM", Algorithm: "unknown (2.16.840.1.114027.80.8.1.1)"}, "Certificate with an unrecognised key algorithm"},
		{Item{Kind: KindPublicKey, Format: "PGP"}, "Public key with an unrecognised algorithm"},
		{Item{Kind: KindPublicKey, Format: "PEM", Algorithm: "RSA", Params: "2048"}, "Classical public key (RSA / EC / EdDSA / DSA)"},
	} {
		f := Findings("k.pem", "", []Item{c.it})[0]
		if err := rs.Apply(&f); err != nil {
			t.Fatal(err)
		}
		if f.Title != c.title || f.Message != c.title {
			t.Errorf("%s: title %q message %q, want %q", c.it.Algorithm, f.Title, f.Message, c.title)
		}
	}
}
