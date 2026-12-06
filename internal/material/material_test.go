package material

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// All key material is generated at run time: nothing secret is committed.

var (
	rsaOnce sync.Once
	rsaKey  *rsa.PrivateKey
)

func testRSA(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	rsaOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		rsaKey = k
	})
	return rsaKey
}

func selfSigned(t *testing.T, priv crypto.Signer, cn string, ca bool) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC),
		IsCA:                  ca,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func pemOf(typ string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

func one(t *testing.T, name string, src []byte) Item {
	t.Helper()
	items := Inspect(name, src)
	if len(items) != 1 {
		t.Fatalf("Inspect(%s) = %d items, want 1: %+v", name, len(items), items)
	}
	return items[0]
}

func TestCertificates(t *testing.T) {
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	mlKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name       string
		priv       crypto.Signer
		alg, param string
		sig        string
		pq         bool
	}{
		{"rsa", testRSA(t), "RSA", "2048", "SHA256-RSA", false},
		{"ecdsa", ecKey, "ECDSA", "P-256", "ECDSA-SHA256", false},
		{"ed25519", edKey, "Ed25519", "", "Ed25519", false},
		{"mldsa", mlKey, "ML-DSA-65", "", "ML-DSA-65", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			der := selfSigned(t, c.priv, "test "+c.name, true)
			src := append([]byte("# a comment\n\n"), pemOf("CERTIFICATE", der)...)
			it := one(t, "ca.pem", src)
			if it.Kind != KindCertificate || it.Format != "PEM" || it.Line != 3 {
				t.Errorf("kind/format/line = %s/%s/%d", it.Kind, it.Format, it.Line)
			}
			if it.Algorithm != c.alg || it.Params != c.param || it.PQ != c.pq {
				t.Errorf("alg = %q %q pq=%v, want %q %q %v", it.Algorithm, it.Params, it.PQ, c.alg, c.param, c.pq)
			}
			if !strings.EqualFold(it.SigAlg, c.sig) {
				t.Errorf("sig = %q, want %q", it.SigAlg, c.sig)
			}
			if it.Subject != "test "+c.name || !it.SelfSigned || !it.IsCA {
				t.Errorf("subject %q selfSigned %v ca %v", it.Subject, it.SelfSigned, it.IsCA)
			}
			if it.NotAfter.Year() != 2036 {
				t.Errorf("notAfter = %v", it.NotAfter)
			}
			// DER form of the same certificate.
			d := one(t, "ca.der", der)
			if d.Format != "DER" || d.Algorithm != c.alg || d.Line != 0 {
				t.Errorf("DER: %+v", d)
			}
		})
	}
}

func TestChainAndPublicKeys(t *testing.T) {
	ecKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	xKey, _ := ecdh.X25519().GenerateKey(rand.Reader)
	ecPub, _ := x509.MarshalPKIXPublicKey(&ecKey.PublicKey)
	xPub, _ := x509.MarshalPKIXPublicKey(xKey.PublicKey())
	var src bytes.Buffer
	src.Write(pemOf("CERTIFICATE", selfSigned(t, testRSA(t), "leaf", false)))
	src.Write(pemOf("PUBLIC KEY", ecPub))
	src.Write(pemOf("RSA PUBLIC KEY", x509.MarshalPKCS1PublicKey(&testRSA(t).PublicKey)))
	src.Write(pemOf("PUBLIC KEY", xPub))
	src.Write(pemOf("UNRELATED THING", []byte{1, 2, 3}))
	items := Inspect("bundle.pem", src.Bytes())
	got := make([]string, len(items))
	for i, it := range items {
		got[i] = fmt.Sprintf("%s %s %s @%d", it.Kind, it.Algorithm, it.Params, it.Line)
	}
	want := []string{"certificate RSA 2048 @1", "public-key ECDSA P-384 @", "public-key RSA 2048 @", "public-key X25519  @"}
	if len(got) != len(want) {
		t.Fatalf("got %q", got)
	}
	for i := range want {
		if !strings.HasPrefix(got[i], want[i]) {
			t.Errorf("item %d = %q, want prefix %q", i, got[i], want[i])
		}
	}
	for i := 1; i < len(items); i++ {
		if items[i].Line <= items[i-1].Line {
			t.Errorf("lines not increasing: %d then %d", items[i-1].Line, items[i].Line)
		}
	}
}

func TestPQKeysByOID(t *testing.T) {
	spkiOf := func(oid string) []byte {
		var o asn1.ObjectIdentifier
		for _, p := range strings.Split(oid, ".") {
			n, err := strconv.Atoi(p)
			if err != nil {
				t.Fatal(err)
			}
			o = append(o, n)
		}
		der, err := asn1.Marshal(struct {
			Algorithm pkix.AlgorithmIdentifier
			PublicKey asn1.BitString
		}{pkix.AlgorithmIdentifier{Algorithm: o}, asn1.BitString{Bytes: make([]byte, 32), BitLength: 256}})
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	for oid, want := range map[string]string{
		"2.16.840.1.101.3.4.4.2":  "ML-KEM-768",
		"2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
		"1.3.101.113":             "Ed448",
		"1.2.3.4":                 "unknown (1.2.3.4)",
	} {
		it := one(t, "k.pem", pemOf("PUBLIC KEY", spkiOf(oid)))
		if it.Algorithm != want || it.PQ != isPQ(want) {
			t.Errorf("%s: got %q pq=%v, want %q", oid, it.Algorithm, it.PQ, want)
		}
	}
}

func TestPrivateKeysNeverCarryKeyBytes(t *testing.T) {
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecDER, _ := x509.MarshalECPrivateKey(ecKey)
	p8, _ := x509.MarshalPKCS8PrivateKey(testRSA(t))
	encrypted := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY",
		Headers: map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-128-CBC,00"}, Bytes: []byte{1, 2, 3}})
	cases := []struct {
		src       []byte
		alg, prm  string
		encrypted bool
	}{
		{pemOf("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(testRSA(t))), "RSA", "2048", false},
		{pemOf("EC PRIVATE KEY", ecDER), "ECDSA", "", false},
		{pemOf("PRIVATE KEY", p8), "RSA", "2048", false},
		{pemOf("ENCRYPTED PRIVATE KEY", []byte{0x30, 0}), "", "", true},
		{encrypted, "RSA", "", true},
		{pemOf("DSA PRIVATE KEY", []byte{0x30, 0}), "DSA", "", false},
	}
	for i, c := range cases {
		it := one(t, "server.key", c.src)
		if it.Kind != KindPrivateKey || it.Algorithm != c.alg || it.Params != c.prm || it.Encrypted != c.encrypted {
			t.Errorf("case %d: %+v", i, it)
		}
		// No field may carry any run of the key's base64 body.
		body := string(c.src[bytes.IndexByte(c.src, '\n')+1:])
		dump := fmt.Sprintf("%+v", it)
		for _, ln := range strings.Split(body, "\n") {
			if len(ln) >= 16 && !strings.HasPrefix(ln, "-----") && !strings.Contains(ln, ":") && strings.Contains(dump, ln[:16]) {
				t.Errorf("case %d: item echoes key bytes", i)
			}
		}
	}
}

func sshBlob(parts ...[]byte) []byte {
	var b bytes.Buffer
	for _, p := range parts {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(p)))
		b.Write(n[:])
		b.Write(p)
	}
	return b.Bytes()
}

func TestSSHPublicKeys(t *testing.T) {
	k := testRSA(t)
	rsaBlob := sshBlob([]byte("ssh-rsa"), big.NewInt(int64(k.E)).Bytes(), append([]byte{0}, k.N.Bytes()...))
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	edBlob := sshBlob([]byte("ssh-ed25519"), edPub)
	ecBlob := sshBlob([]byte("ecdsa-sha2-nistp384"), []byte("nistp384"), []byte{4, 1, 2})
	src := "# keys\n" +
		"ssh-rsa " + base64.StdEncoding.EncodeToString(rsaBlob) + " alice@example\n" +
		`from="10.0.0.0/8" ssh-ed25519 ` + base64.StdEncoding.EncodeToString(edBlob) + "\n" +
		"host.example ecdsa-sha2-nistp384 " + base64.StdEncoding.EncodeToString(ecBlob) + "\n" +
		// The blob names a different type than the line: not a key.
		"ssh-rsa " + base64.StdEncoding.EncodeToString(edBlob) + "\n" +
		"ssh-rsa is mentioned in prose AAAA but this is not a key\n"
	items := Inspect("authorized_keys", []byte(src))
	if len(items) != 3 {
		t.Fatalf("got %d items: %+v", len(items), items)
	}
	want := []struct {
		alg, prm string
		line     int
	}{{"RSA", "2048", 2}, {"Ed25519", "", 3}, {"ECDSA", "P-384", 4}}
	for i, w := range want {
		it := items[i]
		if it.Kind != KindPublicKey || it.Format != "OpenSSH" || it.Algorithm != w.alg || it.Params != w.prm || it.Line != w.line {
			t.Errorf("item %d = %+v, want %+v", i, it, w)
		}
	}
}

func TestOpenSSHPrivateKeyTypeOnly(t *testing.T) {
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	pub := sshBlob([]byte("ssh-ed25519"), edPub)
	for _, cipher := range []string{"none", "aes256-ctr"} {
		body := []byte("openssh-key-v1\x00")
		body = append(body, sshBlob([]byte(cipher), []byte("none"), nil)...)
		body = append(body, 0, 0, 0, 1)
		body = append(body, sshBlob(pub)...)
		body = append(body, sshBlob([]byte("private part, never decoded"))...)
		it := one(t, "id_ed25519", pemOf("OPENSSH PRIVATE KEY", body))
		if it.Algorithm != "Ed25519" || it.Encrypted != (cipher != "none") {
			t.Errorf("%s: %+v", cipher, it)
		}
	}
}

func TestKeystores(t *testing.T) {
	pfx, _ := asn1.Marshal(struct {
		Version  int
		AuthSafe asn1.RawValue
	}{3, asn1.RawValue{Tag: asn1.TagSequence, Class: asn1.ClassUniversal, IsCompound: true, Bytes: []byte{}}})
	cases := []struct {
		name   string
		src    []byte
		format string
	}{
		{"keystore.jks", []byte{0xFE, 0xED, 0xFE, 0xED, 0, 0, 0, 2}, "JKS"},
		{"anything.bin", []byte{0xCE, 0xCE, 0xCE, 0xCE, 0, 0, 0, 2}, "JCEKS"},
		{"client.p12", pfx, "PKCS12"},
	}
	for _, c := range cases {
		it := one(t, c.name, c.src)
		if it.Kind != KindKeystore || it.Format != c.format || !it.Encrypted {
			t.Errorf("%s: %+v", c.name, it)
		}
	}
	// A PKCS#12-shaped blob is only a keystore under a keystore extension.
	if items := Inspect("data.der", pfx); len(items) != 0 {
		t.Errorf("data.der: %+v", items)
	}
}

func TestNotMaterial(t *testing.T) {
	for name, src := range map[string]string{
		"README.md":   "Use -----BEGIN CERTIFICATE----- blocks.\n",
		"broken.pem":  "-----BEGIN CERTIFICATE-----\nnot base64 at all!\n-----END CERTIFICATE-----\n",
		"garbage.crt": "\x01\x02\x03",
		"empty.pub":   "",
	} {
		if items := Inspect(name, []byte(src)); len(items) != 0 {
			t.Errorf("%s: %+v", name, items)
		}
	}
}

func TestIsCandidate(t *testing.T) {
	for name, want := range map[string]bool{
		"server.pem": true, "CA.CRT": true, "id_rsa": true, "id_ed25519": true, "authorized_keys": true,
		"id_rsa.pub": true, "store.jks": true, "client.p12": true, "main.go": false, "id_rsa_backup": false,
		"notes.txt": false,
	} {
		if got := IsCandidate(name); got != want {
			t.Errorf("IsCandidate(%q) = %v, want %v", name, got, want)
		}
	}
}

func FuzzInspect(f *testing.F) {
	f.Add("a.pem", []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"))
	f.Add("authorized_keys", []byte("ssh-rsa AAAAB3NzaC1yc2E= x\n"))
	f.Add("k.jks", []byte{0xFE, 0xED, 0xFE, 0xED})
	f.Add("k.p12", []byte{0x30, 0x03, 0x02, 0x01, 0x03})
	f.Fuzz(func(t *testing.T, name string, src []byte) {
		for _, it := range Inspect(name, src) {
			if it.Kind == "" {
				t.Fatalf("item without kind: %+v", it)
			}
		}
	})
}
