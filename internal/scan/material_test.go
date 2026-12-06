package scan

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Jaisev-Sachdev/qready/internal/model"
	"github.com/Jaisev-Sachdev/qready/internal/report/cbom"
	"github.com/Jaisev-Sachdev/qready/internal/report/html"
	jsonrep "github.com/Jaisev-Sachdev/qready/internal/report/json"
	"github.com/Jaisev-Sachdev/qready/internal/report/markdown"
	"github.com/Jaisev-Sachdev/qready/internal/report/sarif"
	"github.com/Jaisev-Sachdev/qready/internal/report/term"
	"github.com/Jaisev-Sachdev/qready/internal/ruleset"
)

// All keys below are generated at run time: nothing secret is committed.

func writeFiles(t *testing.T, dir string, files map[string][]byte) {
	t.Helper()
	for rel, b := range files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func certPEM(t *testing.T, priv crypto.Signer, cn string) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(7),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func sshString(b []byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, uint32(len(b)))
	return append(out, b...)
}

// The baseline is at risk on both sides, so an unchanged score means
// something: a material rule that leaked into scoring would move it.
const (
	baseGoMod = "module x\n\ngo 1.25\n\ngodebug tlsmlkem=0\n"
	baseMain  = `package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
)

func main() {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	_, _ = rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, make([]byte, 32))
	_, _ = tls.Dial("tcp", "example.com:443", &tls.Config{})
}
`
)

// TestMaterialInventory scans a repository with keys, certificates and a
// keystore next to the same repository without them: the material shows up
// as inventory, the score and both verdicts do not move, and no report
// carries a byte of the private key.
func TestMaterialInventory(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	mlKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	xKey, _ := ecdh.X25519().GenerateKey(rand.Reader)
	xDER, _ := x509.MarshalPKIXPublicKey(xKey.PublicKey())
	p8, err := x509.MarshalPKCS8PrivateKey(edPriv)
	if err != nil {
		t.Fatal(err)
	}
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p8})
	sshPub := "ssh-ed25519 " + base64.StdEncoding.EncodeToString(append(sshString([]byte("ssh-ed25519")), sshString(edPub)...)) + " deploy@ci\n"

	base := map[string][]byte{
		"go.mod":                  []byte(baseGoMod),
		"main.go":                 []byte(baseMain),
		"internal/tlsconf/ca.go":  []byte("package tlsconf\n\nconst RootCA = ``\n"),
		"docs/README.txt":         []byte("nothing here\n"),
		"internal/tlsconf/doc.go": []byte("package tlsconf\n"),
	}
	withMat := map[string][]byte{
		"certs/server.crt":        certPEM(t, rsaKey, "api.example.test"),
		"certs/pq-root.pem":       certPEM(t, mlKey, "PQ Root"),
		"deploy/id_ed25519.pub":   []byte(sshPub),
		"config/kex.pem":          pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: xDER}),
		"secrets/deploy.key":      privPEM,
		"conf/truststore.jks":     {0xFE, 0xED, 0xFE, 0xED, 0, 0, 0, 2, 0, 0, 0, 0},
		"testdata/fixture.pem":    certPEM(t, rsaKey, "fixture"),
		"internal/tlsconf/ca.go":  []byte("package tlsconf\n\nconst RootCA = `\n" + string(certPEM(t, rsaKey, "Embedded Root")) + "`\n"),
		"internal/tlsconf/doc.go": []byte("package tlsconf\n"),
	}
	for k, v := range base {
		if _, ok := withMat[k]; !ok {
			withMat[k] = v
		}
	}
	run := func(files map[string][]byte) *model.Result {
		dir := t.TempDir()
		writeFiles(t, dir, files)
		res, err := Run(context.Background(), Options{Root: dir, Workers: 2, ToolVersion: "test", Now: time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	before, after := run(base), run(withMat)

	if before.Score.Score >= 100 || before.Score.KEX.State != "at risk" || before.Score.SIG.State == "not observed" {
		t.Fatalf("baseline should be at risk on both sides: %d %+v %+v", before.Score.Score, before.Score.KEX, before.Score.SIG)
	}
	if !reflect.DeepEqual(before.Score, after.Score) {
		t.Errorf("material changed the score:\nbefore %+v\nafter  %+v", before.Score, after.Score)
	}

	got := map[string][]string{}
	for _, f := range after.Findings {
		if f.Tier != model.TierMaterial {
			continue
		}
		if f.Status != model.StatusInfo || f.Class != "" {
			t.Errorf("%s %s: status %s class %q, want unscored INFO", f.RuleID, f.Loc.File, f.Status, f.Class)
		}
		if f.Loc.Snippet == Redacted || f.Loc.Snippet == "" {
			t.Errorf("%s %s: snippet %q, want the parsed summary", f.RuleID, f.Loc.File, f.Loc.Snippet)
		}
		if f.Hidden {
			got["hidden"] = append(got["hidden"], f.Loc.File)
			continue
		}
		got[f.RuleID] = append(got[f.RuleID], f.Loc.File)
	}
	want := map[string][]string{
		"QR700":  {"certs/server.crt", "internal/tlsconf/ca.go"},
		"QR701":  {"deploy/id_ed25519.pub"},
		"QR702":  {"config/kex.pem"},
		"QR703":  {"secrets/deploy.key"},
		"QR704":  {"conf/truststore.jks"},
		"QR705":  {"certs/pq-root.pem"},
		"hidden": {"testdata/fixture.pem"},
	}
	for rule, files := range want {
		g := strings.Join(got[rule], ",")
		for _, f := range files {
			if !strings.Contains(g, f) {
				t.Errorf("%s: want %s, got %q", rule, f, g)
			}
		}
		if len(got[rule]) != len(files) {
			t.Errorf("%s: got %q, want %q", rule, got[rule], files)
		}
	}
	for _, f := range after.Findings {
		if f.Tier == model.TierMaterial && f.Loc.File == "internal/tlsconf/ca.go" {
			if f.Language != "go" || f.Loc.StartLine != 4 || f.Context != model.CtxProd {
				t.Errorf("embedded certificate: lang %q line %d ctx %s", f.Language, f.Loc.StartLine, f.Context)
			}
		}
	}

	// No report may echo the private key. Every line of its base64 body is
	// checked, in every format.
	var out bytes.Buffer
	_ = jsonrep.Write(&out, after)
	_ = sarif.Write(&out, after, ruleset.Default(), sarif.Options{})
	_ = term.Write(&out, after, term.Options{Verbose: true})
	_ = markdown.Write(&out, after, markdown.Options{})
	_ = html.Write(&out, after)
	_ = cbom.Write(&out, after, cbom.Spec16)
	_ = cbom.Write(&out, after, cbom.Spec17)
	for _, ln := range strings.Split(string(privPEM), "\n") {
		if len(ln) >= 24 && !strings.HasPrefix(ln, "-----") && bytes.Contains(out.Bytes(), []byte(ln[:24])) {
			t.Fatal("a report echoes private key material")
		}
	}
	if !strings.Contains(out.String(), "KEYS AND CERTIFICATES") {
		t.Error("terminal report lacks the keys and certificates section")
	}
}

// Identical keys in one file merge into one finding; every line survives,
// in the finding and in the CBOM evidence.
func TestMaterialMergedKeysKeepEveryLine(t *testing.T) {
	var src string
	for _, who := range []string{"alice@ci", "bob@ci"} {
		pub, _, _ := ed25519.GenerateKey(rand.Reader)
		src += "ssh-ed25519 " + base64.StdEncoding.EncodeToString(append(sshString([]byte("ssh-ed25519")), sshString(pub)...)) + " " + who + "\n"
	}
	dir := t.TempDir()
	writeFiles(t, dir, map[string][]byte{"deploy/authorized_keys": []byte(src)})
	res, err := Run(context.Background(), Options{Root: dir, Workers: 1, ToolVersion: "test"})
	if err != nil {
		t.Fatal(err)
	}
	var keys []model.Finding
	for _, f := range res.Findings {
		if f.RuleID == "QR701" {
			keys = append(keys, f)
		}
	}
	if len(keys) != 1 || !reflect.DeepEqual(keys[0].Lines, []int{1, 2}) {
		t.Fatalf("want one QR701 finding on lines 1 and 2, got %+v", keys)
	}
	out, err := cbom.Marshal(res, cbom.Spec17)
	if err != nil {
		t.Fatal(err)
	}
	if n := bytes.Count(out, []byte(`"location": "deploy/authorized_keys"`)); n < 4 {
		// two on the key component, two on the Ed25519 algorithm asset
		t.Errorf("CBOM has %d occurrences of deploy/authorized_keys, want 4", n)
	}
	var b bytes.Buffer
	_ = term.Write(&b, res, term.Options{})
	if !strings.Contains(b.String(), "deploy/authorized_keys:1 (+1)") {
		t.Errorf("terminal does not show the merged line:\n%s", b.String())
	}
}
