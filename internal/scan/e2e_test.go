package scan

import (
	"bytes"
	"context"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Jaisev-Sachdev/qready/internal/detect/java"
	"github.com/Jaisev-Sachdev/qready/internal/detect/python"
	"github.com/Jaisev-Sachdev/qready/internal/model"
	"github.com/Jaisev-Sachdev/qready/internal/report/cbom"
	jsonrep "github.com/Jaisev-Sachdev/qready/internal/report/json"
	"github.com/Jaisev-Sachdev/qready/internal/report/markdown"
	"github.com/Jaisev-Sachdev/qready/internal/report/sarif"
	"github.com/Jaisev-Sachdev/qready/internal/report/term"
	"github.com/Jaisev-Sachdev/qready/internal/ruleset"
)

var update = flag.Bool("update", false, "rewrite golden files in testdata/e2e/golden")

const (
	sampleDir = "../../testdata/e2e/sample"
	goldenDir = "../../testdata/e2e/golden"
)

func sampleOpts(workers int) Options {
	return Options{
		Root:        sampleDir,
		Workers:     workers,
		Now:         time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC),
		ToolVersion: "test",
		Target:      model.Target{Name: "sample", Path: "testdata/e2e/sample"},
	}
}

func needAST(t *testing.T) {
	t.Helper()
	if !python.Available() || !java.Available() {
		t.Skip("golden files assume the tree-sitter AST tier (build with CGO_ENABLED=1)")
	}
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join(goldenDir, name)
	if *update {
		if err := os.MkdirAll(goldenDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run `go test ./internal/scan -update` to create it)", err)
	}
	want = bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n"))
	if !bytes.Equal(got, want) {
		gl, wl := strings.Split(string(got), "\n"), strings.Split(string(want), "\n")
		for i := 0; i < len(gl) || i < len(wl); i++ {
			var g, w string
			if i < len(gl) {
				g = gl[i]
			}
			if i < len(wl) {
				w = wl[i]
			}
			if g != w {
				t.Fatalf("%s differs at line %d\n got: %s\nwant: %s\n(run `go test ./internal/scan -update` if the change is intended)", name, i+1, g, w)
			}
		}
	}
}

func TestGoldenSample(t *testing.T) {
	needAST(t)
	res, err := Run(context.Background(), sampleOpts(4))
	if err != nil {
		t.Fatal(err)
	}
	rs := ruleset.Default()
	render := map[string]func(*bytes.Buffer) error{
		"sample.json":     func(b *bytes.Buffer) error { return jsonrep.Write(b, res) },
		"sample.sarif":    func(b *bytes.Buffer) error { return sarif.Write(b, res, rs, sarif.Options{Category: "qready"}) },
		"sample.cdx.json": func(b *bytes.Buffer) error { return cbom.Write(b, res, "1.6") },
		"sample.txt":      func(b *bytes.Buffer) error { return term.Write(b, res, term.Options{}) },
		"sample.md":       func(b *bytes.Buffer) error { return markdown.Write(b, res, markdown.Options{}) },
	}
	for name, fn := range render {
		t.Run(name, func(t *testing.T) {
			var b bytes.Buffer
			if err := fn(&b); err != nil {
				t.Fatal(err)
			}
			golden(t, name, b.Bytes())
		})
	}
}

// The sample is built so each behaviour below shows up exactly once; the
// golden files pin the details, this test pins the intent.
func TestSampleBehaviour(t *testing.T) {
	needAST(t)
	res, err := Run(context.Background(), sampleOpts(1))
	if err != nil {
		t.Fatal(err)
	}
	find := func(rule, file string) *model.Finding {
		for i := range res.Findings {
			if res.Findings[i].RuleID == rule && res.Findings[i].Loc.File == file {
				return &res.Findings[i]
			}
		}
		return nil
	}
	cases := []struct {
		rule, file string
		check      func(*model.Finding) bool
		why        string
	}{
		{"QR500", "go.mod", func(f *model.Finding) bool { return f.Overridden }, "Go 1.24 hybrid default is overridden by the CurvePreferences pin"},
		{"QR301", "internal/tlsconf/client.go", func(f *model.Finding) bool { return !f.Hidden && !f.Suppressed }, "classical CurvePreferences pin is reported"},
		{"QR201", "internal/release/sign.go", func(f *model.Finding) bool { return f.Class == model.ClassSIGLongLived }, "release signing is long-lived"},
		{"QR200", "internal/auth/jwt.go", func(f *model.Finding) bool { return !f.Penalisable() }, "JWT RS256 has no PQ replacement yet, so it is not scored"},
		{"QR100", "internal/wrap/wrap.go", func(f *model.Finding) bool { return f.Exposure == model.ExposureHNDL }, "RSA-OAEP key wrap is HNDL"},
		{"QR101", "internal/wrap/wrap.go", func(f *model.Finding) bool { return f.Suppressed && strings.Contains(f.SuppressReason, "legacy peer") }, "inline qready:ignore with reason"},
		{"QR110", "scripts/keygen.py", func(f *model.Finding) bool { return f.Suppressed && strings.Contains(f.SuppressReason, "dev-only") }, ".qready.yml path ignore"},
		{"QR201", "internal/auth/jwt_test.go", func(f *model.Finding) bool { return f.Hidden && f.Context == model.CtxTest }, "test code is hidden"},
		{"QR110", "vendor/github.com/legacy/rsautil/rsa.go", func(f *model.Finding) bool { return f.Hidden && f.Context == model.CtxVendor }, "vendored code is hidden"},
		{"QR201", "java/src/main/java/com/example/Tokens.java", func(f *model.Finding) bool { return f.Tier == model.TierAST }, "Java via tree-sitter"},
		{"QR301", "web/src/server.ts", func(f *model.Finding) bool { return f.Tier == model.TierLexical }, "TypeScript via the lexical tier"},
		{"QR503", "Dockerfile", func(f *model.Finding) bool { return true }, "debian:bookworm runtime ships OpenSSL 3.0"},
	}
	for _, c := range cases {
		f := find(c.rule, c.file)
		if f == nil {
			t.Errorf("missing %s in %s (%s)", c.rule, c.file, c.why)
			continue
		}
		if !c.check(f) {
			t.Errorf("%s %s: %s; got %+v", c.rule, c.file, c.why, *f)
		}
	}
	if res.Score.KEX.State != "at risk" {
		t.Errorf("KEX verdict = %+v", res.Score.KEX)
	}
	var deps int
	for _, f := range res.Findings {
		if strings.HasPrefix(f.RuleID, "QR40") {
			deps++
		}
	}
	if deps == 0 {
		t.Error("expected dependency findings from go.mod and web/package.json")
	}
}

func TestDeterministicAcrossWorkers(t *testing.T) {
	a, err := Run(context.Background(), sampleOpts(1))
	if err != nil {
		t.Fatal(err)
	}
	b, err := Run(context.Background(), sampleOpts(8))
	if err != nil {
		t.Fatal(err)
	}
	var ab, bb bytes.Buffer
	_ = jsonrep.Write(&ab, a)
	_ = jsonrep.Write(&bb, b)
	if !bytes.Equal(ab.Bytes(), bb.Bytes()) {
		t.Fatal("output depends on worker count")
	}
}

func TestNoRepoConfigIgnoresSuppressions(t *testing.T) {
	o := sampleOpts(2)
	o.NoRepoConfig = true
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		if f.Suppressed {
			t.Errorf("--no-repo-config must ignore .qready.yml and inline directives: %s %s", f.RuleID, f.Loc.File)
		}
	}
}

// A source file that embeds a PEM private key: the scan may report crypto
// calls in it, but no report may echo the key body.
func TestNeverEchoesKeyMaterial(t *testing.T) {
	dir := t.TempDir()
	body := "TUlJRXZRSUJBREFOQmdrcWhraUc5dzBCQVFFRkFBU0NCS2N3Z2dTakFnRUFBb0lCQVFDN3RoaXNpc25vdGFyZWFsa2V5"
	src := "package keys\n\nimport (\n\t\"crypto/x509\"\n\t\"encoding/pem\"\n)\n\nconst devKey = `-----BEGIN PRIVATE KEY-----\n" + body + "\n-----END PRIVATE KEY-----`\n\nfunc Load() (any, error) {\n\tb, _ := pem.Decode([]byte(devKey))\n\treturn x509.ParsePKCS8PrivateKey(b.Bytes)\n}\n"
	if err := os.WriteFile(filepath.Join(dir, "keys.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := Run(context.Background(), Options{Root: dir, Workers: 1, ToolVersion: "test", IncludeTests: true})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	_ = jsonrep.Write(&out, res)
	_ = sarif.Write(&out, res, ruleset.Default(), sarif.Options{})
	_ = term.Write(&out, res, term.Options{Verbose: true})
	_ = markdown.Write(&out, res, markdown.Options{})
	_ = cbom.Write(&out, res, "1.6")
	if bytes.Contains(out.Bytes(), []byte(body[:24])) {
		t.Fatal("report echoes private key material")
	}
	noticed := false
	for _, n := range res.Notices {
		if strings.Contains(n, "possible private key material in keys.go") {
			noticed = true
		}
	}
	if !noticed {
		t.Errorf("expected a private-key notice, got %v", res.Notices)
	}
}

func TestRedactKeyMaterial(t *testing.T) {
	src := []byte("a\n-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----\nrsa.GenerateKey(r, 2048)\n")
	fs := []model.Finding{
		{Loc: model.Location{StartLine: 3, Snippet: "MIIabc"}},
		{Loc: model.Location{StartLine: 5, Snippet: "rsa.GenerateKey(r, 2048)"}},
		{Loc: model.Location{StartLine: 6, Snippet: strings.Repeat("A", 48)}},
	}
	redactKeyMaterial(src, fs)
	if fs[0].Loc.Snippet != Redacted || fs[2].Loc.Snippet != Redacted {
		t.Errorf("key lines must be redacted: %+v", fs)
	}
	if fs[1].Loc.Snippet != "rsa.GenerateKey(r, 2048)" {
		t.Errorf("ordinary code after the block must stay: %q", fs[1].Loc.Snippet)
	}
}
