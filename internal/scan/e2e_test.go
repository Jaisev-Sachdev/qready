package scan

import (
	"bytes"
	"context"
	"flag"
	"os"
	"path/filepath"
	"slices"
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
		"sample.json":         func(b *bytes.Buffer) error { return jsonrep.Write(b, res) },
		"sample.sarif":        func(b *bytes.Buffer) error { return sarif.Write(b, res, rs, sarif.Options{Category: "qready"}) },
		"sample.cdx.json":     func(b *bytes.Buffer) error { return cbom.Write(b, res, "1.6") },
		"sample.cdx-1.7.json": func(b *bytes.Buffer) error { return cbom.Write(b, res, "1.7") },
		"sample.txt":          func(b *bytes.Buffer) error { return term.Write(b, res, term.Options{}) },
		"sample.md":           func(b *bytes.Buffer) error { return markdown.Write(b, res, markdown.Options{}) },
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
	rs := ruleset.Default()
	render := map[string]func(*bytes.Buffer, *model.Result) error{
		"json": func(w *bytes.Buffer, r *model.Result) error { return jsonrep.Write(w, r) },
		"sarif": func(w *bytes.Buffer, r *model.Result) error {
			return sarif.Write(w, r, rs, sarif.Options{Category: "qready"})
		},
		"cbom-1.6": func(w *bytes.Buffer, r *model.Result) error { return cbom.Write(w, r, "1.6") },
		"cbom-1.7": func(w *bytes.Buffer, r *model.Result) error { return cbom.Write(w, r, "1.7") },
	}
	for name, fn := range render {
		var ab, bb bytes.Buffer
		if err := fn(&ab, a); err != nil {
			t.Fatal(err)
		}
		if err := fn(&bb, b); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(ab.Bytes(), bb.Bytes()) {
			t.Errorf("%s output depends on worker count", name)
		}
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

// A GODEBUG opt-out of hybrid ML-KEM in go.mod or as //go:debug
// default=go1.N must count against the key-exchange verdict, not only mark
// the Go default overridden.
func TestGodebugOptOutIsAtRisk(t *testing.T) {
	const tlsMain = "package main\n\nimport \"crypto/tls\"\n\nfunc main() { _, _ = tls.Dial(\"tcp\", \"example.com:443\", &tls.Config{}) }\n"
	cases := []struct {
		name, gomod, debug, at string
	}{
		{"go.mod default=go1.23", "module x\n\ngo 1.25\n\ngodebug default=go1.23\n", "", "go.mod:5"},
		{"go.mod tlsmlkem=0", "module x\n\ngo 1.25\n\ngodebug tlsmlkem=0\n", "", "go.mod:5"},
		{"//go:debug default=go1.23", "module x\n\ngo 1.25\n", "//go:debug default=go1.23\n\n", "main.go:1"},
	}
	for _, c := range cases {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(c.gomod), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(c.debug+tlsMain), 0o644); err != nil {
			t.Fatal(err)
		}
		res, err := Run(context.Background(), Options{Root: dir, Workers: 1, ToolVersion: "test"})
		if err != nil {
			t.Fatal(err)
		}
		if res.Score.KEX.State != "at risk" || !strings.Contains(res.Score.KEX.Reason, c.at) || res.Score.Score >= 100 {
			t.Errorf("%s: KEX %+v, score %d; want at risk citing %s", c.name, res.Score.KEX, res.Score.Score, c.at)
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

func TestRedactKeyMaterialCases(t *testing.T) {
	const walletHex = "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"
	const digestHex = "8f2b1c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef"
	pad := strings.Repeat("// filler line of ordinary code\n", 200) // > 4 KB before the key
	cases := []struct {
		name, src, snippet, params string
		line                       int
		redact, redactParams       bool
	}{
		{
			name:    "PEM block past 4 KB",
			src:     pad + "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
			snippet: "AAAA", line: 202, redact: true,
		},
		{
			name:    "PGP private key block",
			src:     "x\n-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQVYBF0\n-----END PGP PRIVATE KEY BLOCK-----\n",
			snippet: "lQVYBF0", line: 3, redact: true,
		},
		{
			name:    "unterminated block still covers what follows",
			src:     "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEE\n",
			snippet: "MHcCAQEE", line: 2, redact: true,
		},
		{
			name:    "raw hex wallet key, no marker",
			src:     "x\n",
			snippet: `priv := "0x` + walletHex + `"`, line: 1, redact: true,
		},
		{
			name:    "JWK d parameter (base64url)",
			src:     "x\n",
			snippet: `"d": "VEmDZpDXXK8p8N0Cndsxs924q6nS1RXFASRl6BfUqdw"`, line: 1, redact: true,
		},
		{
			name:    "image digest is public, not a key",
			src:     "x\n",
			snippet: "FROM golang@sha256:" + digestHex, line: 1,
		},
		{
			name:    "long identifier is not base64",
			src:     "x\n",
			snippet: "crypto_kem_mlkem768_keypair_derand_avx2_implementation()", line: 1,
		},
		{
			name:    "params are checked independently",
			src:     "x\n",
			snippet: "ecdsa.Sign(r, k, h)", params: "0x" + walletHex, line: 1, redactParams: true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fs := []model.Finding{{Params: c.params, Loc: model.Location{StartLine: c.line, Snippet: c.snippet}}}
			redactKeyMaterial([]byte(c.src), fs)
			if got := fs[0].Loc.Snippet == Redacted; got != c.redact {
				t.Errorf("snippet redacted = %v, want %v (%q)", got, c.redact, fs[0].Loc.Snippet)
			}
			if got := fs[0].Params == "[redacted]"; got != c.redactParams {
				t.Errorf("params redacted = %v, want %v (%q)", got, c.redactParams, fs[0].Params)
			}
		})
	}
}

// A crafted file with one match per line (~1.9 MiB, under the 2 MiB cap)
// must scan in linear time: per-finding line lookups from the start of the
// file and per-occurrence sorting used to make this take minutes.
func TestManyFindingsScaleLinearly(t *testing.T) {
	if testing.Short() {
		t.Skip("large input")
	}
	dir := t.TempDir()
	const n = 50000
	var b strings.Builder
	b.WriteString("#include <openssl/rsa.h>\nvoid f(void) {\n")
	for i := 0; i < n; i++ {
		b.WriteString("RSA_generate_key_ex(r,2048,e,0);\n")
	}
	b.WriteString("}\n")
	if err := os.WriteFile(filepath.Join(dir, "many.c"), []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	res, err := Run(context.Background(), Options{Root: dir, Workers: 1, ToolVersion: "test"})
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, f := range res.Findings {
		if f.Loc.File == "many.c" && len(f.Lines) > len(lines) {
			lines = f.Lines
		}
	}
	if len(lines) != n || !slices.IsSorted(lines) || lines[0] != 3 {
		t.Fatalf("want %d sorted lines from 3, got %d (first %v)", n, len(lines), lines[:min(3, len(lines))])
	}
	if d := time.Since(start); d > 30*time.Second {
		t.Errorf("scan took %s; line handling is not linear", d)
	}
}

// Every go.mod in a monorepo is its own module: each gets its own posture
// verdict, files belong to the innermost module, and each module's
// dependencies are read (BF-CBOM found tools that read only the root one).
func TestMonorepoEveryGoModScanned(t *testing.T) {
	const tlsMain = "package main\n\nimport \"crypto/tls\"\n\nfunc main() { _, _ = tls.Dial(\"tcp\", \"example.com:443\", &tls.Config{}) }\n"
	dir := t.TempDir()
	files := map[string]string{
		"go.mod":                        "module example.com/root\n\ngo 1.22\n",
		"cmd/root/main.go":              tlsMain,
		"services/edge/go.mod":          "module example.com/edge\n\ngo 1.25\n\nrequire golang.org/x/crypto v0.31.0\n",
		"services/edge/main.go":         tlsMain,
		"services/legacy/go.mod":        "module example.com/legacy\n\ngo 1.23\n\nrequire github.com/cloudflare/circl v1.3.7\n",
		"services/legacy/main.go":       tlsMain,
		"services/legacy/inner/go.mod":  "module example.com/inner\n\ngo 1.24\n",
		"services/legacy/inner/main.go": tlsMain,
	}
	for rel, src := range files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	res, err := Run(context.Background(), Options{Root: dir, Workers: 2, ToolVersion: "test"})
	if err != nil {
		t.Fatal(err)
	}
	posture := map[string]string{}
	for _, f := range res.Findings {
		if f.RuleID == "QR500" || f.RuleID == "QR501" {
			posture[f.Loc.File] = f.RuleID
		}
	}
	want := map[string]string{
		"go.mod":                       "QR501", // go 1.22: no hybrid default
		"services/edge/go.mod":         "QR500",
		"services/legacy/go.mod":       "QR501", // go 1.23
		"services/legacy/inner/go.mod": "QR500", // its own module, not legacy's
	}
	for f, r := range want {
		if posture[f] != r {
			t.Errorf("%s: got %q, want %s (all: %v)", f, posture[f], r, posture)
		}
	}
	manifests := map[string]bool{}
	for _, d := range res.Dependencies {
		manifests[d.Manifest] = true
	}
	for _, m := range []string{"services/edge/go.mod", "services/legacy/go.mod"} {
		if !manifests[m] {
			t.Errorf("dependencies of %s not read (manifests: %v)", m, manifests)
		}
	}
}
