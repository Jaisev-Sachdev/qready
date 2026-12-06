package walk

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Jaisev-Sachdev/qready/internal/model"
)

func TestClassifyContext(t *testing.T) {
	cases := map[string]model.Context{
		"main.go":                                    model.CtxProd,
		"internal/auth/jwt.go":                       model.CtxProd,
		"internal/auth/jwt_test.go":                  model.CtxTest,
		"vendor/github.com/x/y/z.go":                 model.CtxVendor,
		"node_modules/jose/dist/index.js":            model.CtxVendor,
		"third_party/boringssl/ssl.c":                model.CtxVendor,
		"testdata/keys/gen.go":                       model.CtxTest,
		"tests/test_sign.py":                         model.CtxTest,
		"docs/examples/client.py":                    model.CtxDocs,
		"examples/server/main.go":                    model.CtxDocs,
		"api/v1/service.pb.go":                       model.CtxGenerated,
		"src/main/java/com/example/Tokens.java":      model.CtxProd,
		"src/main/java/org/acme/external/Keys.java":  model.CtxProd,
		"src/main/kotlin/com/acme/test/Tool.kt":      model.CtxProd,
		"src/test/java/com/example/TokensTest.java":  model.CtxTest,
		"examples/demo/src/main/java/com/x/App.java": model.CtxDocs,
		"vendor/lib/src/main/java/com/x/App.java":    model.CtxVendor,
		"src/secp256k1/src/ctime_tests.c":            model.CtxTest,
		"src/modules/ecdh/tests_exhaustive_impl.h":   model.CtxTest,
		"src/modules/ecdh/bench_impl.h":              model.CtxTest,
		"lib/foo_test.cpp":                           model.CtxTest,
		"src/attest.c":                               model.CtxProd,
		"src/contest.h":                              model.CtxProd,
		"src/key.cpp":                                model.CtxProd,
	}
	for rel, want := range cases {
		if got := ClassifyContext(rel); got != want {
			t.Errorf("ClassifyContext(%q) = %s, want %s", rel, got, want)
		}
	}
}

func TestGlob(t *testing.T) {
	cases := []struct {
		glob, path string
		want       bool
	}{
		{"third_party/**", "third_party/a/b.c", true},
		{"third_party/**", "src/third_party.c", false},
		{"**/*.pb.go", "api/v1/x.pb.go", true},
		{"*.go", "main.go", true},
		{"tools/*", "tools/gen/main.go", true}, // gitignore semantics: a matched dir covers its contents
		{"[z-a].go", "a.go", false},            // malformed class is literal, never a panic
		{"[!x].go", "a.go", true},
		{"tools/**", "tools/gen/main.go", true},
	}
	for _, c := range cases {
		if got := MatchGlob(c.glob, c.path); got != c.want {
			t.Errorf("MatchGlob(%q, %q) = %v, want %v", c.glob, c.path, got, c.want)
		}
	}
}

func write(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestWalk(t *testing.T) {
	root := t.TempDir()
	write(t, root, ".gitignore", "build/\n*.gen.go\n!keep.gen.go\n")
	write(t, root, "main.go", "package main\n")
	write(t, root, "build/out.go", "package build\n")
	write(t, root, "x.gen.go", "package main\n")
	write(t, root, "keep.gen.go", "package main\n")
	write(t, root, ".git/config", "[core]\n")
	write(t, root, "node_modules/a/index.js", "x\n")
	write(t, root, "big.go", strings.Repeat("a", 2048))
	write(t, root, "go.mod", "module x\n")
	write(t, root, "Dockerfile", "FROM scratch\n")
	write(t, root, "lib.rs", "fn main() {}\n")

	res, err := Walk(root, Options{MaxFileSize: 1024})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]File{}
	for _, f := range res.Files {
		got[f.Rel] = f
	}
	for _, rel := range []string{"main.go", "keep.gen.go", "go.mod", "Dockerfile"} {
		if _, ok := got[rel]; !ok {
			t.Errorf("expected %s in walk", rel)
		}
	}
	for _, rel := range []string{"build/out.go", "x.gen.go", ".git/config", "big.go", "lib.rs"} {
		if _, ok := got[rel]; ok {
			t.Errorf("%s should not be analysed", rel)
		}
	}
	if got["go.mod"].Kind != KindManifest || got["Dockerfile"].Kind != KindDockerfile || got["main.go"].Kind != KindSource {
		t.Errorf("kinds: %+v", got)
	}
	if res.Uncovered["rust"] != 1 {
		t.Errorf("rust file should count as uncovered: %v", res.Uncovered)
	}
}

func TestWalkSkipsSymlinks(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	write(t, outside, "secret.go", "package secret\n")
	write(t, root, "main.go", "package main\n")
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	res, err := Walk(root, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Files {
		if strings.HasPrefix(f.Rel, "link/") {
			t.Fatalf("followed a symlink out of the tree: %s", f.Rel)
		}
	}
}

func FuzzGlob(f *testing.F) {
	f.Add("third_party/**", "third_party/a.c")
	f.Add("**/*.pb.go", "a/b/c.pb.go")
	f.Add("[", "x")
	f.Fuzz(func(t *testing.T, glob, path string) {
		_ = MatchGlob(glob, path) // must not panic
	})
}

func FuzzClassifyContext(f *testing.F) {
	f.Add("src/main/java/com/example/A.java")
	f.Add("")
	f.Add("/")
	f.Fuzz(func(t *testing.T, rel string) {
		_ = ClassifyContext(rel)
	})
}

func TestNoGitignore(t *testing.T) {
	// git ignores only untracked files: a PR that adds `vuln.go` to
	// .gitignore still ships vuln.go, so an untrusted scan must see it.
	root := t.TempDir()
	write(t, root, ".gitignore", "vuln.go\n")
	write(t, root, "sub/.gitignore", "*\n")
	write(t, root, "vuln.go", "package main\n")
	write(t, root, "sub/x.go", "package sub\n")
	for _, c := range []struct {
		off  bool
		want int
	}{{false, 0}, {true, 2}} {
		res, err := Walk(root, Options{NoGitignore: c.off})
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, f := range res.Files {
			if f.Rel == "vuln.go" || f.Rel == "sub/x.go" {
				n++
			}
		}
		if n != c.want {
			t.Errorf("NoGitignore=%v: saw %d of the ignored files, want %d", c.off, n, c.want)
		}
	}
}

func TestGitignoreIsBounded(t *testing.T) {
	root := t.TempDir()
	write(t, root, "main.go", "package main\n")
	// Oversized: not honoured at all (and never read into memory whole).
	write(t, root, ".gitignore", "main.go\n"+strings.Repeat("#\n", maxGitignoreBytes))
	res, err := Walk(root, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Files) != 1 {
		t.Errorf("oversized .gitignore should be ignored; files = %v", res.Files)
	}
	// Rule count is capped: rules past the cap are dropped.
	var b strings.Builder
	for i := 0; i < maxIgnoreRules; i++ {
		b.WriteString("nomatch-" + strings.Repeat("x", i%7) + "\n")
	}
	b.WriteString("main.go\n")
	write(t, root, ".gitignore", b.String())
	if res, err = Walk(root, Options{}); err != nil {
		t.Fatal(err)
	}
	if len(res.Files) != 1 {
		t.Errorf("rules past maxIgnoreRules must be dropped; files = %v", res.Files)
	}
}

func TestSymlinkedGitignoreNotFollowed(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	write(t, outside, "ignore", "main.go\n")
	write(t, root, "main.go", "package main\n")
	if err := os.Symlink(filepath.Join(outside, "ignore"), filepath.Join(root, ".gitignore")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	res, err := Walk(root, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Files) != 1 {
		t.Errorf("a symlinked .gitignore must not be honoured; files = %v", res.Files)
	}
}

func TestWalkMaterialFiles(t *testing.T) {
	root := t.TempDir()
	write(t, root, "certs/server.crt", "x\n")
	write(t, root, "deploy/id_ed25519.pub", "x\n")
	write(t, root, "conf/truststore.jks", "x\n")
	write(t, root, "notes.txt", "x\n")
	res, err := Walk(root, Options{MaxFileSize: 1024})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Kind{}
	for _, f := range res.Files {
		got[f.Rel] = f.Kind
	}
	for _, rel := range []string{"certs/server.crt", "deploy/id_ed25519.pub", "conf/truststore.jks"} {
		if got[rel] != KindMaterial {
			t.Errorf("%s: kind %q, want %q", rel, got[rel], KindMaterial)
		}
	}
	if _, ok := got["notes.txt"]; ok {
		t.Error("notes.txt should not be analysed")
	}
}

// XML files are read for algorithm identifiers; pom.xml stays a manifest.
func TestWalkXMLFiles(t *testing.T) {
	root := t.TempDir()
	write(t, root, "saml/idp-metadata.xml", "<x/>\n")
	write(t, root, "conf/Signature.XML", "<x/>\n")
	write(t, root, "pom.xml", "<project/>\n")
	write(t, root, "notes.xsl", "x\n")
	res, err := Walk(root, Options{MaxFileSize: 1024})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]File{}
	for _, f := range res.Files {
		got[f.Rel] = f
	}
	for _, rel := range []string{"saml/idp-metadata.xml", "conf/Signature.XML"} {
		if f := got[rel]; f.Kind != KindXML || f.Lang != "" {
			t.Errorf("%s: kind %q lang %q, want %q", rel, f.Kind, f.Lang, KindXML)
		}
	}
	if got["pom.xml"].Kind != KindManifest {
		t.Errorf("pom.xml: kind %q, want %q", got["pom.xml"].Kind, KindManifest)
	}
	if _, ok := got["notes.xsl"]; ok {
		t.Error("notes.xsl should not be analysed")
	}
}
