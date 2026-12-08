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

// Test material, test suites and harnesses outside the conventional test
// paths: the cases from the 2026-12-08 hand-labelled precision sample, and
// look-alikes that must stay production.
func TestClassifyContextTestMaterial(t *testing.T) {
	cases := map[string]model.Context{
		// Test suites, harnesses, vectors.
		"testsuite/integration-arquillian/servers/auth-server/common/keystore/client.jks":                            model.CtxTest,
		"testsuite/integration-arquillian/servers/auth-server/quarkus/src/main/content/conf/ocsp/certs/ca-chain.crt": model.CtxTest,
		"regress/misc/fuzz-harness/fixed-keys.h":                                                                     model.CtxTest,
		"regress/misc/sk-dummy/sk-dummy.c":                                                                           model.CtxTest,
		"fuzz/dtlsserver.c":                                                                                          model.CtxTest,
		"fuzz/Cargo.lock":                                                                                            model.CtxTest,
		"rust/chains/tw_internet_computer/fuzz/Cargo.lock":                                                           model.CtxTest,
		"vectors/cryptography_vectors/x509/custom/policy_constraints.pem":                                            model.CtxTest,
		// Directory names that start or end with a test word.
		"test-ca/rsa-2048/end.cert": model.CtxTest,
		"bindings/rust/standard/s2n-tls-metrics-subscriber/resources/test_certs/sqs_leaf.der": model.CtxTest,
		"test-d/api.ts":                                     model.CtxTest,
		"certs/test-pathlen/chainA-ICA1-key.pem":            model.CtxTest,
		"rustls-test/benches/data/cert.pem":                 model.CtxTest,
		"pgsc-test/src/main/java/org/bouncycastle/Sim.java": model.CtxTest,
		"tools/oss-fuzz/build.c":                            model.CtxTest,
		"lib/unit-tests/keys.c":                             model.CtxTest,
		"IDE/Renesas/tools/example_keys/ca.pem":             model.CtxDocs,
		"bindings/rust-examples/client/main.c":              model.CtxDocs,
		"tools/smoke-test/run.c":                            model.CtxTest,
		// Go: directories the go tool ignores. Test-helper packages need
		// the tree: TestWalkGoHelperPackages.
		"src/crypto/internal/fips140test/_browserbridge/go.mod": model.CtxTest,
		"_tools/go.mod": model.CtxTest,
		// Python scripts named as tests; key and certificate files named as tests.
		"util/acvp-test.py":                       model.CtxTest,
		"app/tests.py":                            model.CtxTest,
		"scripts/test-vectors.py":                 model.CtxTest,
		"src/crypto/x509/test-file.crt":           model.CtxTest,
		".github/workflows/cosign-test.pub":       model.CtxTest,
		"pki/clients/test-user-san@localhost.p12": model.CtxTest,

		// Production look-alikes.
		"certs/ca.pem":                            model.CtxProd, // certs/ alone says nothing
		"deploy/certs/server.crt":                 model.CtxProd,
		"internal/ci/secrets.go":                  model.CtxProd, // only a top-level ci/ is CI tooling
		"src/ab-test-service/keys.go":             model.CtxProd, // test in the middle of a name
		"services/ab-test/keys.go":                model.CtxProd, // a product feature named test
		"services/a-b-test/keys.py":               model.CtxProd,
		"services/split_test/keys.py":             model.CtxProd,
		"net/speed-test/client.c":                 model.CtxProd,
		"demo-gateway/certs/server.pem":           model.CtxProd, // demo counts only as the last word
		"ci/xtask/Cargo.lock":                     model.CtxProd, // ci/ also holds release images
		"ci/release/Dockerfile":                   model.CtxProd,
		"ci/sign-release.py":                      model.CtxProd, // and release signing
		"django/core/management/commands/test.py": model.CtxProd, // a shipped command named test
		"tempfork/sshtest/ssh/kex.go":             model.CtxProd, // path alone: see TestWalkGoHelperPackages
		"src/vectorsdb/index.py":                  model.CtxProd,
		"cmd/cosign/cli/attest/attest.go":         model.CtxProd, // ends in "test", is not a test helper
		"internal/latest/version.go":              model.CtxProd,
		"lib/_internal/keys.py":                   model.CtxProd, // the '_' rule is Go's
		"src/speedtest/client.c":                  model.CtxProd, // the "...test" rule is Go's
		"src/attestation.py":                      model.CtxProd,
		"tools/pytest_plugin.py":                  model.CtxProd,
		"certs/attestation-root.pem":              model.CtxProd,
		"res/latest.crt":                          model.CtxProd,
		"internal/testhelpers_prod/x.go":          model.CtxProd,
		"src/resample/filter.c":                   model.CtxProd,
		"net/bakedroots/bakedroots.go":            model.CtxProd,
		"src/main/java/com/acme/test/Tool.java":   model.CtxProd,
		"src/main/java/com/acme/fuzz/Fuzzy.java":  model.CtxProd,
	}
	for rel, want := range cases {
		if got := ClassifyContext(rel); got != want {
			t.Errorf("ClassifyContext(%q) = %s, want %s", rel, got, want)
		}
	}
}

// Keys and certificates that a script of the repository issues next to
// them are test material; a script that only makes keys or certificate
// requests, converts or fetches them, or installs packages says nothing.
func TestWalkGeneratedMaterial(t *testing.T) {
	root := t.TempDir()
	// wolfSSL-like certs/ with its renewal script; certs/1024/ is named by it.
	write(t, root, "certs/renewcerts.sh", "#!/bin/sh\nopenssl req -new -x509 -key ca-key.pem -out ca-cert.pem\ncp ca-cert.pem 1024/ca-cert.pem\n")
	write(t, root, "certs/ca-cert.pem", "x")
	write(t, root, "certs/server-key.der", "x")
	write(t, root, "certs/1024/ca-cert.pem", "x")
	write(t, root, "certs/other/ca-cert.pem", "x") // not named by the parent's script
	// rustls-like bogo/regen-certs (no extension) writing into keys/.
	write(t, root, "bogo/regen-certs", "#!/bin/sh\nopenssl req -nodes -x509 -newkey rsa:1024 -keyout keys/rsa_1024_key.pem -out keys/rsa_1024_cert.pem\n")
	write(t, root, "bogo/keys/rsa_1024_cert.pem", "x")
	// A Java keystore whose request keytool signs with a CA of its own,
	// from a batch file.
	write(t, root, "dev/tls/make.bat", "keytool -genkeypair -alias dev -keystore dev.jks\r\nkeytool -certreq -alias dev -keystore dev.jks -file dev.csr\r\nkeytool -gencert -alias ca -keystore ca.jks -infile dev.csr -outfile dev.crt\r\n")
	write(t, root, "dev/tls/dev.jks", "x")
	// A request signed on the same line it is made; a CSR then a self-signed root.
	write(t, root, "pki/d/gen.sh", "openssl req -new -key d.key -out d.csr && openssl x509 -req -in d.csr -signkey d.key -out d.crt\n")
	write(t, root, "pki/d/d.crt", "x")
	// Production look-alikes.
	write(t, root, "deploy/certs/fetch.sh", "curl -fsSLo ca.pem https://pki.example.com/ca.pem\nopenssl x509 -in ca.pem -outform der -out ca.der\n")
	write(t, root, "deploy/certs/ca.pem", "x")
	write(t, root, "deploy/tls/setup.sh", "apt-get install -y openssl ca-certificates\n")
	write(t, root, "deploy/tls/root.crt", "x")
	write(t, root, "net/bakedroots/gen.sh", "openssl req -new -x509 -out test.pem\n")
	write(t, root, "net/bakedroots/bakedroots.go", "package bakedroots\n") // source next to a generator stays code
	write(t, root, "bin/ca.pem", "x")
	write(t, root, "bin/tool", "\x00\x01openssl req -x509\x00") // binary: not a script
	write(t, root, "certs/frodo/gen.c", "/* openssl req */\n")  // not a script
	write(t, root, "certs/frodo/frodo-cert.pem", "x")
	// Options on continuation lines; a makefile; ./name/ in the parent.
	write(t, root, "pki/a/gen.sh", "openssl req -nodes \\\n  -x509 -newkey rsa:2048 -keyout a.key -out a.crt\n")
	write(t, root, "pki/a/a.crt", "x")
	write(t, root, "pki/b/Makefile", "b.crt:\n\topenssl x509 -req -in b.csr -CA ../ca.crt -out b.crt\n")
	write(t, root, "pki/b/b.crt", "x")
	write(t, root, "pki/regen.sh", "openssl ca -batch -in ./c/c.csr -out ./c/c.crt\n")
	write(t, root, "pki/c/c.crt", "x")

	// A script that makes a key and a certificate request is how
	// production keys are made: their certificate comes from a CA.
	write(t, root, "deploy/tls/make-csr.sh", "#!/bin/sh\nopenssl genrsa -out server.key 2048\nopenssl req -new -key server.key -out server.csr -subj /CN=api.example.org\n")
	write(t, root, "deploy/tls/server.key", "x")
	write(t, root, "deploy/tls/server.crt", "x")
	// The same with keytool: -genkeypair writes a placeholder self-signed
	// certificate that the CA-issued one replaces. So with a self-signed
	// placeholder from openssl, cfssl, certtool or step next to a request.
	write(t, root, "ops/keystore/make-keystore.sh", "#!/bin/sh\nkeytool -genkeypair -alias api -keystore api.jks -dname CN=api.example.org\nkeytool -certreq -alias api -keystore api.jks -file api.csr\n")
	write(t, root, "ops/keystore/api.jks", "x")
	write(t, root, "ops/genkeypair/make.sh", "keytool -genkey -alias api -keyalg RSA -keystore api.p12\n")
	write(t, root, "ops/genkeypair/api.p12", "x")
	write(t, root, "ops/openssl/make.sh", "openssl req -x509 -newkey rsa:2048 -nodes -keyout tmp.key -out placeholder.crt -subj /CN=localhost\nopenssl req -new -key api.key -out api.csr\n")
	write(t, root, "ops/openssl/api.crt", "x")
	write(t, root, "ops/cfssl/make.sh", "cfssl genkey csr.json | cfssljson -bare api\n")
	write(t, root, "ops/cfssl/api.pem", "x")
	write(t, root, "ops/certtool/make.sh", "certtool --generate-privkey --outfile api.key\ncerttool --generate-request --load-privkey api.key --outfile api.csr\n")
	write(t, root, "ops/certtool/api.crt", "x")
	write(t, root, "ops/step/make.sh", "step certificate create api.example.org api.csr api.key --csr\n")
	write(t, root, "ops/step/api.crt", "x")
	// A parent's script or Dockerfile that names the directory only inside
	// a longer path, or in a comment about another path.
	write(t, root, "Dockerfile", "FROM debian:trixie\nRUN openssl req -x509 -nodes -newkey rsa:2048 -keyout /tmp/dev.key -out /tmp/dev.crt && cp /tmp/dev.crt /etc/ssl/certs/\nRUN openssl req -x509 -nodes -newkey rsa:2048 -keyout tls/img.key -out tls/img.crt\n")
	write(t, root, "tls/release.crt", "x") // a Dockerfile makes files in an image, not in the tree
	write(t, root, "setup.sh", "#!/bin/sh\nopenssl req -x509 -nodes -newkey rsa:2048 -keyout /tmp/dev.key -out /tmp/dev.crt\ncp /tmp/dev.crt /etc/ssl/certs/\n")
	write(t, root, "ssl/ca-bundle.pem", "x") // "ssl/" appears only in /etc/ssl/certs/
	write(t, root, "opt/gen.sh", "openssl req -x509 -out ../keys/x.crt\n# see opt/frodokem/README\n")
	write(t, root, "opt/frodokem/frodo.crt", "x")
	write(t, root, "opt/keys/k.crt", "x")
	// An extensionless file is a script only with a shebang; a NUL
	// anywhere makes a file binary.
	write(t, root, "res/LICENSE", "Run openssl req -x509 to make your own.\n")
	write(t, root, "res/root.crt", "x")
	write(t, root, "bin2/tool.sh", "#!/bin/sh\n"+strings.Repeat("#\n", 5000)+"\x00openssl req -x509\n")
	write(t, root, "bin2/ca.pem", "x")

	res, err := Walk(root, Options{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]File{}
	for _, f := range res.Files {
		got[f.Rel] = f
	}
	want := map[string]model.Context{
		"certs/ca-cert.pem":            model.CtxTest,
		"certs/server-key.der":         model.CtxTest,
		"certs/1024/ca-cert.pem":       model.CtxTest,
		"certs/other/ca-cert.pem":      model.CtxProd,
		"bogo/keys/rsa_1024_cert.pem":  model.CtxTest,
		"dev/tls/dev.jks":              model.CtxTest,
		"deploy/certs/ca.pem":          model.CtxProd,
		"deploy/tls/root.crt":          model.CtxProd,
		"net/bakedroots/bakedroots.go": model.CtxProd,
		"bin/ca.pem":                   model.CtxProd,
		"certs/frodo/frodo-cert.pem":   model.CtxProd,
		"pki/a/a.crt":                  model.CtxTest,
		"pki/b/b.crt":                  model.CtxTest,
		"pki/c/c.crt":                  model.CtxTest,
		"deploy/tls/server.key":        model.CtxProd,
		"deploy/tls/server.crt":        model.CtxProd,
		"pki/d/d.crt":                  model.CtxTest,
		"ops/keystore/api.jks":         model.CtxProd,
		"ops/genkeypair/api.p12":       model.CtxProd,
		"ops/openssl/api.crt":          model.CtxProd,
		"ops/cfssl/api.pem":            model.CtxProd,
		"ops/certtool/api.crt":         model.CtxProd,
		"ops/step/api.crt":             model.CtxProd,
		"ssl/ca-bundle.pem":            model.CtxProd,
		"tls/release.crt":              model.CtxProd,
		"opt/frodokem/frodo.crt":       model.CtxProd,
		"opt/keys/k.crt":               model.CtxProd,
		"res/root.crt":                 model.CtxProd,
		"bin2/ca.pem":                  model.CtxProd,
	}
	for rel, ctx := range want {
		f, ok := got[rel]
		if !ok {
			t.Errorf("%s not walked", rel)
			continue
		}
		if f.Context != ctx {
			t.Errorf("%s: context %s, want %s", rel, f.Context, ctx)
		}
	}
	if _, ok := got["certs/renewcerts.sh"]; ok {
		t.Error("a shell script is not a file to analyse")
	}
}

// A Go package named after another directory of the tree plus "test" is
// a package of test helpers; a name that merely ends in "test" is not.
func TestWalkGoHelperPackages(t *testing.T) {
	root := t.TempDir()
	for _, rel := range []string{
		"net/http/server.go", "net/http/httptest/server.go",
		"ssh/client.go", "tempfork/sshtest/kex.go", "tempfork/sshtest/go.mod",
		"tag/tag.go", "tag/internal/tagtest/tagtest.go",
		// Production look-alikes: there is no load, speed, self or ab
		// directory, and attest is excluded by name.
		"crypto/internal/fips140/rsa/rsa.go", "crypto/internal/fips140/selftest/rsa.go",
		"cmd/loadtest/main.go", "net/speedtest/client.go", "experiments/abtest/abtest.go",
		"at/at.go", "cmd/attest/attest.go",
		"tempfork/sshtest/ca.pem", // not Go: the rule is Go's
	} {
		write(t, root, rel, "x")
	}
	res, err := Walk(root, Options{})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]model.Context{
		"net/http/server.go":                      model.CtxProd,
		"net/http/httptest/server.go":             model.CtxTest,
		"tempfork/sshtest/kex.go":                 model.CtxTest,
		"tempfork/sshtest/go.mod":                 model.CtxTest,
		"tag/internal/tagtest/tagtest.go":         model.CtxTest,
		"crypto/internal/fips140/selftest/rsa.go": model.CtxProd,
		"cmd/loadtest/main.go":                    model.CtxProd,
		"net/speedtest/client.go":                 model.CtxProd,
		"experiments/abtest/abtest.go":            model.CtxProd,
		"cmd/attest/attest.go":                    model.CtxProd,
		"tempfork/sshtest/ca.pem":                 model.CtxProd,
	}
	got := map[string]model.Context{}
	for _, f := range res.Files {
		got[f.Rel] = f.Context
	}
	for rel, ctx := range want {
		if c, ok := got[rel]; !ok {
			t.Errorf("%s not walked", rel)
		} else if c != ctx {
			t.Errorf("%s: context %s, want %s", rel, c, ctx)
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
