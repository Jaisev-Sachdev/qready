package deps

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Jaisev-Sachdev/qready/internal/model"
)

const fixtureDir = "../../testdata/fixtures/deps"

func readFixture(t testing.TB, rel string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(fixtureDir, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func parseFixture(t *testing.T, rel string) []model.Dependency {
	t.Helper()
	d, err := Parse(rel, readFixture(t, rel))
	if err != nil {
		t.Fatalf("Parse(%s): %v", rel, err)
	}
	return d
}

type want struct {
	name, version string
	line          int
	direct, dev   bool
}

func check(t *testing.T, got []model.Dependency, eco string, wants []want) {
	t.Helper()
	idx := map[string][]model.Dependency{}
	for _, d := range got {
		if d.Ecosystem != eco {
			t.Errorf("%s: ecosystem %q, want %q", d.Name, d.Ecosystem, eco)
		}
		idx[d.Name] = append(idx[d.Name], d)
	}
	for _, w := range wants {
		found := false
		for _, d := range idx[w.name] {
			if d.Version != w.version {
				continue
			}
			found = true
			if w.line != 0 && d.Line != w.line {
				t.Errorf("%s %s: line %d, want %d", w.name, w.version, d.Line, w.line)
			}
			if d.Direct != w.direct || d.Dev != w.dev {
				t.Errorf("%s %s: direct=%v dev=%v, want direct=%v dev=%v", w.name, w.version, d.Direct, d.Dev, w.direct, w.dev)
			}
		}
		if !found {
			t.Errorf("missing %s %q in %+v", w.name, w.version, idx[w.name])
		}
	}
	if len(got) != len(wants) {
		t.Errorf("got %d deps, want %d: %+v", len(got), len(wants), got)
	}
}

func TestParseGoMod(t *testing.T) {
	check(t, parseFixture(t, "gomod/go.mod"), EcoGo, []want{
		{"github.com/golang-jwt/jwt/v5", "v5.2.1", 6, true, false},
		{"golang.org/x/crypto", "v0.31.0", 7, true, false},
		{"github.com/cloudflare/circl", "v1.6.1", 8, false, false},
		{"filippo.io/age", "v1.2.1", 11, true, false},
	})
}

func TestParsePackageJSON(t *testing.T) {
	check(t, parseFixture(t, "npm/package.json"), EcoNPM, []want{
		{"jose", "^5.9.0", 5, true, false},
		{"jsonwebtoken", "^9.0.2", 6, true, false},
		{"tweetnacl", "1.0.3", 9, true, true},
	})
}

func TestParsePackageLockV3(t *testing.T) {
	check(t, parseFixture(t, "npm/package-lock.json"), EcoNPM, []want{
		{"jose", "5.9.6", 18, true, false},
		{"jsonwebtoken", "9.0.2", 22, true, false},
		{"jose", "4.15.9", 25, false, false},
		{"tweetnacl", "1.0.3", 28, true, true},
		{"@noble/post-quantum", "0.7.1", 32, false, false},
	})
}

func TestParsePackageLockV1(t *testing.T) {
	check(t, parseFixture(t, "npm-v1/package-lock.json"), EcoNPM, []want{
		{"elliptic", "6.5.4", 5, true, false},
		{"bn.js", "4.12.0", 0, false, false},
		{"node-forge", "1.3.1", 12, true, true},
	})
}

func TestParseRequirements(t *testing.T) {
	check(t, parseFixture(t, "py/requirements.txt"), EcoPyPI, []want{
		{"cryptography", "46.0.3", 2, true, false},
		{"pyjwt", ">=2.8,<3", 3, true, false},
		{"paramiko", "5.1.0", 4, true, false},
		{"requests", "", 7, true, false},
		{"pynacl", "", 8, true, false},
		{"jwcrypto", "1.5.9", 9, true, false},
	})
}

func TestParsePoetryLock(t *testing.T) {
	check(t, parseFixture(t, "poetry/poetry.lock"), EcoPyPI, []want{
		{"cryptography", "48.0.1", 3, false, false},
		{"pynacl", "1.5.0", 16, false, true},
	})
}

func TestParseUVLock(t *testing.T) {
	check(t, parseFixture(t, "uv/uv.lock"), EcoPyPI, []want{
		{"app", "0.1.0", 5, false, false},
		{"asyncssh", "2.17.0", 13, false, false},
	})
}

func TestParseCargoLock(t *testing.T) {
	check(t, parseFixture(t, "cargo/Cargo.lock"), EcoCargo, []want{
		{"aws-lc-rs", "1.13.0", 5, false, false},
		{"ring", "0.17.8", 14, false, false},
		{"rustls", "0.23.27", 19, false, false},
		{"pqcrypto-mlkem", "0.1.0", 28, false, false},
	})
}

func TestParsePom(t *testing.T) {
	check(t, parseFixture(t, "maven/pom.xml"), EcoMaven, []want{
		{"org.bouncycastle:bcprov-jdk18on", "1.78.1", 23, true, false},
		{"io.jsonwebtoken:jjwt-api", "0.12.6", 28, true, false},
		{"com.nimbusds:nimbus-jose-jwt", "9.40", 15, true, false},
		{"org.bouncycastle:bctls-jdk18on", "", 37, true, true},
	})
}

func TestParseGradleLock(t *testing.T) {
	check(t, parseFixture(t, "gradle/gradle.lockfile"), EcoMaven, []want{
		{"com.github.mwiede:jsch", "0.2.20", 4, false, false},
		{"org.bouncycastle:bcprov-jdk18on", "1.80", 5, false, false},
		{"org.junit:junit-bom", "5.10.0", 6, false, true},
	})
}

func TestParseUnknownAndErrors(t *testing.T) {
	if d, err := Parse("src/main.go", []byte("package main")); d != nil || err != nil {
		t.Errorf("unknown file: got %v, %v", d, err)
	}
	if _, err := Parse("package.json", []byte("{not json")); err == nil {
		t.Error("bad package.json: want error")
	}
	if _, err := Parse("a/pom.xml", []byte("<project><dependencies><dependency>")); err == nil {
		t.Error("truncated pom: want error")
	}
	// Windows separators are accepted.
	d, err := Parse(`sub\go.mod`, []byte("module x\nrequire golang.org/x/crypto v0.1.0\n"))
	if err != nil || len(d) != 1 || d[0].Manifest != "sub/go.mod" {
		t.Errorf("backslash path: %+v %v", d, err)
	}
}

func TestIsLockfile(t *testing.T) {
	for rel, want := range map[string]bool{
		"go.mod": true, "a/package-lock.json": true, "poetry.lock": true, "uv.lock": true,
		"Cargo.lock": true, "gradle.lockfile": true, "gradle/dependency-locks/compile.lockfile": true,
		"package.json": false, "requirements.txt": false, "pom.xml": false,
	} {
		if got := IsLockfile(rel); got != want {
			t.Errorf("IsLockfile(%s) = %v, want %v", rel, got, want)
		}
	}
}
