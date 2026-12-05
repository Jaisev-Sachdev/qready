package deps

import (
	"strings"
	"testing"
)

// fuzzParse seeds a fuzz target with fixtures and checks that Parse never
// panics, that every dependency it returns is well formed, and that
// Findings accepts the result.
func fuzzParse(f *testing.F, rel string, seeds ...string) {
	for _, s := range seeds {
		f.Add(readFixture(f, s))
	}
	f.Add([]byte{})
	db := DefaultDB()
	f.Fuzz(func(t *testing.T, src []byte) {
		got, err := Parse(rel, src)
		if err != nil {
			return
		}
		for _, d := range got {
			if d.Manifest != rel || d.Ecosystem == "" || d.Name == "" || d.Line < 0 {
				t.Fatalf("malformed dependency %+v", d)
			}
		}
		for _, fd := range Findings(got, db) {
			if fd.RuleID == "" || fd.Loc.File != rel {
				t.Fatalf("malformed finding %+v", fd)
			}
		}
	})
}

func FuzzGoMod(f *testing.F)       { fuzzParse(f, "go.mod", "gomod/go.mod") }
func FuzzPackageJSON(f *testing.F) { fuzzParse(f, "package.json", "npm/package.json") }
func FuzzPackageLock(f *testing.F) {
	fuzzParse(f, "package-lock.json", "npm/package-lock.json", "npm-v1/package-lock.json")
}
func FuzzRequirements(f *testing.F) { fuzzParse(f, "requirements.txt", "py/requirements.txt") }
func FuzzPoetryLock(f *testing.F)   { fuzzParse(f, "poetry.lock", "poetry/poetry.lock", "uv/uv.lock") }
func FuzzCargoLock(f *testing.F)    { fuzzParse(f, "Cargo.lock", "cargo/Cargo.lock") }
func FuzzPom(f *testing.F)          { fuzzParse(f, "pom.xml", "maven/pom.xml") }
func FuzzGradleLock(f *testing.F)   { fuzzParse(f, "gradle.lockfile", "gradle/gradle.lockfile") }

func FuzzCompareVersions(f *testing.F) {
	for _, s := range [][2]string{
		{"1.2.3", "1.2.3"}, {"1.0.0-rc1", "1.0.0"}, {"1.0.post1", "1.0.1"}, {"1:9.2p1-2", "9.2p1"},
		{"1.0-SNAPSHOT", "1.0-rc1"}, {"v0.38.0", "0.38"}, {"20240101120000", "9"}, {"", "x"},
		{"1!1.0", "2.0"}, {"v1.2.4-0.20210101000000-abcdef123456", "v1.2.4"}, {"^7 || ^5", "<49"},
		{"(,1.80],[2.0,)", "~=48.0, !=48.1"},
	} {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		ab, ba := CompareVersions(a, b), CompareVersions(b, a)
		if ab < -1 || ab > 1 || ab != -ba {
			t.Fatalf("CompareVersions(%q, %q) = %d, reverse = %d", a, b, ab, ba)
		}
		if CompareVersions(a, a) != 0 {
			t.Fatalf("CompareVersions(%q, %q) != 0", a, a)
		}
		for _, eco := range []string{EcoGo, EcoNPM, EcoPyPI, EcoMaven, EcoCargo} {
			ab, ba := CompareFor(eco, a, b), CompareFor(eco, b, a)
			if ab < -1 || ab > 1 || ab != -ba || CompareFor(eco, a, a) != 0 {
				t.Fatalf("CompareFor(%s, %q, %q) = %d, reverse = %d", eco, a, b, ab, ba)
			}
			if f, k := rangeFloor(eco, a); (k == rangeFloored) != (f != "") {
				t.Fatalf("rangeFloor(%s, %q) = %q, %d", eco, a, f, k)
			}
		}
		if IsExactVersion(a) && strings.ContainsAny(strings.TrimSpace(a), "^~<>*| ") {
			t.Fatalf("IsExactVersion(%q) accepted a range", a)
		}
	})
}
