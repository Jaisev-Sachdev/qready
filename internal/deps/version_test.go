package deps

import "testing"

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.2.3", "1.2.3", 0},
		{"1.2", "1.2.0", 0},
		{"v1.2.3", "1.2.3", 0},
		{"1.10", "1.9", 1},
		{"1.0.0-rc1", "1.0.0", -1},
		{"1.0.0-alpha", "1.0.0-alpha.1", -1},
		{"1.0.0-alpha.1", "1.0.0-beta", -1},
		{"1.0.0-beta", "1.0.0-rc.1", -1},
		{"2.0.0rc1", "2.0.0", -1},      // PEP 440
		{"1.0.post1", "1.0", 1},        // PEP 440 post-release
		{"1.0.post1", "1.0.1", -1},     // post-release sorts before the next patch
		{"1.0-SNAPSHOT", "1.0", -1},    // Maven
		{"1.0-SNAPSHOT", "1.0-rc1", 1}, // Maven: rc < snapshot
		{"31.1-jre", "31.1", 0},        // unknown qualifier = release
		{"31.1-jre", "31.0-jre", 1},
		{"1:9.2p1-2", "9.2p1", 1}, // Debian epoch stripped
		{"0.23.22", "0.23.27", -1},
		{"1.79", "1.78.1", 1},
		{"1.70", "1.79", -1},
		{"v0.38.0", "v0.31.0", 1},
		{"48.0.0", "46.0.3", 1},
		{"20240101120000", "20231231235959", 1}, // long numbers do not overflow
		{"1.0.0+build.1", "1.0.0", 0},
		{"0.2.25", "0.2.9", 1},
		{"", "", 0},
		{"", "1.0", -1},
		// strict semver: any pre-release sorts below its release
		{"v1.2.4-0.20210101000000-abcdef123456", "v1.2.4", -1}, // Go pseudo-version
		{"v1.2.4-0.20210101000000-abcdef123456", "v1.2.3", 1},
		{"v0.0.0-20240101000000-abcdef123456", "v0.1.0", -1},
		{"1.0.0-1", "1.0.0", -1},
		{"1.0.0-2", "1.0.0-10", -1},   // numeric identifiers compare numerically
		{"1.0.0-alpha", "1.0.0-1", 1}, // numeric identifiers sort first
		{"v2.0.0+incompatible", "v2.0.0", 0},
		// tolerant: PEP 440 epochs, a "-N" revision on a non-semver version
		{"1!1.0", "2.0", 1},
		{"1!1.0", "1!2.0", -1},
		{"1.0-1", "1.0", 1},
	}
	for _, c := range cases {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
		if got := CompareVersions(c.b, c.a); got != -c.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d (antisymmetry)", c.b, c.a, got, -c.want)
		}
	}
}

func TestCompareFor(t *testing.T) {
	cases := []struct {
		eco, a, b string
		want      int
	}{
		// semver ecosystems
		{EcoGo, "v0.37.1-0.20250101000000-abcdef123456", "v0.38.0", -1},
		{EcoGo, "v0.38.1-0.20250101000000-abcdef123456", "v0.38.0", 1},
		{EcoGo, "v0.38.0-pre.0.20250101000000-abcdef123456", "v0.38.0", -1},
		{EcoNPM, "1.0.0-1", "1.0.0", -1},
		{EcoNPM, "6.1.0-beta.1", "6.1.0", -1},
		{EcoNPM, "6", "6.0.0", 0}, // padded floors
		{EcoCargo, "0.23.22", "0.23.27", -1},
		{EcoCargo, "0.24.0-alpha.1", "0.23.27", 1},
		// PEP 440
		{EcoPyPI, "1!1.0", "2.0", 1},
		{EcoPyPI, "1.0.0-1", "1.0.0", 1}, // "-1" is an implicit post-release
		{EcoPyPI, "1.0-1", "1.0.post1", 0},
		{EcoPyPI, "1.0.dev1", "1.0a1", -1},
		{EcoPyPI, "1.0a1", "1.0a1.post1", -1},
		{EcoPyPI, "1.0a2.dev1", "1.0a2", -1},
		{EcoPyPI, "1.0b1", "1.0rc1", -1},
		{EcoPyPI, "1.0c1", "1.0rc1", 0},
		{EcoPyPI, "1.0rc1", "1.0", -1},
		{EcoPyPI, "1.0", "1.0.0", 0},
		{EcoPyPI, "1.0.post1.dev1", "1.0.post1", -1},
		{EcoPyPI, "1.0.post1.dev1", "1.0", 1},
		{EcoPyPI, "1.0.post1", "1.0.1", -1},
		{EcoPyPI, "48.0.0", "46.0.3", 1},
		{EcoPyPI, "1.0+local.1", "1.0", 0},
		// Maven qualifiers (tolerant comparator)
		{EcoMaven, "1.0-SNAPSHOT", "1.0", -1},
		{EcoMaven, "1.0-SNAPSHOT", "1.0-rc1", 1},
		{EcoMaven, "1.0.0-SNAPSHOT", "1.0.0-rc1", 1},
		{EcoMaven, "1.0-1", "1.0", 1},
		{EcoMaven, "1.78.1", "1.79", -1},
		{EcoMaven, "31.1-jre", "31.1", 0},
		{EcoMaven, "3.3.2-r1", "3.3.2", 1}, // a revision, not a semver pre-release
	}
	for _, c := range cases {
		if got := CompareFor(c.eco, c.a, c.b); got != c.want {
			t.Errorf("CompareFor(%s, %q, %q) = %d, want %d", c.eco, c.a, c.b, got, c.want)
		}
		if got := CompareFor(c.eco, c.b, c.a); got != -c.want {
			t.Errorf("CompareFor(%s, %q, %q) = %d, want %d (antisymmetry)", c.eco, c.b, c.a, got, -c.want)
		}
	}
}

func TestRangeFloor(t *testing.T) {
	for _, c := range []struct {
		eco, spec, floor string
		kind             rangeKind
	}{
		{EcoNPM, "^1.2.3 || ^2", "1.2.3", rangeFloored},
		{EcoNPM, "^7 || ^5", "5.0.0", rangeFloored}, // lowest alternative
		{EcoNPM, "~0.23.0", "0.23.0", rangeFloored},
		{EcoNPM, "6", "6.0.0", rangeFloored}, // partial = 6.x
		{EcoNPM, "6.1", "6.1.0", rangeFloored},
		{EcoNPM, "6.x", "6.0.0", rangeFloored},
		{EcoNPM, ">= 6.1.0 < 7", "6.1.0", rangeFloored},
		{EcoNPM, ">=5 <7 >=6.2", "6.2.0", rangeFloored}, // highest bound within one set
		{EcoNPM, "1.2.3 - 2.0.0", "1.2.3", rangeFloored},
		{EcoNPM, "^6.1.0-beta.1", "6.1.0-beta.1", rangeFloored},
		{EcoNPM, "<7", "", rangeUnbounded},
		{EcoNPM, "<=6.9.9", "", rangeUnbounded},
		{EcoNPM, "*", "", rangeUnbounded},
		{EcoNPM, "^6 || <5", "", rangeUnbounded},
		{EcoNPM, "latest", "", rangeUnknown},
		{EcoNPM, "github:panva/jose#v6.1.0", "", rangeUnknown},
		{EcoNPM, "npm:jose@^6.1.0", "", rangeUnknown},
		{EcoPyPI, ">=2.0,<3", "2.0", rangeFloored},
		{EcoPyPI, "~=48.0", "48.0", rangeFloored},
		{EcoPyPI, "==46.*", "46", rangeFloored},
		{EcoPyPI, ">=46, !=47.0, <50", "46", rangeFloored},
		{EcoPyPI, "<49", "", rangeUnbounded},
		{EcoPyPI, "<=50", "", rangeUnbounded},
		{EcoPyPI, "!=47.0", "", rangeUnbounded},
		{EcoPyPI, "@ https://x", "", rangeUnknown},
		{EcoMaven, "[1.80,)", "1.80", rangeFloored},
		{EcoMaven, "[1.78,2.0)", "1.78", rangeFloored},
		{EcoMaven, "[1.79]", "1.79", rangeFloored},
		{EcoMaven, "[1.80,1.90),[1.70,1.75]", "1.70", rangeFloored},
		{EcoMaven, "(,1.80]", "", rangeUnbounded},
		{EcoMaven, "[2.0,),(,1.0]", "", rangeUnbounded},
		{EcoMaven, "LATEST", "", rangeUnknown},
	} {
		f, k := rangeFloor(c.eco, c.spec)
		if f != c.floor || k != c.kind {
			t.Errorf("rangeFloor(%s, %q) = %q, %d; want %q, %d", c.eco, c.spec, f, k, c.floor, c.kind)
		}
	}
}

func TestIsExactVersion(t *testing.T) {
	for in, want := range map[string]bool{
		"1.2.3": true, "v1.2.3": true, "1.79": true, "0.2.25": true, "5.9.6": true,
		"^1.2.3": false, "~1.2": false, ">=2.0": false, "1.x": false, "*": false, "latest": false,
		"": false, "${bc.version}": false, "[1.0,2.0)": false, "1.0 - 2.0": false,
	} {
		if got := IsExactVersion(in); got != want {
			t.Errorf("IsExactVersion(%q) = %v, want %v", in, got, want)
		}
	}
}
