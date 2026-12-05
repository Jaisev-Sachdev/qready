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
		{"3.3.2-r1", "3.3.2", 1},
		{"0.2.25", "0.2.9", 1},
		{"", "", 0},
		{"", "1.0", -1},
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

func TestFloorVersion(t *testing.T) {
	for in, want := range map[string]string{
		"^1.2.3 || ^2": "1.2.3",
		">=2.0,<3":     "2.0",
		"~0.23.0":      "0.23.0",
		"1.79":         "1.79",
		"*":            "",
		"":             "",
	} {
		if got := FloorVersion(in); got != want {
			t.Errorf("FloorVersion(%q) = %q, want %q", in, got, want)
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
