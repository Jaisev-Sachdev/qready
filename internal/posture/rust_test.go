package posture

import (
	"os"
	"strings"
	"testing"

	"github.com/Jaisev-Sachdev/qready/internal/deps"
	"github.com/Jaisev-Sachdev/qready/internal/model"
	"github.com/Jaisev-Sachdev/qready/internal/ruleset"
)

func rustCargo(manifest string, pkgs ...string) []model.Dependency {
	var out []model.Dependency
	for i := 0; i+1 < len(pkgs); i += 2 {
		out = append(out, model.Dependency{Ecosystem: deps.EcoCargo, Name: pkgs[i], Version: pkgs[i+1], Manifest: manifest, Line: 10 + i})
	}
	return out
}

func TestRustFixture(t *testing.T) {
	src, err := os.ReadFile("../../testdata/fixtures/deps/cargo/Cargo.lock")
	if err != nil {
		t.Fatal(err)
	}
	all, err := deps.Parse("svc/Cargo.lock", src)
	if err != nil {
		t.Fatal(err)
	}
	got := Rust(all)
	if len(got) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(got), got)
	}
	// 0.23.27 predates the GHSA-w44r-93j7-qv28 fix (0.23.46)
	g := got[1]
	if g.RuleID != "QR509" || g.Params != "rustls 0.23.27" || g.Loc.StartLine != 19 || !strings.Contains(g.Message, "GHSA-w44r-93j7-qv28") {
		t.Errorf("unexpected downgrade finding %+v", g)
	}
	if err := ruleset.Default().Apply(&g); err != nil {
		t.Fatal(err)
	}
	if g.Penalisable() || g.IsPositive() {
		t.Errorf("QR509 must be informational: %+v", g)
	}
	f := got[0]
	if f.RuleID != "QR506" || f.Algorithm != "X25519MLKEM768" || f.Params != "rustls 0.23.27" ||
		f.Loc.File != "svc/Cargo.lock" || f.Loc.StartLine != 19 || f.Confidence != model.ConfMedium ||
		f.Tier != model.TierPosture || f.Language != "rust" || f.Status != model.StatusHybrid {
		t.Errorf("unexpected finding %+v", f)
	}
	if !strings.Contains(f.Message, "preferred key exchange by default") {
		t.Errorf("message: %s", f.Message)
	}
	if err := ruleset.Default().Apply(&f); err != nil {
		t.Fatal(err)
	}
	if f.Penalisable() {
		t.Errorf("QR506 must not be penalisable: %+v", f)
	}
}

func TestRustCases(t *testing.T) {
	cases := []struct {
		name string
		in   []model.Dependency
		want int
		msg  string
	}{
		{"low-priority", rustCargo("Cargo.lock", "aws-lc-rs", "1.12.0", "rustls", "0.23.25"), 2, "low priority"},
		{"exact-threshold", rustCargo("Cargo.lock", "rustls", "0.23.22", "aws-lc-rs", "1.10.0"), 2, "low priority"},
		{"highest-rustls-wins", rustCargo("Cargo.lock", "aws-lc-rs", "1.13.0", "rustls", "0.21.12", "rustls", "0.23.31"), 2, "rustls 0.23.31"},
		{"downgrade-fixed", rustCargo("Cargo.lock", "aws-lc-rs", "1.14.0", "rustls", "0.23.46"), 1, "preferred key exchange"},
		{"newer-line", rustCargo("Cargo.lock", "aws-lc-rs", "1.14.0", "rustls", "0.24.1"), 1, "rustls 0.24.1"},
		{"ring-only", rustCargo("Cargo.lock", "ring", "0.17.8", "rustls", "0.23.27"), 0, ""},
		{"old-rustls", rustCargo("Cargo.lock", "aws-lc-rs", "1.13.0", "rustls", "0.22.4"), 0, ""},
		{"different-lockfiles", append(rustCargo("a/Cargo.lock", "aws-lc-rs", "1.13.0"), rustCargo("b/Cargo.lock", "rustls", "0.23.27")...), 0, ""},
		{"not-cargo", []model.Dependency{{Ecosystem: deps.EcoNPM, Name: "rustls", Version: "0.23.27"}, {Ecosystem: deps.EcoNPM, Name: "aws-lc-rs", Version: "1.0.0"}}, 0, ""},
		{"empty", nil, 0, ""},
	}
	for _, c := range cases {
		got := Rust(c.in)
		if len(got) != c.want {
			t.Errorf("%s: got %d findings, want %d: %+v", c.name, len(got), c.want, got)
			continue
		}
		if c.want >= 1 && !strings.Contains(got[0].Message, c.msg) {
			t.Errorf("%s: message %q lacks %q", c.name, got[0].Message, c.msg)
		}
	}
}
