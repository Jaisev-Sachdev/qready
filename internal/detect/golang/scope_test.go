package golang

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Jaisev-Sachdev/qready/internal/detect"
	"github.com/Jaisev-Sachdev/qready/internal/model"
	"github.com/Jaisev-Sachdev/qready/internal/posture"
)

func detectFixture(t *testing.T, rel string) []model.Finding {
	t.Helper()
	src, err := os.ReadFile(filepath.Join("../../../testdata/fixtures/go", rel))
	if err != nil {
		t.Fatal(err)
	}
	out, err := Detector{}.Detect(detect.Input{Rel: rel, Lang: "go", Src: src, Context: model.CtxProd})
	if err != nil {
		t.Fatal(err)
	}
	return out.Findings
}

func findingAt(t *testing.T, fs []model.Finding, rule string, line int) model.Finding {
	t.Helper()
	for _, f := range fs {
		if f.RuleID == rule && f.Loc.StartLine == line {
			return f
		}
	}
	t.Fatalf("no %s finding at line %d in %+v", rule, line, fs)
	return model.Finding{}
}

// A variable written after its declaration is not resolved: reporting its
// initial value (or the value of a same-named variable elsewhere) would guess.
func TestReassignedVariableNotResolved(t *testing.T) {
	f := findingAt(t, detectFixture(t, "scope/main.go"), "QR110", 39)
	if f.Params != "" {
		t.Errorf("reassigned bits resolved to %q, want unresolved", f.Params)
	}
}

func TestScopedPin(t *testing.T) {
	cmp := findingAt(t, detectFixture(t, "tls_comparison/debug.go"), "QR301", 29)
	if !cmp.ScopedPin || cmp.Confidence != model.ConfMedium || cmp.Message == "" {
		t.Errorf("comparison pin: ScopedPin=%v confidence=%s message=%q; want scoped, MEDIUM, explained", cmp.ScopedPin, cmp.Confidence, cmp.Message)
	}
	lone := detectFixture(t, "tls_lone_pin/main.go")
	for _, rule := range []struct {
		id   string
		line int
	}{{"QR301", 11}, {"QR304", 17}} {
		f := findingAt(t, lone, rule.id, rule.line)
		if f.ScopedPin || f.Confidence != model.ConfHigh {
			t.Errorf("lone %s pin: ScopedPin=%v confidence=%s; want unscoped HIGH", rule.id, f.ScopedPin, f.Confidence)
		}
	}
}

// The posture resolver must not mark the module's hybrid default as
// overridden because of a comparison pin, but must for a lone pin.
func TestScopedPinDoesNotOverridePosture(t *testing.T) {
	mod, err := posture.ParseGoMod("go.mod", []byte("module example.com/m\n\ngo 1.24\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		fixture    string
		overridden bool
	}{
		{"tls_comparison/debug.go", false},
		{"tls_lone_pin/main.go", true},
	} {
		fs := detectFixture(t, tc.fixture)
		files := []posture.GoFile{{Rel: tc.fixture, Context: model.CtxProd, Imports: []string{"crypto/tls"}}}
		out := posture.Go([]*posture.GoModule{mod}, files, fs)
		if len(out) != 1 || out[0].RuleID != "QR500" {
			t.Fatalf("%s: posture = %+v, want one QR500", tc.fixture, out)
		}
		if out[0].Overridden != tc.overridden {
			t.Errorf("%s: QR500 overridden = %v, want %v (%s)", tc.fixture, out[0].Overridden, tc.overridden, out[0].Message)
		}
	}
}
