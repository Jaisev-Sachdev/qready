package markdown

import (
	"strings"
	"testing"

	"github.com/Jaisev-Sachdev/qready/internal/model"
	"github.com/Jaisev-Sachdev/qready/internal/ruleset"
	"github.com/Jaisev-Sachdev/qready/internal/score"
	"github.com/Jaisev-Sachdev/qready/internal/testutil"
)

func TestWrite(t *testing.T) {
	r := testutil.Result()
	r.Score = score.Compute(r.Findings, r.Stats, nil, ruleset.Default())
	r.Findings[1].Baseline = "new"
	var b strings.Builder
	if err := Write(&b, r, Options{MaxRows: 2}); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{"## qready: ", "Recorded traffic", "1 new actionable", "QR301 🆕", "`internal/tlsconf/tls.go:41`", "…and "} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "jwt_test.go") {
		t.Error("hidden finding leaked into summary")
	}
	if strings.Contains(out, "QR200") {
		t.Error("none-yet finding is not actionable")
	}
	_ = model.ExposureHNDL
}
