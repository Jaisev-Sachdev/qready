package baseline

import (
	"testing"

	"github.com/Jaisev-Sachdev/qready/internal/model"
	"github.com/Jaisev-Sachdev/qready/internal/testutil"
)

func TestMarkCompareFailOn(t *testing.T) {
	old := testutil.Result()
	cur := testutil.Result()
	added := testutil.Finding("QR100", "RSA", "OAEP", "crypto/wrap.go", 9, "go", model.TierAST, model.ConfHigh)
	cur.Findings = append(cur.Findings, added)
	// fix one: drop the QR101 finding
	var kept []model.Finding
	for _, f := range cur.Findings {
		if f.RuleID != "QR101" {
			kept = append(kept, f)
		}
	}
	cur.Findings = kept

	Mark(cur, old)
	for _, f := range cur.Findings {
		want := "existing"
		if f.RuleID == "QR100" {
			want = "new"
		}
		if f.Baseline != want {
			t.Errorf("%s baseline = %q, want %q", f.RuleID, f.Baseline, want)
		}
	}
	if n := CountNew(cur); n != 1 {
		t.Errorf("CountNew = %d, want 1", n)
	}
	if !FailOn(cur, "new") || !FailOn(cur, "hndl") || !FailOn(cur, "any") || FailOn(cur, "none") {
		t.Error("fail-on modes wrong with one new HNDL finding")
	}

	d := Compare(old, cur)
	if len(d.New) != 1 || d.New[0].RuleID != "QR100" {
		t.Errorf("new = %+v", d.New)
	}
	if len(d.Fixed) != 1 || d.Fixed[0].RuleID != "QR101" {
		t.Errorf("fixed = %+v", d.Fixed)
	}
}

func TestFailOnIgnoresNonActionable(t *testing.T) {
	r := testutil.Result()
	var fs []model.Finding
	for _, f := range r.Findings {
		// keep only none-yet (QR200), positive (QR500) and hidden test findings
		if f.RuleID == "QR200" || f.RuleID == "QR500" || f.Hidden {
			fs = append(fs, f)
		}
	}
	r.Findings = fs
	for _, mode := range []string{"any", "hndl", "new"} {
		if FailOn(r, mode) {
			t.Errorf("--fail-on %s should not fail on non-actionable findings", mode)
		}
	}
}

func TestFailOnNewWithBaselineAllExisting(t *testing.T) {
	r := testutil.Result()
	Mark(r, testutil.Result())
	if FailOn(r, "new") {
		t.Error("everything is in the baseline; --fail-on new must pass")
	}
	if !FailOn(r, "hndl") {
		t.Error("--fail-on hndl still sees the existing HNDL backlog")
	}
}
