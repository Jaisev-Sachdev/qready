package score

import (
	"strings"
	"testing"

	"github.com/Jaisev-Sachdev/qready/internal/model"
	"github.com/Jaisev-Sachdev/qready/internal/ruleset"
	"github.com/Jaisev-Sachdev/qready/internal/testutil"
)

var stats = model.Stats{TierFiles: map[string]int{"ast": 10}}

func f(rule, alg, file string, line int) model.Finding {
	return testutil.Finding(rule, alg, "", file, line, "go", model.TierAST, model.ConfHigh)
}

func TestFormula(t *testing.T) {
	rs := ruleset.Default()
	// one kex-classical site: 10 * min(1+log2(1),3) = 10
	s := Compute([]model.Finding{f("QR101", "X25519", "a.go", 1)}, stats, nil, rs)
	if s.Score != 90 {
		t.Fatalf("score = %d, want 90 (%+v)", s.Score, s.Penalties)
	}
	// 8 sites: 10 * 3 = 30 (capped)
	var fs []model.Finding
	for i := 1; i <= 8; i++ {
		fs = append(fs, f("QR101", "X25519", "a.go", i))
	}
	if s := Compute(fs, stats, nil, rs); s.Score != 70 {
		t.Fatalf("8 sites: score = %d, want 70", s.Score)
	}
	// 500 sites still capped at 3x, does not go to 0
	fs = nil
	for i := 1; i <= 500; i++ {
		fs = append(fs, f("QR101", "X25519", "a.go", i))
	}
	if s := Compute(fs, stats, nil, rs); s.Score != 70 {
		t.Fatalf("500 sites: score = %d, want 70", s.Score)
	}
	// MEDIUM confidence halves the penalty
	m := testutil.Finding("QR101", "X25519", "", "a.c", 1, "c", model.TierLexical, model.ConfMedium)
	if s := Compute([]model.Finding{m}, stats, nil, rs); s.Score != 95 {
		t.Fatalf("medium: score = %d, want 95", s.Score)
	}
}

func TestNoneYetNotPenalised(t *testing.T) {
	rs := ruleset.Default()
	// JWT (QR200) and SSH keys (QR202) are none-yet: informational for the score.
	s := Compute([]model.Finding{f("QR200", "RSA", "auth.go", 1), f("QR202", "SSH-key", "ssh.go", 2)}, stats, nil, rs)
	if s.Score != 100 {
		t.Fatalf("none-yet findings must not cost points, score = %d", s.Score)
	}
	if s.SIG.State != "plan" {
		t.Errorf("SIG state = %q, want plan", s.SIG.State)
	}
}

func TestCreditsAndOverride(t *testing.T) {
	rs := ruleset.Default()
	pos := testutil.Finding("QR500", "X25519MLKEM768", "go 1.24", "go.mod", 3, "go", model.TierPosture, model.ConfHigh)
	s := Compute([]model.Finding{pos}, stats, nil, rs)
	if s.Score != 100 || s.KEX.State != "protected" || len(s.Credits) != 1 {
		t.Fatalf("hybrid default: %+v", s)
	}
	pin := f("QR301", "TLS-groups", "tls.go", 41)
	pos.Overridden = true
	s = Compute([]model.Finding{pos, pin}, stats, nil, rs)
	if s.KEX.State != "at risk" || !strings.Contains(s.KEX.Reason, "overridden") {
		t.Fatalf("override: %+v", s.KEX)
	}
	if len(s.Credits) != 0 || s.Score != 85 {
		t.Fatalf("override should cost 15 and earn no credit: score=%d credits=%v", s.Score, s.Credits)
	}
}

func TestIgnoresHiddenAndTests(t *testing.T) {
	rs := ruleset.Default()
	x := f("QR101", "X25519", "a_test.go", 1)
	x.Context = model.CtxTest
	y := f("QR101", "X25519", "a.go", 1)
	y.Suppressed = true
	if s := Compute([]model.Finding{x, y}, stats, nil, rs); s.Score != 100 {
		t.Fatalf("test/suppressed findings must not count: %d", s.Score)
	}
}

func TestHeadlineAndVisibility(t *testing.T) {
	r := testutil.Result()
	r.Score = Compute(r.Findings, r.Stats, nil, ruleset.Default())
	if !strings.HasPrefix(r.Score.Headline, "Recorded traffic: at risk: hybrid default overridden") {
		t.Errorf("headline = %q", r.Score.Headline)
	}
	if !strings.Contains(r.Score.Headline, "Signatures:") {
		t.Errorf("headline = %q", r.Score.Headline)
	}
	v := visibility(model.Stats{TierFiles: map[string]int{"ast": 50, "lexical": 30}, Uncovered: map[string]int{"rust": 20}}, nil)
	if v.State != "partial" || !strings.Contains(v.Reason, "rust 20") {
		t.Errorf("visibility = %+v", v)
	}
}

// Controls must outrank classical-only projects (spec §7 validation).
func TestControlsOutrankClassical(t *testing.T) {
	rs := ruleset.Default()
	control := Compute([]model.Finding{
		testutil.Finding("QR500", "X25519MLKEM768", "go 1.24", "go.mod", 3, "go", model.TierPosture, model.ConfHigh),
		f("QR201", "Ed25519", "sign.go", 5),
	}, stats, nil, rs)
	classical := Compute([]model.Finding{
		f("QR101", "X25519", "noise.go", 10), f("QR101", "X25519", "noise.go", 20), f("QR201", "Ed25519", "sign.go", 5),
	}, stats, nil, rs)
	if control.Score <= classical.Score {
		t.Fatalf("control %d should outrank classical %d", control.Score, classical.Score)
	}
}
