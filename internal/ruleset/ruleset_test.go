package ruleset

import (
	"testing"

	"github.com/Jaisev-Sachdev/qready/internal/model"
)

func TestLoadEmbedded(t *testing.T) {
	s, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if s.AsOf == "" || s.Scoring.Version == "" || len(s.Ordered) < 20 {
		t.Fatalf("incomplete rule set: as_of=%q scoring=%q rules=%d", s.AsOf, s.Scoring.Version, len(s.Ordered))
	}
	for _, r := range s.Ordered {
		if r.Title == "" || r.Role == "" || r.Status == "" || r.Availability == "" || r.Help == "" {
			t.Errorf("%s: missing required field", r.ID)
		}
		if r.Class != "" {
			if _, ok := s.Scoring.Classes[r.Class]; !ok {
				t.Errorf("%s: class %q has no scoring weight", r.ID, r.Class)
			}
		}
		for _, ref := range r.References {
			if len(ref) < 12 {
				t.Errorf("%s: unresolved reference key %q", r.ID, ref)
			}
		}
	}
}

func TestApplyLongLived(t *testing.T) {
	s := Default()
	f := model.Finding{RuleID: "QR201", Language: "go", Loc: model.Location{File: "release/sign.go"}}
	if err := s.Apply(&f); err != nil {
		t.Fatal(err)
	}
	if f.Class != model.ClassSIGLongLived {
		t.Errorf("release signing should be long-lived, got %q", f.Class)
	}
	if f.Fix.Availability != model.AvailLibraryUpgrade || f.Fix.Target == "" {
		t.Errorf("unexpected fix %+v", f.Fix)
	}
	g := model.Finding{RuleID: "QR201", Loc: model.Location{File: "internal/auth/token.go"}}
	_ = s.Apply(&g)
	if g.Class != model.ClassSIGShortLived {
		t.Errorf("generic signature should be short-lived, got %q", g.Class)
	}
	h := model.Finding{RuleID: "QR101", Language: "go", Loc: model.Location{File: "x.go"}}
	_ = s.Apply(&h)
	if h.Fix.Availability != model.AvailNow {
		t.Errorf("Go key agreement fix should be 'now' (crypto/mlkem), got %q", h.Fix.Availability)
	}
	if err := s.Apply(&model.Finding{RuleID: "QR999"}); err == nil {
		t.Error("unknown rule should error")
	}
}
