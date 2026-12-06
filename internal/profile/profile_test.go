package profile

import (
	"regexp"
	"strings"
	"testing"

	"github.com/Jaisev-Sachdev/qready/internal/model"
)

// The embedded data must load, and every date must cite a source.
func TestEmbeddedProfiles(t *testing.T) {
	s, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if s.AsOf == "" {
		t.Error("profiles.yaml needs as_of")
	}
	want := []string{"us-federal", "nist-ir8547", "cnsa2", "eu", "ncsc", "asd"}
	if got := strings.Join(s.IDs(), ","); got != strings.Join(want, ",") {
		t.Errorf("profile ids = %s, want %s", got, strings.Join(want, ","))
	}
	date := regexp.MustCompile(`^(Now|\d{4}|\d{4}-\d{2}-\d{2})$`)
	for k, src := range s.Sources {
		if !strings.HasPrefix(src.URL, "https://") || src.Title == "" {
			t.Errorf("source %s: needs a title and an https URL", k)
		}
	}
	for _, p := range s.Profiles {
		for _, d := range []Deadline{p.KEX, p.SIG} {
			if d.Due != "" && !date.MatchString(d.Due) {
				t.Errorf("%s: due %q is not YYYY or YYYY-MM-DD", p.ID, d.Due)
			}
			if d.Due != "" && len(d.Sources) == 0 {
				t.Errorf("%s: due %s cites no source", p.ID, d.Due)
			}
		}
		if len(p.Milestones) == 0 {
			t.Errorf("%s: no milestones", p.ID)
		}
		for _, m := range p.Milestones {
			if !date.MatchString(m.When) {
				t.Errorf("%s: milestone when %q", p.ID, m.When)
			}
			if m.When != "Now" && len(m.Sources) == 0 {
				t.Errorf("%s: milestone %s cites no source", p.ID, m.When)
			}
		}
		if strings.TrimSpace(p.Summary) == "" {
			t.Errorf("%s: no summary", p.ID)
		}
	}
}

func testSet() (*Set, *Profile) {
	p := Profile{
		ID: "strict", Title: "Strict (test)", Hybrid: "accepted",
		KEX:    Deadline{Due: "2030-12-31", Label: "PQC key establishment", Sources: []string{"a"}},
		SIG:    Deadline{Due: "2031-12-31", Label: "PQC signatures", Sources: []string{"a"}},
		KEMMin: 1024, ClassicalCurves: []string{"P-384"}, NISTOnly: true,
		SigFamilies: []string{"ML-DSA", "LMS", "XMSS"}, SigMinMLDSA: 87,
		Milestones: []Milestone{
			{When: "Now", Label: "HNDL", Applies: []string{"kex"}},
			{When: "2030-12-31", Label: "KEX due", Applies: []string{"kex"}, Sources: []string{"a"}},
			{When: "2031-12-31", Label: "SIG due", Applies: []string{"sig"}, Sources: []string{"b"}},
		},
	}
	s := &Set{AsOf: "2026-12-06", Sources: map[string]Source{
		"a": {Title: "Doc A", URL: "https://example.gov/a", Primary: true},
		"b": {Title: "Doc B", URL: "https://example.gov/b"},
	}, Profiles: []Profile{p}, byID: map[string]*Profile{}}
	s.byID[p.ID] = &s.Profiles[0]
	return s, &s.Profiles[0]
}

func pos(rule, alg, params string, role model.Role, st model.Status, file string, line int) model.Finding {
	return model.Finding{RuleID: rule, Algorithm: alg, Params: params, Role: role, Status: st,
		Context: model.CtxProd, Loc: model.Location{File: file, StartLine: line}}
}

func TestEvaluateAdvisories(t *testing.T) {
	s, p := testSet()
	res := &model.Result{
		Score: model.ScoreResult{
			KEX: model.Verdict{State: "protected", Reason: "hybrid", Level: "good"},
			SIG: model.Verdict{State: "PQ in use", Reason: "ML-DSA", Level: "good"},
		},
		Findings: []model.Finding{
			pos("QR500", "X25519MLKEM768", "", model.RoleKEX, model.StatusHybrid, "go.mod", 3),
			pos("QR600", "SecP384r1MLKEM1024", "", model.RoleKEX, model.StatusHybrid, "tls.go", 9),
			pos("QR603", "sntrup761x25519-sha512", "", model.RoleKEX, model.StatusHybrid, "ssh://h:22", 0),
			pos("QR600", "ML-KEM", "", model.RoleKEX, model.StatusPQReady, "kem.go", 4), // parameter set unknown: no advisory
			pos("QR601", "ML-DSA", "ML-DSA-65", model.RoleSIG, model.StatusPQReady, "sig.go", 7),
			pos("QR601", "SLH-DSA", "SHA2-128s", model.RoleSIG, model.StatusPQReady, "slh.go", 2),
		},
	}
	// A suppressed or test-only positive is not judged.
	sup := pos("QR500", "X25519MLKEM768", "", model.RoleKEX, model.StatusHybrid, "old.go", 1)
	sup.Suppressed = true
	tst := pos("QR500", "X25519MLKEM768", "", model.RoleKEX, model.StatusHybrid, "x_test.go", 1)
	tst.Context = model.CtxTest
	res.Findings = append(res.Findings, sup, tst)

	pr := s.Evaluate(p, res)
	kinds := map[string][]string{}
	for _, a := range pr.Advisories {
		kinds[a.Location] = append(kinds[a.Location], a.Kind)
	}
	want := map[string]string{
		"go.mod:3":   "parameter-set,classical-curve",
		"ssh://h:22": "non-nist,classical-curve",
		"sig.go:7":   "parameter-set",
		"slh.go:2":   "family", // SLH-DSA is not a CNSA 2.0 algorithm at all
	}
	for loc, k := range want {
		if got := strings.Join(kinds[loc], ","); got != k {
			t.Errorf("%s advisories = %q, want %q", loc, got, k)
		}
	}
	for _, loc := range []string{"tls.go:9", "kem.go:4", "old.go:1", "x_test.go:1"} {
		if len(kinds[loc]) > 0 {
			t.Errorf("%s should have no advisory, got %v", loc, kinds[loc])
		}
	}
	if pr.KEX.State != "review" || pr.KEX.Level != "warn" || !strings.Contains(pr.KEX.Reason, "ML-KEM-1024") {
		t.Errorf("KEX = %+v", pr.KEX)
	}
	if !strings.HasPrefix(pr.KEX.Reason, "2 of the PQ key exchange findings") {
		t.Errorf("KEX reason should count findings, not advisories: %q", pr.KEX.Reason)
	}
	if pr.SIG.State != "review" {
		t.Errorf("SIG = %+v", pr.SIG)
	}
	if len(pr.Sources) != 2 || pr.Milestones[2].Sources[0] != 2 {
		t.Errorf("sources/milestone citations = %+v / %+v", pr.Sources, pr.Milestones)
	}
}

func TestEvaluateDeadlines(t *testing.T) {
	s, p := testSet()
	res := &model.Result{Score: model.ScoreResult{
		KEX: model.Verdict{State: "at risk", Reason: "3 classical key-exchange sites with a fix available", Level: "bad"},
		SIG: model.Verdict{State: "not observed", Reason: "no public-key signatures seen", Level: "neutral"},
	}}
	pr := s.Evaluate(p, res)
	if pr.KEX.State != "migrate" || pr.KEX.Due != "2030-12-31" || pr.KEX.Level != "bad" ||
		!strings.HasSuffix(pr.KEX.Reason, "; PQC key establishment") {
		t.Errorf("KEX = %+v", pr.KEX)
	}
	if pr.SIG.State != "not observed" || pr.SIG.Level != "neutral" {
		t.Errorf("SIG = %+v", pr.SIG)
	}

	// A hybrid that meets every requirement.
	res = &model.Result{
		Score:    model.ScoreResult{KEX: model.Verdict{State: "protected", Reason: "SecP384r1MLKEM1024", Level: "good"}},
		Findings: []model.Finding{pos("QR602", "SecP384r1MLKEM1024", "", model.RoleKEX, model.StatusHybrid, "tls://h:443", 0)},
	}
	if pr := s.Evaluate(p, res); pr.KEX.State != "meets" || pr.KEX.Level != "good" || len(pr.Advisories) != 0 {
		t.Errorf("compliant hybrid: %+v %+v", pr.KEX, pr.Advisories)
	}

	// Hybrid "advisory" profiles flag every hybrid.
	p.Hybrid, p.KEMMin, p.ClassicalCurves = "advisory", 0, nil
	pr = s.Evaluate(p, res)
	if len(pr.Advisories) != 1 || pr.Advisories[0].Kind != "hybrid" {
		t.Errorf("hybrid advisory: %+v", pr.Advisories)
	}
}

func TestParsers(t *testing.T) {
	for d, want := range map[string]int{
		"X25519MLKEM768": 768, "SecP384r1MLKEM1024": 1024, "mlkem768x25519-sha256": 768,
		"ML-KEM HPKE MLKEM1024-P384": 1024, "ML-KEM ML-KEM-512": 512, "ML-KEM": 0, "Kyber768": 768,
	} {
		if got, _ := kemLevel(model.Finding{Algorithm: d}); got != want {
			t.Errorf("kemLevel(%q) = %d, want %d", d, got, want)
		}
	}
	if _, n := kemLevel(model.Finding{Algorithm: "sntrup761x25519-sha512"}); n != "sntrup761" {
		t.Errorf("non-NIST KEM = %q", n)
	}
	for d, want := range map[string]string{
		"X25519MLKEM768": "X25519", "SecP256r1MLKEM768": "P-256", "SecP384r1MLKEM1024": "P-384",
		"ML-KEM HPKE MLKEM768-P256": "P-256", "ML-KEM ML-KEM-768": "",
	} {
		f := model.Finding{Algorithm: d}
		if i := strings.IndexByte(d, ' '); i > 0 {
			f = model.Finding{Algorithm: d[:i], Params: d[i+1:]}
		}
		if got := classicalHalf(f); got != want {
			t.Errorf("classicalHalf(%q) = %q, want %q", d, got, want)
		}
	}
}
