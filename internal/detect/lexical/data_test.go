package lexical

import (
	"regexp"
	"testing"

	"github.com/Jaisev-Sachdev/qready/internal/model"
	"github.com/Jaisev-Sachdev/qready/rules"
	"gopkg.in/yaml.v3"
)

// refData reads rule IDs and algorithm names straight from the embedded
// files, so this test does not depend on the rest of rules.yaml parsing.
type refData struct {
	ruleIDs    map[string]bool
	Algorithms map[string]struct{}
}

func (r refData) Rule(id string) *struct{} {
	if r.ruleIDs[id] {
		return &struct{}{}
	}
	return nil
}

func loadRefData(t *testing.T) refData {
	t.Helper()
	rd := refData{ruleIDs: map[string]bool{}, Algorithms: map[string]struct{}{}}
	b, err := rules.FS.ReadFile("rules.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range regexp.MustCompile(`(?m)^\s*-\s*id:\s*(QR\d+)\s*$`).FindAllSubmatch(b, -1) {
		rd.ruleIDs[string(m[1])] = true
	}
	ab, err := rules.FS.ReadFile("algorithms.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var af struct {
		Algorithms []struct {
			Name string `yaml:"name"`
		} `yaml:"algorithms"`
	}
	if err := yaml.Unmarshal(ab, &af); err != nil {
		t.Fatal(err)
	}
	for _, a := range af.Algorithms {
		rd.Algorithms[a.Name] = struct{}{}
	}
	if len(rd.ruleIDs) < 20 || len(rd.Algorithms) < 20 {
		t.Fatalf("reference data too small: %d rules, %d algorithms", len(rd.ruleIDs), len(rd.Algorithms))
	}
	return rd
}

// TestRuleFileValid checks that every rule ID, algorithm name, status and
// role in rules/lexical.yaml exists in the embedded rule data.
func TestRuleFileValid(t *testing.T) {
	gs, err := groups()
	if err != nil {
		t.Fatal(err)
	}
	if AsOf() == "" {
		t.Error("lexical.yaml has no as_of")
	}
	rs := loadRefData(t)
	statuses := map[string]bool{"": true, string(model.StatusVulnerable): true, string(model.StatusPQReady): true,
		string(model.StatusHybrid): true, string(model.StatusPrestandard): true, string(model.StatusInfo): true}
	roles := map[string]bool{"": true, string(model.RoleKEX): true, string(model.RoleSIG): true, string(model.RoleENC): true,
		string(model.RoleIdentity): true, string(model.RoleCert): true}
	check := func(where string, o outcome, allowEmptyRule bool) {
		t.Helper()
		if o.rule == "" {
			if !allowEmptyRule {
				t.Errorf("%s: empty rule", where)
			}
			return
		}
		if rs.Rule(o.rule) == nil {
			t.Errorf("%s: unknown rule %q", where, o.rule)
		}
		if _, ok := rs.Algorithms[o.alg]; !ok && !templateRef.MatchString(o.alg) {
			t.Errorf("%s: algorithm %q not in algorithms.yaml", where, o.alg)
		}
		if !statuses[o.status] {
			t.Errorf("%s: bad status %q", where, o.status)
		}
		if !roles[o.role] {
			t.Errorf("%s: bad role %q", where, o.role)
		}
		if o.rule == "QR600" || o.rule == "QR601" {
			return
		}
		// Classical outcomes must not carry PQ names.
		if pqGuard.MatchString(o.alg) && o.rule != "QR303" {
			t.Errorf("%s: classical rule %s with PQ algorithm %q", where, o.rule, o.alg)
		}
	}
	n := 0
	for _, g := range gs {
		if len(g.langs) == 0 {
			t.Errorf("group %s has no langs", g.name)
		}
		for pi, p := range g.patterns {
			where := g.name + "#" + itoa(pi)
			if len(p.mp) == 0 {
				check(where, p.outcome, false)
			}
			for mi, e := range p.mp {
				check(where+" map#"+itoa(mi), e.outcome, true)
			}
			n++
		}
	}
	if n < 100 {
		t.Errorf("only %d patterns loaded", n)
	}
}

func itoa(i int) string {
	return string(rune('0'+i/100%10)) + string(rune('0'+i/10%10)) + string(rune('0'+i%10))
}

func TestNewHandles(t *testing.T) {
	d := New("c", "javascript")
	if !d.Handles("c") || !d.Handles("javascript") || d.Handles("python") || d.Handles("go") {
		t.Fatal("Handles mismatch")
	}
	out, err := d.Detect(inp("python", "x.py", "import jwt\njwt.encode({}, k, algorithm='RS256')\n"))
	if err != nil || len(out.Findings) != 0 {
		t.Fatalf("unhandled language should yield nothing, got %v %v", out.Findings, err)
	}
}
