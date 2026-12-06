package cbom

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Jaisev-Sachdev/qready/internal/model"
)

func generic(t *testing.T, r *model.Result, ver string) map[string]any {
	t.Helper()
	out, err := Marshal(r, ver)
	if err != nil {
		t.Fatal(err)
	}
	var d map[string]any
	if err := json.Unmarshal(out, &d); err != nil {
		t.Fatal(err)
	}
	return d
}

// pointer resolves an RFC 6901 JSON Pointer (no ~ escapes needed here).
func pointer(doc any, p string) (any, bool) {
	if p == "" {
		return doc, true
	}
	if !strings.HasPrefix(p, "/") {
		return nil, false
	}
	cur := doc
	for _, tok := range strings.Split(p[1:], "/") {
		switch v := cur.(type) {
		case map[string]any:
			next, ok := v[tok]
			if !ok {
				return nil, false
			}
			cur = next
		case []any:
			i, err := strconv.Atoi(tok)
			if err != nil || i < 0 || i >= len(v) {
				return nil, false
			}
			cur = v[i]
		default:
			return nil, false
		}
	}
	return cur, true
}

func metaProps(t *testing.T, d map[string]any) map[string]string {
	t.Helper()
	out := map[string]string{}
	md := d["metadata"].(map[string]any)
	for _, p := range md["properties"].([]any) {
		m := p.(map[string]any)
		out[m["name"].(string)] = m["value"].(string)
	}
	return out
}

// The CBOM must say what the scan could and could not see, so a reader can
// judge it without the qready JSON next to it.
func TestMetadataDescribesScan(t *testing.T) {
	for _, ver := range []string{Spec16, Spec17} {
		d := generic(t, fixtureResult(), ver)
		got := metaProps(t, d)
		want := map[string]string{
			"qready:scoring_version":           "v1",
			"qready:rules_as_of":               "2026-12-04",
			"qready:libs_as_of":                "2026-12-04",
			"qready:verdict:kex":               "at risk",
			"qready:verdict:signatures":        "plan",
			"qready:verdict:visibility":        "AST 90%",
			"qready:verdict:visibility_reason": "Go AST (9 files), C lexical (1 file); Rust via deps only",
			"qready:files_seen":                "120",
			"qready:files_analysed":            "10",
			"qready:files_by_tier:ast":         "9",
			"qready:files_by_tier:lexical":     "1",
			"qready:files_by_language:go":      "9",
			"qready:language_tier:go":          "ast",
			"qready:language_tier:c":           "lexical",
			"qready:files_uncovered:rust":      "4",
			"qready:files_skipped:binary":      "2",
			"qready:findings_suppressed":       "1",
		}
		for k, v := range want {
			if got[k] != v {
				t.Errorf("%s: %s = %q, want %q", ver, k, got[k], v)
			}
		}

		md := d["metadata"].(map[string]any)
		tool := md["tools"].(map[string]any)["components"].([]any)[0].(map[string]any)
		if tool["bom-ref"] != toolRef || tool["version"] != "0.1.0-test" {
			t.Errorf("%s: tool component = %v", ver, tool)
		}
		if v, _ := pointer(tool, "/properties/0/value"); v != "fedcba9876543210fedcba9876543210fedcba98" {
			t.Errorf("%s: tool commit = %v", ver, v)
		}
		if v, _ := pointer(md, "/component/externalReferences/0/url"); v != "ssh://git@github.com/example/myservice.git" {
			t.Errorf("%s: vcs reference = %v", ver, v)
		}
	}
}

// 1.7 citations attribute every component, the dependency graph and the
// metadata to a detection method; every pointer must resolve.
func TestCitations17(t *testing.T) {
	d := generic(t, fixtureResult(), Spec17)
	cits, ok := d["citations"].([]any)
	if !ok || len(cits) == 0 {
		t.Fatal("1.7 output has no citations")
	}
	cited := map[string]bool{}
	notes := map[string]bool{}
	for _, c := range cits {
		m := c.(map[string]any)
		if m["attributedTo"] != toolRef {
			t.Errorf("citation attributed to %v, want %s", m["attributedTo"], toolRef)
		}
		if m["timestamp"] != "2026-12-04T10:00:00Z" {
			t.Errorf("citation timestamp = %v", m["timestamp"])
		}
		notes[m["note"].(string)] = true
		for _, p := range m["pointers"].([]any) {
			ps := p.(string)
			if _, ok := pointer(d, ps); !ok {
				t.Errorf("pointer %s does not resolve", ps)
			}
			cited[ps] = true
		}
	}
	comps := d["components"].([]any)
	for i := range comps {
		if !cited["/components/"+strconv.Itoa(i)] {
			t.Errorf("component %d (%v) is not cited", i, comps[i].(map[string]any)["bom-ref"])
		}
	}
	for _, p := range []string{"/metadata/properties", "/dependencies"} {
		if !cited[p] {
			t.Errorf("%s is not cited", p)
		}
	}
	for _, tier := range []model.Tier{model.TierAST, model.TierLexical, model.TierPosture, model.TierDependency, model.TierProbe} {
		if !notes[tierNote(tier, "2026-12-04")] {
			t.Errorf("no citation for the %s tier", tier)
		}
	}

	// The lexical-only asset (C, RSA-2048 via OpenSSL) must be cited as
	// lexical, never as AST.
	for _, c := range cits {
		m := c.(map[string]any)
		for _, p := range m["pointers"].([]any) {
			v, _ := pointer(d, p.(string))
			comp, ok := v.(map[string]any)
			if !ok || comp["bom-ref"] != "crypto/algorithm/rsa-2048" {
				continue
			}
			if m["note"] == tierNote(model.TierAST, "") {
				t.Error("rsa-2048 (lexical finding) cited as AST")
			}
		}
	}
}

func TestNoCitationsIn16OrWithoutTimestamp(t *testing.T) {
	if _, ok := generic(t, fixtureResult(), Spec16)["citations"]; ok {
		t.Error("1.6 output must not carry citations (1.7 field)")
	}
	r := fixtureResult()
	r.ScanTime = time.Time{}
	if _, ok := generic(t, r, Spec17)["citations"]; ok {
		t.Error("citations need a timestamp; omit them when the scan time is unknown")
	}
}

func TestVCSURL(t *testing.T) {
	for in, want := range map[string]string{
		"":                                 "",
		"https://github.com/o/r":           "https://github.com/o/r",
		"git@github.com:o/r.git":           "ssh://git@github.com/o/r.git",
		"git@host.example:/abs/path/r.git": "ssh://git@host.example/abs/path/r.git",
		"not a url":                        "",
	} {
		if got := vcsURL(in); got != want {
			t.Errorf("vcsURL(%q) = %q, want %q", in, got, want)
		}
	}
}

// Pre-standard and additional PQ families map to the 1.7 enum names.
func TestFamily17PQ(t *testing.T) {
	rs := loadRules()
	for alg, want := range map[string]string{
		"Falcon":           "Falcon",
		"FrodoKEM":         "FrodoKEM",
		"HQC":              "HQC",
		"Classic-McEliece": "Classic-McEliece",
		"ML-KEM":           "ML-KEM",
		"Kyber":            "", // pre-standard: no enum value, leave unset
	} {
		reg, ok := lookupAlg(rs, alg)
		if !ok {
			t.Fatalf("%s not in the algorithm registry", alg)
		}
		if got := family17(reg, &algAsset{alg: alg, roles: map[model.Role]bool{}}); got != want {
			t.Errorf("family17(%s) = %q, want %q", alg, got, want)
		}
	}
}

func TestProfileProperties(t *testing.T) {
	r := fixtureResult()
	r.Profile = &model.ProfileResult{ID: "cnsa2", AsOf: "2026-12-06",
		KEX:        model.ProfileVerdict{State: "migrate", Due: "2031-12-31"},
		SIG:        model.ProfileVerdict{State: "not observed"},
		Advisories: []model.ProfileAdvisory{{Kind: "parameter-set"}, {Kind: "classical-curve"}}}
	got := metaProps(t, generic(t, r, Spec17))
	for k, v := range map[string]string{
		"qready:profile": "cnsa2", "qready:profile:as_of": "2026-12-06", "qready:profile:kex": "migrate",
		"qready:profile:kex_due": "2031-12-31", "qready:profile:signatures": "not observed", "qready:profile:advisories": "2",
	} {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	if _, ok := got["qready:profile:signatures_due"]; ok {
		t.Error("no due date, no _due property")
	}
	if _, ok := metaProps(t, generic(t, fixtureResult(), Spec17))["qready:profile"]; ok {
		t.Error("no profile, no profile properties")
	}
}
