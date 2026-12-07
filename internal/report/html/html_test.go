package html

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Jaisev-Sachdev/qready/internal/model"
	"github.com/Jaisev-Sachdev/qready/internal/ruleset"
)

var update = flag.Bool("update", false, "rewrite golden files")

// stubRules keeps the golden file independent of rules.yaml text edits.
var stubRules = map[string]*model.Rule{
	"QR101": {ID: "QR101", Title: "Classical key agreement (ECDH / DH / X25519 / X448)", References: []string{"NIST IR 8547 (final, Oct 2026)", "FIPS 203 ML-KEM"}},
	"QR201": {ID: "QR201", Title: "Classical signature (ECDSA / RSA / EdDSA / DSA)", References: []string{"NIST IR 8547 (final, Oct 2026)", "FIPS 204 ML-DSA", "NSA CNSA 2.0 advisory"}},
	"QR200": {ID: "QR200", Title: "JWT / JOSE classical signature algorithm (short-lived)", References: []string{"FIPS 204 ML-DSA"}},
	"QR301": {ID: "QR301", Title: "TLS key-exchange groups pinned to classical-only", References: []string{"Go issue 69985", "OpenSSL 3.5.0 release notes"}},
	"QR401": {ID: "QR401", Title: "Crypto dependency below its first PQ-capable version"},
}

func TestMain(m *testing.M) {
	ruleLookup = func(id string) *model.Rule { return stubRules[id] }
	os.Exit(m.Run())
}

func render(t *testing.T, r *model.Result) string {
	t.Helper()
	var buf bytes.Buffer
	if err := Write(&buf, r); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func TestGolden(t *testing.T) {
	got := []byte(render(t, fixtureResult()))
	path := filepath.Join("testdata", "report.html")
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("missing golden (run go test -update): %v", err)
	}
	want = bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n"))
	if !bytes.Equal(got, want) {
		t.Errorf("report differs from golden; run `go test ./internal/report/html/ -update` and review")
	}
}

var (
	externalAttr = regexp.MustCompile(`(?i)\b(src|href|action|data|poster|srcset)\s*=\s*["']?\s*(https?:|//|javascript:)`)
	cssURL       = regexp.MustCompile(`(?i)url\(\s*['"]?\s*(https?:|//)`)
)

func TestSelfContained(t *testing.T) {
	out := render(t, fixtureResult())
	low := strings.ToLower(out)
	for _, bad := range []string{"<script", "<link", "<img", "<iframe", "<object", "<embed", "@import", " onload=", " onclick="} {
		if strings.Contains(low, bad) {
			t.Errorf("report contains %q", bad)
		}
	}
	if externalAttr.MatchString(out) {
		t.Errorf("report references an external resource: %v", externalAttr.FindString(out))
	}
	if cssURL.MatchString(out) {
		t.Error("CSS loads an external url()")
	}
	if !strings.Contains(out, "prefers-color-scheme: dark") || !strings.Contains(out, "@media print") {
		t.Error("missing dark mode or print styles")
	}
}

func TestAboveTheFold(t *testing.T) {
	out := render(t, fixtureResult())
	r := fixtureResult()
	idx := func(s string) int {
		i := strings.Index(out, s)
		if i < 0 {
			t.Fatalf("report missing %q", s)
		}
		return i
	}
	head := idx(htmlEscape(r.Score.Headline))
	tiles := idx(`class="tile lvl-bad"`)
	idx(`class="tile lvl-warn"`)
	idx(`class="tile lvl-neutral"`)
	score := idx("<b>71/100</b> (scoring v1)")
	tl := idx(`class="timeline"`)
	fixNow := idx(`id="fix-now"`)
	if head >= tiles || tiles >= score || score >= tl || tl >= fixNow {
		t.Error("above-the-fold order should be headline, tiles, score, timeline, then findings")
	}
	for _, want := range []string{"2027-01-01", "2030", "2031-12-31", "2033", "2035", "NIST IR 8547", "CNSSP 15", "OMB M-26-15"} {
		idx(want)
	}
	// HNDL finding present -> "Now" is marked.
	if !strings.Contains(out, `<div class="tl marked"><span class="when">Now</span>`) {
		t.Error("worst HNDL finding should mark 'Now' on the timeline")
	}
}

func TestGroupsAndHidden(t *testing.T) {
	out := render(t, fixtureResult())
	sections := map[string]string{}
	ids := []string{"fix-now", "plan", "info"}
	for i, id := range ids {
		start := strings.Index(out, `id="`+id+`"`)
		end := len(out)
		if i+1 < len(ids) {
			end = strings.Index(out, `id="`+ids[i+1]+`"`)
		}
		sections[id] = out[start:end]
	}
	checks := []struct{ group, want string }{
		{"fix-now", "internal/tlsconf/tls.go:41"},
		{"fix-now", "internal/handshake/kex.go:42 (also 77)"},
		{"fix-now", "release/sign.go:27"},
		{"fix-now", "go.mod:9"},
		{"plan", "auth/jwt.go:88"},
		{"plan", "native/keys.c:19"},
		{"info", "internal/pq/kem.go:12"},
		{"info", "hybrid (overridden)"},
		{"info", "internal/pki/issue.go:55"},
	}
	for _, c := range checks {
		if !strings.Contains(sections[c.group], c.want) {
			t.Errorf("group %s should contain %q", c.group, c.want)
		}
	}
	if strings.Contains(out, "legacy/compat.go") {
		t.Error("suppressed finding rendered")
	}
	if strings.Contains(out, "auth/jwt_test.go") {
		t.Error("hidden test finding rendered")
	}
	if !strings.Contains(out, "1 more in tests, 1 suppressed") {
		t.Error("hidden/suppressed counts missing")
	}
	// References come from the rule lookup.
	if !strings.Contains(sections["fix-now"], "FIPS 203 ML-KEM") {
		t.Error("rule references not rendered")
	}
}

func TestProbeAndLimits(t *testing.T) {
	out := render(t, fixtureResult())
	for _, want := range []string{
		"example.com:443", "Measured at the edge of Cloudflare", "origin leg is invisible",
		"x25519mlkem768-only", "secp256r1mlkem768-only", "rejected", "SHA256-RSA", "(CA)",
		"rust: 4 source file(s) not analysed", "1 of 10 analysed files used the lexical tier",
		"PyNaCl", "TLS terminator", "2 file(s) skipped: binary.",
		"github.com/golang-jwt/jwt/v5", "not in the library database",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report missing %q", want)
		}
	}
}

func TestSignatureOnlyMarksDeadlines(t *testing.T) {
	r := fixtureResult()
	var keep []model.Finding
	for _, f := range r.Findings {
		if f.Exposure != model.ExposureHNDL {
			keep = append(keep, f)
		}
	}
	r.Findings = keep
	out := render(t, r)
	if !strings.Contains(out, "your signatures deprecated") || !strings.Contains(out, "your signatures disallowed") {
		t.Error("classical signatures should mark 2030 and 2035")
	}
	if strings.Contains(out, `<div class="tl marked"><span class="when">Now</span>`) {
		t.Error("'Now' must not be marked without HNDL findings")
	}
}

// The worst finding is one the verdicts count: an unclassed posture note
// (QR509) or a test-file finding shown by --include-tests never marks "Now",
// and a key-exchange verdict that is not classical marks nothing.
func TestWorstFindingFollowsVerdicts(t *testing.T) {
	informational := func(r *model.Result) {
		var keep []model.Finding
		for _, f := range r.Findings {
			if f.Exposure != model.ExposureHNDL {
				keep = append(keep, f)
			}
		}
		downgrade := model.Finding{RuleID: "QR509", Title: "rustls < 0.23.46: hybrid key share can be downgraded",
			Algorithm: "X25519MLKEM768", Role: model.RoleKEX, Exposure: model.ExposureHNDL, Status: model.StatusVulnerable,
			Loc: model.Location{File: "rs/Cargo.lock", StartLine: 210}, Tier: model.TierPosture, Confidence: model.ConfMedium, Context: model.CtxProd}
		inTest := model.Finding{RuleID: "QR101", Title: "Classical key agreement", Algorithm: "X25519", Role: model.RoleKEX,
			Exposure: model.ExposureHNDL, Status: model.StatusVulnerable, Class: model.ClassKEXClassical,
			Loc: model.Location{File: "internal/handshake/kex_test.go", StartLine: 5}, Tier: model.TierAST, Confidence: model.ConfHigh, Context: model.CtxTest}
		r.Findings = append([]model.Finding{downgrade, inTest}, keep...)
	}
	nowMarked := `<div class="tl marked"><span class="when">Now</span>`

	r := fixtureResult()
	informational(r)
	r.Score.KEX = model.Verdict{State: "protected", Reason: "ML-KEM in use; 1 informational classical item", Level: "good"}
	out := render(t, r)
	if strings.Contains(out, nowMarked) || strings.Contains(out, "QR509 at") || strings.Contains(out, "kex_test.go:5)") {
		t.Error("an informational or test-file finding was marked as the worst finding")
	}
	if !strings.Contains(out, "Worst finding: classical signatures (QR20") {
		t.Error("the signature finding should be the worst one left")
	}

	// A classical verdict still marks the real finding, not the note before it.
	r = fixtureResult()
	r.Findings = append([]model.Finding{r.Findings[0]}, r.Findings...)
	r.Findings[0].RuleID, r.Findings[0].Class = "QR509", ""
	out = render(t, r)
	namesClassed := strings.Contains(out, "(QR301 at internal/tlsconf/tls.go:41)") || strings.Contains(out, "(QR101 at internal/handshake/kex.go:42)")
	if !strings.Contains(out, nowMarked) || !namesClassed {
		t.Error("the classed key-exchange finding should be the worst one")
	}
	if strings.Contains(out, "QR509 at") {
		t.Error("the unclassed QR509 note was chosen over a classed finding")
	}
}

func TestEmptyResult(t *testing.T) {
	out := render(t, &model.Result{Target: model.Target{Name: "empty"}})
	for _, want := range []string{"No verdict was generated", "Nothing in this group.", "No classical public-key exposure found"} {
		if !strings.Contains(out, want) {
			t.Errorf("empty report missing %q", want)
		}
	}
}

func TestEscaping(t *testing.T) {
	r := fixtureResult()
	r.Findings[0].Loc.Snippet = `<script>alert("x")</script>`
	out := render(t, r)
	if strings.Contains(out, "<script>") {
		t.Error("snippet not escaped")
	}
}

// TestProductionRuleset renders with the real embedded rule set when it
// loads (skipped while rules.yaml is invalid).
func TestProductionRuleset(t *testing.T) {
	set, err := ruleset.Load()
	if err != nil {
		t.Skipf("embedded rule set does not load: %v", err)
	}
	saved := ruleLookup
	defer func() { ruleLookup = saved }()
	ruleLookup = set.Rule
	render(t, fixtureResult())
}

// Dependency findings are per manifest directory: the same library at two
// versions in two modules gets each module's own status.
func TestDependencyStatusPerDirectory(t *testing.T) {
	dep := func(rule, file, ver string) model.Finding {
		return model.Finding{RuleID: rule, Tier: model.TierDependency, Symbol: "go:golang.org/x/crypto", Params: ver,
			Loc: model.Location{File: file, StartLine: 5}}
	}
	r := &model.Result{
		Findings: []model.Finding{dep("QR401", "svc-a/go.mod", "v0.20.0"), dep("QR402", "svc-b/go.mod", "v0.40.0")},
		Dependencies: []model.Dependency{
			{Ecosystem: "go", Name: "golang.org/x/crypto", Version: "v0.20.0", Manifest: "svc-a/go.mod", Line: 5, Direct: true},
			{Ecosystem: "go", Name: "golang.org/x/crypto", Version: "v0.40.0", Manifest: "svc-b/go.mod", Line: 5, Direct: true},
			{Ecosystem: "go", Name: "golang.org/x/crypto", Version: "v0.40.0", Manifest: "svc-c/go.mod", Line: 5, Direct: true},
		},
	}
	got := map[string]string{}
	for _, row := range deps(r) {
		got[row.Manifest] = row.RuleID
	}
	want := map[string]string{"svc-a/go.mod:5": "QR401", "svc-b/go.mod:5": "QR402", "svc-c/go.mod:5": ""}
	for m, rule := range want {
		if got[m] != rule {
			t.Errorf("%s: status %q, want %q (all: %v)", m, got[m], rule, got)
		}
	}

	// deps groups PyPI names normalised: pyproject's "PyJWT" shares the
	// finding reported for poetry.lock's "pyjwt".
	r = &model.Result{
		Findings: []model.Finding{{RuleID: "QR401", Tier: model.TierDependency, Symbol: "pypi:pyjwt",
			Loc: model.Location{File: "py/poetry.lock", StartLine: 9}}},
		Dependencies: []model.Dependency{
			{Ecosystem: "pypi", Name: "PyJWT", Version: ">=2", Manifest: "py/pyproject.toml", Line: 3, Direct: true},
			{Ecosystem: "pypi", Name: "pyjwt", Version: "2.8.0", Manifest: "py/poetry.lock", Line: 9},
		},
	}
	for _, row := range deps(r) {
		if row.RuleID != "QR401" {
			t.Errorf("%s %s: status %q, want QR401", row.Manifest, row.Name, row.RuleID)
		}
	}
}

func htmlEscape(s string) string {
	var b bytes.Buffer
	for _, r := range s {
		switch r {
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '&':
			b.WriteString("&amp;")
		case '\'':
			b.WriteString("&#39;")
		case '"':
			b.WriteString("&#34;")
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// An identifier row names the registry it came from, and sits with the
// informational rows.
func TestIdentifierRow(t *testing.T) {
	f := model.Finding{RuleID: "QR805", Algorithm: "ECDSA", Params: "ES256", Status: model.StatusInfo, Tier: model.TierIdentifier,
		Loc:        model.Location{File: "web/register.js", StartLine: 2},
		Identifier: &model.IdentifierInfo{Namespace: "cose", Value: "-7", Name: "ES256"}}
	if r := mkRow(f); r.Algorithm != "ECDSA ES256 · cose" || r.Tier != "identifier" || r.Status != "info" {
		t.Errorf("row: %+v", r)
	}
	if g := groupOf(f); g != 2 {
		t.Errorf("identifier in group %d, want informational", g)
	}
}
