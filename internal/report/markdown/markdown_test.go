package markdown

import (
	"regexp"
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

// Library names, params and paths come from the scanned pull request: they
// must not inject HTML, links, mentions or extra table cells.
func TestWriteEscapesUntrustedText(t *testing.T) {
	r := testutil.Result()
	r.Score = score.Compute(r.Findings, r.Stats, nil, ruleset.Default())
	r.Score.Headline = "<script>x</script> [click](https://evil.example) @maintainer"
	r.Score.KEX.Reason = "lib|<b>bold</b>\nline"
	for i := range r.Findings {
		if r.Findings[i].Penalisable() {
			r.Findings[i].Params = "2048 <img src=x>"
			r.Findings[i].Loc.File = "a`<b>`|c.go"
			break
		}
	}
	var b strings.Builder
	if err := Write(&b, r, Options{}); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if !strings.Contains(out, "`a'<b>'\\|c.go:41`") {
		t.Errorf("the path must stay inside one intact code span:\n%s", out)
	}
	// Inside a code span HTML is literal; check the rest of the text.
	prose := regexp.MustCompile("`[^`]*`").ReplaceAllString(out, "")
	for _, bad := range []string{"<script>", "<b>", "<img", "[click](", " @maintainer"} {
		if strings.Contains(strings.ReplaceAll(prose, `\<`, ""), bad) {
			t.Errorf("unescaped %q in:\n%s", bad, out)
		}
	}
	for _, ln := range strings.Split(out, "\n") {
		if strings.HasPrefix(ln, "| ") && strings.Count(strings.ReplaceAll(ln, `\|`, ""), "|") > 6 {
			t.Errorf("a cell broke out of its column: %s", ln)
		}
	}
}
