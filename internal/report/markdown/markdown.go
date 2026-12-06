// Package markdown renders a short Markdown summary of a scan, sized for a
// GitHub Actions step summary or a pull-request comment.
package markdown

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/Jaisev-Sachdev/qready/internal/model"
	"github.com/Jaisev-Sachdev/qready/internal/report/textsafe"
)

// Options controls the summary.
type Options struct {
	MaxRows int // findings table rows (default 15)
}

var icon = map[string]string{"good": "🟢", "warn": "🟠", "bad": "🔴", "neutral": "⚪"}

// cell escapes repository-controlled text (library names, params) for a
// table cell: no raw HTML, links, mentions or line breaks.
func cell(s string) string { return textsafe.Markdown(s) }

// Write renders the summary.
func Write(w io.Writer, r *model.Result, o Options) error {
	if o.MaxRows <= 0 {
		o.MaxRows = 15
	}
	s := r.Score
	var b strings.Builder
	fmt.Fprintf(&b, "## qready: %d/100\n\n", s.Score)
	if s.Headline != "" {
		fmt.Fprintf(&b, "%s\n\n", textsafe.Markdown(s.Headline))
	}
	b.WriteString("| | Verdict | Why |\n|---|---|---|\n")
	for _, v := range []struct {
		name string
		v    model.Verdict
	}{{"Recorded traffic (key exchange)", s.KEX}, {"Signatures", s.SIG}, {"Visibility", s.Visibility}} {
		fmt.Fprintf(&b, "| %s | %s %s | %s |\n", v.name, icon[v.v.Level], cell(v.v.State), cell(v.v.Reason))
	}
	if pr := r.Profile; pr != nil {
		fmt.Fprintf(&b, "\n**Profile: %s** (`%s`, score unchanged)\n\n| | Verdict | Due | Why |\n|---|---|---|---|\n", cell(pr.Title), cell(pr.ID))
		for _, v := range []struct {
			name string
			v    model.ProfileVerdict
		}{{"Key exchange", pr.KEX}, {"Signatures", pr.SIG}} {
			fmt.Fprintf(&b, "| %s | %s %s | %s | %s |\n", v.name, icon[v.v.Level], cell(v.v.State), cell(v.v.Due), cell(v.v.Reason))
		}
		for i, a := range pr.Advisories {
			if i == 0 {
				b.WriteString("\n")
			}
			if i == o.MaxRows {
				fmt.Fprintf(&b, "- …and %d more advisories.\n", len(pr.Advisories)-o.MaxRows)
				break
			}
			fmt.Fprintf(&b, "- %s advisory: %s (`%s`)\n", cell(a.Kind), cell(a.Message), cell(a.Location))
		}
	}

	var act []model.Finding
	newCount, hasBaseline := 0, false
	for _, f := range r.Visible() {
		if f.Baseline != "" {
			hasBaseline = true
		}
		if !f.Penalisable() {
			continue
		}
		act = append(act, f)
		if f.Baseline == "new" {
			newCount++
		}
	}
	sort.SliceStable(act, func(i, j int) bool {
		a, c := act[i], act[j]
		if (a.Baseline == "new") != (c.Baseline == "new") {
			return a.Baseline == "new"
		}
		if (a.Exposure == model.ExposureHNDL) != (c.Exposure == model.ExposureHNDL) {
			return a.Exposure == model.ExposureHNDL
		}
		return false
	})
	b.WriteString("\n")
	if hasBaseline {
		fmt.Fprintf(&b, "**%d new actionable finding(s)** relative to the baseline.\n\n", newCount)
	}
	if len(act) == 0 {
		b.WriteString("No actionable findings.\n")
	} else {
		fmt.Fprintf(&b, "### Actionable findings (%d)\n\n", len(act))
		b.WriteString("| Rule | Where | Algorithm | Exposure | Confidence |\n|---|---|---|---|---|\n")
		for i, f := range act {
			if i == o.MaxRows {
				fmt.Fprintf(&b, "\n…and %d more. See the SARIF results or the HTML report.\n", len(act)-o.MaxRows)
				break
			}
			where := f.Loc.File
			if f.Loc.StartLine > 0 {
				where = fmt.Sprintf("%s:%d", f.Loc.File, f.Loc.StartLine)
			}
			alg := f.Algorithm
			if f.Params != "" {
				alg += " " + f.Params
			}
			mark := ""
			if f.Baseline == "new" {
				mark = " 🆕"
			}
			fmt.Fprintf(&b, "| %s%s | `%s` | %s | %s | %s |\n", f.RuleID, mark, textsafe.Code(where), cell(alg), f.Exposure, f.Confidence)
		}
	}
	fmt.Fprintf(&b, "\n<sub>qready %s · rules as of %s · scoring %s · %d files analysed</sub>\n",
		r.Tool.Version, r.RulesAsOf, s.Version, r.Stats.FilesAnalysed)
	_, err := io.WriteString(w, b.String())
	return err
}
