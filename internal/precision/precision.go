// Package precision joins hand labels (testdata/labels.jsonl) with scan
// findings by fingerprint (and repo, when the label names one) and reports
// precision per rule family and tier (spec §6 item 8). It never invents
// numbers: unlabelled findings are reported as such.
package precision

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/Jaisev-Sachdev/qready/internal/model"
)

// Label is one line of labels.jsonl.
type Label struct {
	Fingerprint string `json:"fingerprint"`
	Label       string `json:"label"` // TP | FP | unclear
	Reason      string `json:"reason,omitempty"`
	Labeller    string `json:"labeller,omitempty"`
	Repo        string `json:"repo,omitempty"`    // when set, only this repo's finding matches
	RuleID      string `json:"rule_id,omitempty"` // copied for readability; the join uses fingerprint and repo
}

// Row is one table row.
type Row struct {
	Family    string  `json:"family"` // QR1xx ...
	Tier      string  `json:"tier"`
	TP        int     `json:"tp"`
	FP        int     `json:"fp"`
	Unclear   int     `json:"unclear"`
	Unlabeled int     `json:"unlabeled"`
	Precision float64 `json:"precision"` // TP/(TP+FP); -1 when no TP/FP labels
}

// ReadLabels parses a labels.jsonl file.
func ReadLabels(path string) ([]Label, error) {
	fh, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = fh.Close() }()
	var out []Label
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		var l Label
		if err := json.Unmarshal([]byte(line), &l); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, n, err)
		}
		l.Label = strings.ToUpper(l.Label)
		if l.Label == "UNCLEAR" {
			l.Label = "unclear"
		}
		out = append(out, l)
	}
	return out, sc.Err()
}

// RepoFinding is a finding with the repository it was found in.
// Fingerprints have no repository component, so the same go.mod finding in
// two repositories has one fingerprint; the repo tells them apart.
type RepoFinding struct {
	Repo string // batch "repo" (owner__name), or the scan's target name
	model.Finding
}

// ReadFindings loads findings from scan JSON files (repo: the result's
// target name) or batch JSONL datasets (repo: each line's "repo").
func ReadFindings(paths []string) ([]RepoFinding, error) {
	var out []RepoFinding
	add := func(repo string, fs []model.Finding) {
		for _, f := range fs {
			out = append(out, RepoFinding{Repo: repo, Finding: f})
		}
	}
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		if strings.HasSuffix(p, ".jsonl") {
			for i, line := range strings.Split(string(b), "\n") {
				if strings.TrimSpace(line) == "" {
					continue
				}
				var l struct {
					Repo     string          `json:"repo"`
					Findings []model.Finding `json:"findings"`
				}
				if err := json.Unmarshal([]byte(line), &l); err != nil {
					return nil, fmt.Errorf("%s:%d: %w", p, i+1, err)
				}
				add(l.Repo, l.Findings)
			}
			continue
		}
		var r model.Result
		if err := json.Unmarshal(b, &r); err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		add(r.Target.Name, r.Visible())
	}
	return out, nil
}

// labelIndex matches findings to labels: a label with a repo matches only
// that repo's finding; a label without one matches the fingerprint in any
// repo. A repo-specific label wins over a repo-less one.
type labelIndex struct {
	byRepo map[[2]string]Label // (repo, fingerprint)
	byFP   map[string]Label    // labels without a repo
}

func indexLabels(labels []Label) labelIndex {
	ix := labelIndex{byRepo: map[[2]string]Label{}, byFP: map[string]Label{}}
	for _, l := range labels {
		if l.Repo != "" {
			ix.byRepo[[2]string{l.Repo, l.Fingerprint}] = l
		} else {
			ix.byFP[l.Fingerprint] = l
		}
	}
	return ix
}

func (ix labelIndex) lookup(f RepoFinding) (Label, bool) {
	if l, ok := ix.byRepo[[2]string{f.Repo, f.Fingerprint}]; ok {
		return l, true
	}
	l, ok := ix.byFP[f.Fingerprint]
	return l, ok
}

func family(rule string) string {
	if len(rule) >= 3 {
		return rule[:3] + "xx"
	}
	return rule
}

// Compute builds the precision table. A finding is counted once per
// (repo, fingerprint): two scans of one repo count it once, the same
// finding in two repos counts twice.
func Compute(labels []Label, findings []RepoFinding) []Row {
	ix := indexLabels(labels)
	rows := map[string]*Row{}
	seen := map[[2]string]bool{}
	for _, f := range findings {
		id := [2]string{f.Repo, f.Fingerprint}
		if seen[id] {
			continue
		}
		seen[id] = true
		k := family(f.RuleID) + "|" + string(f.Tier)
		r := rows[k]
		if r == nil {
			r = &Row{Family: family(f.RuleID), Tier: string(f.Tier)}
			rows[k] = r
		}
		l, ok := ix.lookup(f)
		switch {
		case !ok:
			r.Unlabeled++
		case l.Label == "TP":
			r.TP++
		case l.Label == "FP":
			r.FP++
		default:
			r.Unclear++
		}
	}
	out := make([]Row, 0, len(rows))
	for _, r := range rows {
		r.Precision = -1
		if r.TP+r.FP > 0 {
			r.Precision = float64(r.TP) / float64(r.TP+r.FP)
		}
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Family != out[j].Family {
			return out[i].Family < out[j].Family
		}
		return out[i].Tier < out[j].Tier
	})
	return out
}

// Unmatched returns the labels that match no finding (same repo rules as
// Compute: a label with a repo needs that repo's finding). A rule,
// algorithm or path change alters fingerprints, and those labels would
// otherwise vanish from the table without a trace (their findings show up
// as unlabelled). Report them so a relabel is a decision, not an accident.
func Unmatched(labels []Label, findings []RepoFinding) []Label {
	inRepo := make(map[[2]string]bool, len(findings))
	anyRepo := make(map[string]bool, len(findings))
	for _, f := range findings {
		inRepo[[2]string{f.Repo, f.Fingerprint}] = true
		anyRepo[f.Fingerprint] = true
	}
	var out []Label
	for _, l := range labels {
		matched := anyRepo[l.Fingerprint]
		if l.Repo != "" {
			matched = inRepo[[2]string{l.Repo, l.Fingerprint}]
		}
		if !matched {
			out = append(out, l)
		}
	}
	return out
}

// WriteTable prints a Markdown table (ready for docs/accuracy.md).
func WriteTable(w io.Writer, rows []Row) {
	fmt.Fprintln(w, "| Rule family | Tier | TP | FP | Unclear | Unlabelled | Precision |")
	fmt.Fprintln(w, "|---|---|---:|---:|---:|---:|---:|")
	var tp, fp int
	for _, r := range rows {
		p := "n/a"
		if r.Precision >= 0 {
			p = fmt.Sprintf("%.1f%%", 100*r.Precision)
		}
		fmt.Fprintf(w, "| %s | %s | %d | %d | %d | %d | %s |\n", r.Family, r.Tier, r.TP, r.FP, r.Unclear, r.Unlabeled, p)
		tp += r.TP
		fp += r.FP
	}
	total := "n/a"
	if tp+fp > 0 {
		total = fmt.Sprintf("%.1f%%", 100*float64(tp)/float64(tp+fp))
	}
	fmt.Fprintf(w, "| **all** | | %d | %d | | | %s |\n", tp, fp, total)
}
