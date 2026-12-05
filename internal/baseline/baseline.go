// Package baseline compares scan results by finding fingerprint, so pull
// requests fail only on new findings and the existing backlog does not
// block adoption.
package baseline

import (
	"github.com/Jaisev-Sachdev/qready/internal/model"
)

// Mark sets Finding.Baseline to "new" or "existing" relative to base.
func Mark(r *model.Result, base *model.Result) {
	known := map[string]bool{}
	for _, f := range base.Findings {
		known[f.Fingerprint] = true
	}
	for i := range r.Findings {
		if known[r.Findings[i].Fingerprint] {
			r.Findings[i].Baseline = "existing"
		} else {
			r.Findings[i].Baseline = "new"
		}
	}
}

// Diff is the change between two results.
type Diff struct {
	New      []model.Finding `json:"new"`
	Fixed    []model.Finding `json:"fixed"`
	Existing int             `json:"existing"`
	OldScore int             `json:"old_score"`
	NewScore int             `json:"new_score"`
}

// Compare returns new and fixed visible findings.
func Compare(old, cur *model.Result) Diff {
	d := Diff{OldScore: old.Score.Score, NewScore: cur.Score.Score, New: []model.Finding{}, Fixed: []model.Finding{}}
	om, nm := index(old), index(cur)
	for fp, f := range nm {
		if _, ok := om[fp]; ok {
			d.Existing++
		} else {
			d.New = append(d.New, f)
		}
	}
	for fp, f := range om {
		if _, ok := nm[fp]; !ok {
			d.Fixed = append(d.Fixed, f)
		}
	}
	sortFs(d.New)
	sortFs(d.Fixed)
	return d
}

func index(r *model.Result) map[string]model.Finding {
	m := map[string]model.Finding{}
	for _, f := range r.Visible() {
		m[f.Fingerprint] = f
	}
	return m
}

func sortFs(fs []model.Finding) {
	for i := 1; i < len(fs); i++ {
		for j := i; j > 0 && less(fs[j], fs[j-1]); j-- {
			fs[j], fs[j-1] = fs[j-1], fs[j]
		}
	}
}

func less(a, b model.Finding) bool {
	if a.Loc.File != b.Loc.File {
		return a.Loc.File < b.Loc.File
	}
	if a.Loc.StartLine != b.Loc.StartLine {
		return a.Loc.StartLine < b.Loc.StartLine
	}
	return a.RuleID < b.RuleID
}

// FailOn decides the exit status for --fail-on hndl|any|new|none.
// Only actionable (penalisable) visible findings can fail a build.
func FailOn(r *model.Result, mode string) bool {
	for _, f := range r.Visible() {
		if !f.Penalisable() {
			continue
		}
		switch mode {
		case "any":
			return true
		case "hndl":
			if f.Exposure == model.ExposureHNDL {
				return true
			}
		case "new":
			if f.Baseline != "existing" {
				return true
			}
		}
	}
	return false
}

// CountNew returns the number of actionable new findings.
func CountNew(r *model.Result) int {
	n := 0
	for _, f := range r.Visible() {
		if f.Penalisable() && f.Baseline != "existing" {
			n++
		}
	}
	return n
}
