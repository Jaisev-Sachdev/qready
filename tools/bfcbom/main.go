// Command bfcbom scores qready on the bar exam of BF-CBOM, the University of
// Bern's benchmark of CBOM generators (https://github.com/SEG-UNIBE/BF-CBOM).
// The bar exam is three micro projects (Java, Python and Go) with 14 known
// cryptographic calls and 8 decoys each. The tool scans each project, writes
// the CycloneDX 1.7 CBOM that BF-CBOM itself scores, and applies the
// benchmark's published rules to it: the header of
// experiments/corpus/micro/ground_truth.yaml and analysis/groundtruth.py.
//
// BF-CBOM is GPL-3.0, so nothing of it is copied into this repository: point
// the tool at a checkout. The scoring is a reimplementation of the rules, not
// BF-CBOM's own harness, and the mapping from qready's component names to
// BF-CBOM's algorithm groups is this tool's (groupOf).
//
//	git clone https://github.com/SEG-UNIBE/BF-CBOM ../BF-CBOM
//	go run ./tools/bfcbom -bfcbom ../BF-CBOM           # print the table
//	go run ./tools/bfcbom -bfcbom ../BF-CBOM -check    # fail unless it matches baseline.json
//	go run ./tools/bfcbom -bfcbom ../BF-CBOM -update   # rewrite baseline.json
//
// Build with cgo: without it Python and Java fall back to the lexical tier,
// and -check fails on the tier. docs/accuracy.md publishes the results.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Jaisev-Sachdev/qready/internal/model"
	"github.com/Jaisev-Sachdev/qready/internal/report/cbom"
	"github.com/Jaisev-Sachdev/qready/internal/scan"
)

const truthPath = "experiments/corpus/micro/ground_truth.yaml"

// baseline is the committed result -check compares with.
type baseline struct {
	GroundTruth string           `json:"ground_truth"`
	Projects    map[string]score `json:"projects"`
}

func main() {
	dir := flag.String("bfcbom", "", "path to a BF-CBOM checkout (required)")
	base := flag.String("baseline", "tools/bfcbom/baseline.json", "baseline file for -check and -update")
	check := flag.Bool("check", false, "exit 1 unless the result equals the baseline")
	update := flag.Bool("update", false, "write the result to the baseline")
	flag.Parse()
	if *dir == "" {
		fmt.Fprintln(os.Stderr, "bfcbom: -bfcbom is required (a BF-CBOM checkout)")
		os.Exit(2)
	}
	if err := run(os.Stdout, *dir, *base, *check, *update); err != nil {
		fmt.Fprintln(os.Stderr, "bfcbom:", err)
		os.Exit(1)
	}
}

func run(w io.Writer, dir, basePath string, check, update bool) error {
	version, projects, err := loadTruth(filepath.Join(dir, filepath.FromSlash(truthPath)))
	if err != nil {
		return err
	}
	got := baseline{GroundTruth: version, Projects: map[string]score{}}
	for _, p := range projects {
		s, err := scanProject(dir, p)
		if err != nil {
			return fmt.Errorf("%s: %w", p.name, err)
		}
		got.Projects[p.name] = s
	}
	writeTable(w, version, projects, got)

	switch {
	case update:
		b, err := json.MarshalIndent(got, "", "  ")
		if err != nil {
			return err
		}
		return os.WriteFile(basePath, append(b, '\n'), 0o644)
	case check:
		b, err := os.ReadFile(basePath)
		if err != nil {
			return err
		}
		var want baseline
		if err := json.Unmarshal(b, &want); err != nil {
			return fmt.Errorf("%s: %w", basePath, err)
		}
		if diff := compare(want, got); diff != "" {
			return fmt.Errorf("result differs from %s:\n%s\nIf the change is intended, run with -update and update docs/accuracy.md", basePath, diff)
		}
		fmt.Fprintf(w, "\nMatches %s.\n", basePath)
	}
	return nil
}

// scanProject scans one micro project as the CLI does by default and scores
// its CycloneDX 1.7 CBOM.
func scanProject(dir string, p project) (score, error) {
	root := filepath.Join(dir, filepath.FromSlash(p.path))
	if st, err := os.Stat(root); err != nil || !st.IsDir() {
		return score{}, fmt.Errorf("project directory %s not found", root)
	}
	res, err := scan.Run(context.Background(), scan.Options{
		Root:    root,
		Workers: 1,
		Now:     time.Unix(0, 0).UTC(),
		Target:  model.Target{Name: p.name, Path: root},
	})
	if err != nil {
		return score{}, err
	}
	b, err := cbom.Marshal(res, "1.7")
	if err != nil {
		return score{}, err
	}
	recs, err := cbomRecords(b)
	if err != nil {
		return score{}, err
	}
	s := scoreProject(p, recs)
	s.Tier = res.Stats.LanguageTier[p.language]
	return s, nil
}

// cbomRecords reads the located cryptographic records of a CycloneDX CBOM:
// one per component occurrence. Library components (the dependency
// inventory) are left out, as BF-CBOM leaves them out.
func cbomRecords(b []byte) ([]record, error) {
	var doc struct {
		Components []struct {
			Type             string `json:"type"`
			Name             string `json:"name"`
			CryptoProperties *struct {
				AssetType string `json:"assetType"`
			} `json:"cryptoProperties"`
			Evidence *struct {
				Occurrences []struct {
					Location string `json:"location"`
					Line     int    `json:"line"`
				} `json:"occurrences"`
			} `json:"evidence"`
		} `json:"components"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	var recs []record
	for _, c := range doc.Components {
		if c.Type != "cryptographic-asset" || c.Evidence == nil {
			continue
		}
		at := ""
		if c.CryptoProperties != nil {
			at = c.CryptoProperties.AssetType
		}
		for _, o := range c.Evidence.Occurrences {
			recs = append(recs, record{file: o.Location, line: o.Line, group: groupOf(c.Name), assetType: at})
		}
	}
	return recs, nil
}

func writeTable(w io.Writer, version string, projects []project, got baseline) {
	fmt.Fprintf(w, "BF-CBOM bar exam, ground truth %s\n\n", version)
	fmt.Fprintln(w, "| Project | Tier | Calls found, of 14 (bar: 7) | Strict | Public-key calls found | Correct places | Precision | Decoys hit |")
	fmt.Fprintln(w, "|---|---|---:|---:|---:|---:|---:|---:|")
	for _, p := range projects {
		s := got.Projects[p.name]
		prec := "–"
		if v := s.precision(); v >= 0 {
			prec = fmt.Sprintf("%.2f", v)
		}
		fmt.Fprintf(w, "| %s | %s | %d of %d | %d | %d of %d | %d of %d | %s | %d of %d |\n",
			p.name, s.Tier, len(s.HitsLenient), s.Items, len(s.HitsStrict), s.InScopeHits, s.InScope,
			s.SitesCorrect, s.SitesInFile, prec, len(s.DecoysHit), s.Decoys)
	}
	fmt.Fprintln(w)
	for _, p := range projects {
		s := got.Projects[p.name]
		var inScope, outScope []string
		for _, it := range p.items {
			if slices.Contains(s.HitsLenient, it.id) {
				continue
			}
			if publicKey[it.group] {
				inScope = append(inScope, it.id)
			} else {
				outScope = append(outScope, it.id)
			}
		}
		verdict := "bar failed"
		if s.passes() {
			verdict = "bar passed"
		}
		fmt.Fprintf(w, "- %s: %s. Missed in scope: %s. Missed out of scope (not public-key): %s.", p.name, verdict, list(inScope), list(outScope))
		if len(s.FalseSites) > 0 {
			parts := make([]string, len(s.FalseSites))
			for i, f := range s.FalseSites {
				parts[i] = fmt.Sprintf("line %d (%s)", f.Line, strings.Join(f.Groups, ", "))
			}
			fmt.Fprintf(w, " False places: %s.", strings.Join(parts, "; "))
		}
		if len(s.DecoysHit) > 0 {
			fmt.Fprintf(w, " Decoys hit: %s.", strings.Join(s.DecoysHit, ", "))
		}
		fmt.Fprintln(w)
	}
}

// compare describes how got differs from want, or returns "".
func compare(want, got baseline) string {
	var b bytes.Buffer
	if want.GroundTruth != got.GroundTruth {
		fmt.Fprintf(&b, "ground truth: baseline %s, checkout %s\n", want.GroundTruth, got.GroundTruth)
	}
	names := map[string]bool{}
	for n := range want.Projects {
		names[n] = true
	}
	for n := range got.Projects {
		names[n] = true
	}
	for _, n := range sorted(names) {
		wj, _ := json.Marshal(want.Projects[n])
		gj, _ := json.Marshal(got.Projects[n])
		if !bytes.Equal(wj, gj) {
			fmt.Fprintf(&b, "%s:\n  baseline %s\n  now      %s\n", n, wj, gj)
		}
	}
	return b.String()
}

func list(xs []string) string {
	if len(xs) == 0 {
		return "none"
	}
	return strings.Join(xs, ", ")
}
