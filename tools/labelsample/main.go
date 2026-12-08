// Command labelsample draws the sample of findings to label for the
// precision table in docs/accuracy.md. The rule is fixed before any scan
// is seen, so the sample cannot be picked after the results:
//
//  1. Group a batch dataset's findings by repository and tier.
//  2. Within each group, order findings by SHA-256 of
//     "<repo>\x1f<fingerprint>" (lowest first).
//  3. Take the first c of each group, where c is the smallest whole number
//     from 4 up for which the sample has at least -min findings (300). Every
//     repository and tier is represented, and no large repository can fill
//     the sample on its own.
//
// It writes one JSON object per sampled finding, with what a labeller needs
// to find the code: repository, commit, file, line, rule and snippet.
//
//	go run ./tools/labelsample -dataset dataset.jsonl -out sample.jsonl
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/Jaisev-Sachdev/qready/internal/batch"
	"github.com/Jaisev-Sachdev/qready/internal/model"
)

// Item is one finding to label.
type Item struct {
	Repo        string `json:"repo"`
	URL         string `json:"url"`
	SHA         string `json:"sha"`
	Category    string `json:"category"`
	Group       string `json:"group"`
	Fingerprint string `json:"fingerprint"`
	RuleID      string `json:"rule_id"`
	Tier        string `json:"tier"`
	Title       string `json:"title"`
	Message     string `json:"message"`
	Algorithm   string `json:"algorithm"`
	Params      string `json:"params,omitempty"`
	Symbol      string `json:"symbol,omitempty"`
	Role        string `json:"role"`
	Status      string `json:"status"`
	Confidence  string `json:"confidence"`
	File        string `json:"file"`
	Line        int    `json:"line,omitempty"`
	Lines       []int  `json:"lines,omitempty"`
	Snippet     string `json:"snippet,omitempty"`
}

func main() {
	dataset := flag.String("dataset", "dataset.jsonl", "batch dataset (JSONL)")
	out := flag.String("out", "-", "sample output (JSONL), - for stdout")
	minN := flag.Int("min", 300, "smallest sample size")
	flag.Parse()
	lines, err := readDataset(*dataset)
	if err == nil {
		var items []Item
		var c int
		items, c = Sample(lines, *minN)
		if err = write(*out, items); err == nil {
			fmt.Fprintf(os.Stderr, "%d findings sampled, at most %d per repository and tier\n", len(items), c)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "labelsample:", err)
		os.Exit(1)
	}
}

func readDataset(path string) ([]batch.Line, error) {
	fh, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = fh.Close() }()
	var out []batch.Line
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 1<<20), 1<<28)
	for n := 1; sc.Scan(); n++ {
		if strings.TrimSpace(sc.Text()) == "" {
			continue
		}
		var l batch.Line
		if err := json.Unmarshal(sc.Bytes(), &l); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, n, err)
		}
		out = append(out, l)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, uniqueRepos(out)
}

// uniqueRepos rejects a dataset that lists a repository twice: the cap is
// per repository and tier, and two lines for one repository would each get
// their own.
func uniqueRepos(lines []batch.Line) error {
	seen := map[string]bool{}
	for _, l := range lines {
		if seen[l.Repo] {
			return fmt.Errorf("repository %s appears more than once", l.Repo)
		}
		seen[l.Repo] = true
	}
	return nil
}

// rank orders findings within a group: a hash, so the order is fixed by the
// data and not by anyone's choice.
func rank(repo, fingerprint string) string {
	h := sha256.Sum256([]byte(repo + "\x1f" + fingerprint))
	return hex.EncodeToString(h[:])
}

// Sample applies the rule in the package comment and returns the sample,
// ordered by repository, tier and rank, with the per-group cap it used.
func Sample(lines []batch.Line, minN int) ([]Item, int) {
	type group struct {
		line  *batch.Line
		tier  string
		found []model.Finding
	}
	var groups []*group
	total := 0
	for i := range lines {
		l := &lines[i]
		if l.Error != "" {
			continue
		}
		byTier := map[string]*group{}
		seen := map[string]bool{}
		for _, f := range l.Findings {
			if seen[f.Fingerprint] {
				continue
			}
			seen[f.Fingerprint] = true
			g := byTier[string(f.Tier)]
			if g == nil {
				g = &group{line: l, tier: string(f.Tier)}
				byTier[string(f.Tier)] = g
				groups = append(groups, g)
			}
			g.found = append(g.found, f)
			total++
		}
	}
	for _, g := range groups {
		sort.Slice(g.found, func(i, j int) bool {
			return rank(g.line.Repo, g.found[i].Fingerprint) < rank(g.line.Repo, g.found[j].Fingerprint)
		})
	}
	sort.Slice(groups, func(i, j int) bool {
		if groups[i].line.Repo != groups[j].line.Repo {
			return groups[i].line.Repo < groups[j].line.Repo
		}
		return groups[i].tier < groups[j].tier
	})
	size := func(c int) int {
		n := 0
		for _, g := range groups {
			n += min(c, len(g.found))
		}
		return n
	}
	c := 4
	for size(c) < minN && size(c) < total {
		c++
	}
	var items []Item
	for _, g := range groups {
		for _, f := range g.found[:min(c, len(g.found))] {
			l := g.line
			items = append(items, Item{
				Repo: l.Repo, URL: l.URL, SHA: l.SHA, Category: l.Category, Group: l.Group,
				Fingerprint: f.Fingerprint, RuleID: f.RuleID, Tier: string(f.Tier), Title: f.Title, Message: f.Message,
				Algorithm: f.Algorithm, Params: f.Params, Symbol: f.Symbol, Role: string(f.Role), Status: string(f.Status),
				Confidence: string(f.Confidence), File: f.Loc.File, Line: f.Loc.StartLine, Lines: f.Lines, Snippet: f.Loc.Snippet,
			})
		}
	}
	return items, c
}

func write(path string, items []Item) (err error) {
	var w io.Writer = os.Stdout
	if path != "-" {
		var fh *os.File
		if fh, err = os.Create(path); err != nil {
			return err
		}
		defer func() {
			if cerr := fh.Close(); err == nil {
				err = cerr
			}
		}()
		w = fh
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	for _, it := range items {
		if err := enc.Encode(it); err != nil {
			return err
		}
	}
	return nil
}
