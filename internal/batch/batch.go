// Package batch clones a frozen list of public repositories, scans each and
// writes one JSONL dataset line per repository (the launch-report dataset).
package batch

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Jaisev-Sachdev/qready/internal/gitclone"
	"github.com/Jaisev-Sachdev/qready/internal/model"
	"github.com/Jaisev-Sachdev/qready/internal/report/cbom"
	"github.com/Jaisev-Sachdev/qready/internal/scan"
)

// Repo is one entry of the list.
type Repo struct {
	URL      string `yaml:"url" json:"url"`
	SHA      string `yaml:"sha,omitempty" json:"sha,omitempty"`
	Category string `yaml:"category,omitempty" json:"category,omitempty"`
	Group    string `yaml:"group,omitempty" json:"group,omitempty"` // seed | library | control | candidate
	Stars    int    `yaml:"stars,omitempty" json:"stars,omitempty"`
	Note     string `yaml:"note,omitempty" json:"note,omitempty"`
}

// List is list.yaml / launch-list.yaml.
type List struct {
	Name   string `yaml:"name"`
	Frozen string `yaml:"frozen,omitempty"` // date the SHAs were resolved
	Repos  []Repo `yaml:"repos"`
}

// Load reads a list file.
func Load(path string) (*List, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var l List
	if err := yaml.Unmarshal(b, &l); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &l, nil
}

// Freeze resolves each repo's default-branch HEAD (when no SHA is set) and
// stamps the date. Commit the frozen list before running the full scan.
func Freeze(ctx context.Context, l *List, now time.Time) error {
	for i := range l.Repos {
		if l.Repos[i].SHA != "" {
			continue
		}
		sha, err := gitclone.LsRemote(ctx, l.Repos[i].URL, "")
		if err != nil {
			return err
		}
		l.Repos[i].SHA = sha
	}
	l.Frozen = now.UTC().Format("2006-01-02")
	return nil
}

// Save writes a list.
func Save(path string, l *List) error {
	b, err := yaml.Marshal(l)
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

// Line is one dataset record.
type Line struct {
	Repo         string             `json:"repo"`
	URL          string             `json:"url"`
	SHA          string             `json:"sha"`
	Category     string             `json:"category,omitempty"`
	Group        string             `json:"group,omitempty"`
	ScannedAt    time.Time          `json:"scanned_at"`
	Tool         string             `json:"tool_version"`
	Scoring      string             `json:"scoring_version"`
	Score        *model.ScoreResult `json:"score,omitempty"`
	CountsByRule map[string]int     `json:"counts_by_rule,omitempty"`
	CountsByTier map[string]int     `json:"counts_by_tier,omitempty"`
	Stats        *model.Stats       `json:"stats,omitempty"`
	Findings     []model.Finding    `json:"findings,omitempty"` // visible prod findings
	Dependencies int                `json:"dependencies"`
	Error        string             `json:"error,omitempty"`
}

// Options for Run.
type Options struct {
	WorkDir     string // clones go here; default: a temp dir
	CBOMDir     string // optional: write <repo>.cdx.json per repository
	Keep        bool   // keep clones
	AllowLatest bool   // allow entries without a frozen SHA
	ToolVersion string
	Log         io.Writer
	// RepoTimeout bounds clone + scan of one repository (default 30m), so a
	// stalled server or a pathological tree cannot stall the whole batch.
	RepoTimeout time.Duration
}

// DefaultRepoTimeout is used when Options.RepoTimeout is zero.
const DefaultRepoTimeout = 30 * time.Minute

var unsafe = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// Slug turns a repository URL into "owner__repo". The result is used as a
// directory and file name, so it never contains a separator and is never
// empty, "." or "..".
func Slug(url string) string {
	u := strings.TrimSuffix(strings.TrimSuffix(url, "/"), ".git")
	if !strings.Contains(u, "://") {
		u = strings.Replace(u, ":", "/", 1) // scp-style git@host:owner/repo
	}
	parts := strings.Split(u, "/")
	if len(parts) >= 2 {
		u = parts[len(parts)-2] + "__" + parts[len(parts)-1]
	}
	u = strings.TrimLeft(unsafe.ReplaceAllString(u, "_"), ".")
	if u == "" {
		u = "_"
	}
	return u
}

// Run scans every repository and writes JSONL to out.
func Run(ctx context.Context, l *List, out io.Writer, o Options) (err error) {
	if o.Log == nil {
		o.Log = io.Discard
	}
	if o.WorkDir == "" {
		d, err := os.MkdirTemp("", "qready-batch-")
		if err != nil {
			return err
		}
		o.WorkDir = d
		if !o.Keep {
			defer func() { _ = os.RemoveAll(d) }()
		}
	}
	if o.CBOMDir != "" {
		if err := os.MkdirAll(o.CBOMDir, 0o755); err != nil {
			return err
		}
	}
	bw := bufio.NewWriter(out)
	// A failed flush (full disk) must fail the run, not truncate the dataset.
	defer func() {
		if ferr := bw.Flush(); err == nil {
			err = ferr
		}
	}()
	enc := json.NewEncoder(bw)
	enc.SetEscapeHTML(false)
	for i, repo := range l.Repos {
		if err := ctx.Err(); err != nil {
			return err
		}
		slug := Slug(repo.URL)
		fmt.Fprintf(o.Log, "[%d/%d] %s\n", i+1, len(l.Repos), repo.URL)
		line := Line{Repo: slug, URL: repo.URL, SHA: repo.SHA, Category: repo.Category, Group: repo.Group, Tool: o.ToolVersion}
		if repo.SHA == "" && !o.AllowLatest {
			line.Error = "no frozen sha (run `qready batch freeze` first, or pass --allow-unfrozen)"
			_ = enc.Encode(line)
			continue
		}
		// Validate before touching the filesystem: the clone dir is removed
		// first, and a bad entry must not get anywhere near RemoveAll.
		if !gitclone.IsURL(repo.URL) || strings.HasPrefix(repo.URL, "-") {
			line.Error = fmt.Sprintf("not a git URL: %q", repo.URL)
			_ = enc.Encode(line)
			continue
		}
		dir := filepath.Join(o.WorkDir, slug)
		_ = os.RemoveAll(dir)
		sha, res, err := cloneAndScan(ctx, o, repo, slug, dir)
		if sha != "" {
			line.SHA = sha
		}
		if !o.Keep {
			_ = os.RemoveAll(dir)
		}
		if err != nil {
			line.Error = err.Error()
			_ = enc.Encode(line)
			continue
		}
		res.Target.Path = repo.URL // never leak local paths into the dataset
		line.ScannedAt = res.ScanTime
		line.Scoring = res.ScoringVersion
		line.Score = &res.Score
		line.Stats = &res.Stats
		line.Dependencies = len(res.Dependencies)
		line.CountsByRule, line.CountsByTier = map[string]int{}, map[string]int{}
		for _, f := range res.Visible() {
			if f.Context != model.CtxProd {
				continue
			}
			line.Findings = append(line.Findings, f)
			line.CountsByRule[f.RuleID]++
			line.CountsByTier[string(f.Tier)]++
		}
		if o.CBOMDir != "" {
			fh, err := os.Create(filepath.Join(o.CBOMDir, slug+".cdx.json"))
			if err == nil {
				err = cbom.Write(fh, res, "1.6")
				if cerr := fh.Close(); err == nil {
					err = cerr
				}
			}
			if err != nil {
				fmt.Fprintf(o.Log, "  cbom: %v\n", err)
			}
		}
		if err := enc.Encode(line); err != nil {
			return err
		}
	}
	return nil
}

// Summary aggregates a dataset for a quick look (not the report itself).
func Summary(lines []Line) map[string]any {
	byCat := map[string][]int{}
	errs := 0
	for _, l := range lines {
		if l.Error != "" || l.Score == nil {
			errs++
			continue
		}
		byCat[l.Category] = append(byCat[l.Category], l.Score.Score)
	}
	cats := make([]string, 0, len(byCat))
	for c := range byCat {
		cats = append(cats, c)
	}
	sort.Strings(cats)
	out := map[string]any{"repos": len(lines), "errors": errs}
	for _, c := range cats {
		s := byCat[c]
		sum := 0
		for _, v := range s {
			sum += v
		}
		out["category:"+c] = map[string]any{"n": len(s), "mean_score": float64(sum) / float64(len(s))}
	}
	return out
}

// cloneAndScan clones repo into dir and scans it within o.RepoTimeout.
// sha is set once the clone succeeds, even if the scan then fails.
func cloneAndScan(ctx context.Context, o Options, repo Repo, slug, dir string) (sha string, res *model.Result, err error) {
	limit := o.RepoTimeout
	if limit <= 0 {
		limit = DefaultRepoTimeout
	}
	rctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	defer func() {
		if err != nil && ctx.Err() == nil && errors.Is(rctx.Err(), context.DeadlineExceeded) {
			err = fmt.Errorf("timed out after %s", limit)
		}
	}()
	sha, err = gitclone.Clone(rctx, repo.URL, repo.SHA, dir)
	if err != nil {
		return "", nil, err
	}
	res, err = scan.Run(rctx, scan.Options{
		Root: dir, ToolVersion: o.ToolVersion, NoRepoConfig: true,
		Target: model.Target{Name: slug, GitURL: repo.URL, GitSHA: sha},
	})
	return sha, res, err
}
