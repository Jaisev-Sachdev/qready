// Package scan is the pipeline: walk → classify → detect (worker pool) →
// normalise → suppress → dedupe → resolve posture → score. Output order is
// sorted and deterministic.
package scan

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Jaisev-Sachdev/qready/internal/deps"
	"github.com/Jaisev-Sachdev/qready/internal/detect"
	"github.com/Jaisev-Sachdev/qready/internal/detect/golang"
	"github.com/Jaisev-Sachdev/qready/internal/detect/java"
	"github.com/Jaisev-Sachdev/qready/internal/detect/lexical"
	"github.com/Jaisev-Sachdev/qready/internal/detect/python"
	"github.com/Jaisev-Sachdev/qready/internal/gitclone"
	"github.com/Jaisev-Sachdev/qready/internal/model"
	"github.com/Jaisev-Sachdev/qready/internal/posture"
	"github.com/Jaisev-Sachdev/qready/internal/ruleset"
	"github.com/Jaisev-Sachdev/qready/internal/score"
	"github.com/Jaisev-Sachdev/qready/internal/suppress"
	"github.com/Jaisev-Sachdev/qready/internal/walk"
)

// Options configure a scan.
type Options struct {
	Root          string
	IncludeTests  bool
	MinConfidence model.Confidence // "" = no filter
	NoRepoConfig  bool
	Workers       int
	MaxFileSize   int64
	Now           time.Time // scan timestamp (fixed in tests)
	ToolVersion   string
	Target        model.Target // optional overrides (name, git url/sha)
	Probes        []model.ProbeResult
	ProbeFindings []model.Finding
}

// Detectors are the per-language detectors. Python and Java use the
// tree-sitter AST tier when built with CGO, otherwise the lexical tier.
type Detectors struct {
	byLang map[string]detect.Detector
	tier   map[string]model.Tier
}

// NewDetectors wires the detectors available in this build.
func NewDetectors() *Detectors {
	d := &Detectors{byLang: map[string]detect.Detector{}, tier: map[string]model.Tier{}}
	d.byLang["go"], d.tier["go"] = golang.Detector{}, model.TierAST
	lexLangs := []string{"c", "cpp", "javascript", "typescript"}
	if python.Available() {
		d.byLang["python"], d.tier["python"] = python.New(), model.TierAST
	} else {
		lexLangs = append(lexLangs, "python")
	}
	if java.Available() {
		d.byLang["java"], d.tier["java"] = java.New(), model.TierAST
	} else {
		lexLangs = append(lexLangs, "java")
	}
	lex := lexical.New(lexLangs...)
	for _, l := range lexLangs {
		d.byLang[l], d.tier[l] = lex, model.TierLexical
	}
	return d
}

// Tiers reports the detection tier per language (for docs and --version).
func (d *Detectors) Tiers() map[string]model.Tier { return d.tier }

type fileResult struct {
	file     walk.File
	findings []model.Finding
	facts    detect.Facts
	deps     []model.Dependency
	gomod    *posture.GoModule
	skipped  string
	notice   string
}

// Run scans opts.Root.
func Run(ctx context.Context, opts Options) (*model.Result, error) {
	rs := ruleset.Default()
	root, err := filepath.Abs(opts.Root)
	if err != nil {
		return nil, err
	}
	if opts.Now.IsZero() {
		opts.Now = time.Now().UTC()
	}
	if opts.Workers <= 0 {
		opts.Workers = runtime.NumCPU()
	}
	res := &model.Result{
		SchemaVersion:  model.SchemaVersion,
		Tool:           model.ToolInfo{Name: "qready", Version: opts.ToolVersion},
		ScoringVersion: rs.Scoring.Version,
		RulesAsOf:      rs.AsOf,
		LibsAsOf:       deps.DefaultDB().AsOf(),
		ScanTime:       opts.Now.UTC(),
		Findings:       []model.Finding{},
		Dependencies:   []model.Dependency{},
		Probes:         opts.Probes,
	}
	res.Target = opts.Target
	if res.Target.Path == "" {
		res.Target.Path = root
	}
	if res.Target.Name == "" {
		res.Target.Name = filepath.Base(root)
	}
	if res.Target.GitSHA == "" {
		res.Target.GitSHA = gitclone.HeadSHA(root)
	}

	cfg := &suppress.Config{}
	if !opts.NoRepoConfig {
		c, name, err := suppress.LoadConfig(root)
		if err != nil {
			return nil, err
		}
		cfg = c
		if name != "" {
			res.Notices = append(res.Notices, "using repository config "+name)
		}
		if cfg.IncludeTests != nil && !opts.IncludeTests {
			opts.IncludeTests = *cfg.IncludeTests
		}
		if opts.MinConfidence == "" && cfg.MinConfidence != "" {
			if c, ok := model.ParseConfidence(cfg.MinConfidence); ok {
				opts.MinConfidence = c
			}
		}
	} else {
		res.Notices = append(res.Notices, "--no-repo-config: .qready.yml and inline qready:ignore are not honoured")
	}

	w, err := walk.Walk(root, walk.Options{MaxFileSize: opts.MaxFileSize, Exclude: cfg.ExcludePaths})
	if err != nil {
		return nil, err
	}
	if w.Truncated {
		res.Notices = append(res.Notices, "file-count cap reached; scan is partial")
	}
	dets := NewDetectors()

	jobs := make(chan walk.File)
	results := make(chan fileResult)
	var wg sync.WaitGroup
	for i := 0; i < opts.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for f := range jobs {
				results <- analyse(f, dets, !opts.NoRepoConfig)
			}
		}()
	}
	go func() {
		defer close(jobs)
		for _, f := range w.Files {
			select {
			case jobs <- f:
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() { wg.Wait(); close(results) }()

	stats := model.Stats{
		FilesSeen:  w.Seen,
		ByLanguage: map[string]int{},
		TierFiles:  map[string]int{},
		Uncovered:  w.Uncovered,
		Omitted:    map[string]int{},
		Skipped:    w.Skipped,
	}
	var all []fileResult
	for r := range results {
		all = append(all, r)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sort.Slice(all, func(i, j int) bool { return all[i].file.Rel < all[j].file.Rel })

	var findings []model.Finding
	var mods []*posture.GoModule
	var goFiles []posture.GoFile
	for _, r := range all {
		if r.skipped != "" {
			stats.Skipped[r.skipped]++
			continue
		}
		if r.notice != "" {
			res.Notices = append(res.Notices, r.notice)
		}
		if r.file.Kind == walk.KindSource {
			stats.FilesAnalysed++
			stats.ByLanguage[r.file.Lang]++
			stats.TierFiles[string(dets.tier[r.file.Lang])]++
		}
		findings = append(findings, r.findings...)
		res.Dependencies = append(res.Dependencies, r.deps...)
		if r.gomod != nil {
			r.gomod.Context = r.file.Context
			mods = append(mods, r.gomod)
		}
		if r.file.Lang == "go" {
			goFiles = append(goFiles, posture.GoFile{Rel: r.file.Rel, Context: r.file.Context, Imports: r.facts.Imports, GoDebug: r.facts.GoDebug})
		}
	}

	// Rule metadata first: posture needs Context/Class on detector findings.
	for i := range findings {
		if err := rs.Apply(&findings[i]); err != nil {
			return nil, err
		}
	}
	extra := posture.Go(mods, goFiles, findings)
	depFindings := deps.Findings(res.Dependencies, deps.DefaultDB())
	goImports := map[string]bool{}
	for _, gf := range goFiles {
		if gf.Context == model.CtxProd {
			for _, imp := range gf.Imports {
				goImports[imp] = true
			}
		}
	}
	deps.ApplyImportScope(depFindings, deps.DefaultDB(), goImports)
	extra = append(extra, depFindings...)
	extra = append(extra, posture.Rust(res.Dependencies)...)
	extra = append(extra, opts.ProbeFindings...)
	for i := range extra {
		if extra[i].Context == "" {
			if strings.Contains(extra[i].Loc.File, "://") {
				extra[i].Context = model.CtxProd
			} else {
				extra[i].Context = walk.ClassifyContext(extra[i].Loc.File)
			}
		}
		if err := rs.Apply(&extra[i]); err != nil {
			return nil, err
		}
	}
	findings = append(findings, extra...)

	for i := range findings {
		f := &findings[i]
		if !f.Suppressed {
			if ok, why := cfg.Matches(f); ok {
				f.Suppressed, f.SuppressReason = true, why
			}
		}
	}
	findings = Dedupe(findings)
	for i := range findings {
		f := &findings[i]
		f.Fingerprint = f.ComputeFingerprint()
		switch {
		case f.Suppressed:
			stats.Suppressed++
		case f.Context == model.CtxVendor || f.Context == model.CtxGenerated:
			f.Hidden, f.HiddenReason = true, "context:"+string(f.Context)
		case (f.Context == model.CtxTest || f.Context == model.CtxDocs) && !opts.IncludeTests:
			f.Hidden, f.HiddenReason = true, "context:"+string(f.Context)
		case opts.MinConfidence != "" && f.Confidence.Rank() < opts.MinConfidence.Rank():
			f.Hidden, f.HiddenReason = true, "confidence"
			stats.BelowConfidence++
		}
		if f.Hidden && strings.HasPrefix(f.HiddenReason, "context:") {
			stats.Omitted[string(f.Context)]++
		}
	}
	SortFindings(findings)
	res.Findings = findings
	sort.Slice(res.Dependencies, func(i, j int) bool {
		a, b := res.Dependencies[i], res.Dependencies[j]
		if a.Manifest != b.Manifest {
			return a.Manifest < b.Manifest
		}
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		return a.Name < b.Name
	})
	res.Stats = stats
	res.Score = score.Compute(res.Findings, res.Stats, res.Probes, rs)
	return res, nil
}

func isBinary(b []byte) bool {
	n := len(b)
	if n > 8000 {
		n = 8000
	}
	return bytes.IndexByte(b[:n], 0) >= 0
}

func isGeneratedHeader(b []byte) bool {
	n := len(b)
	if n > 2048 {
		n = 2048
	}
	h := b[:n]
	return (bytes.Contains(h, []byte("Code generated")) && bytes.Contains(h, []byte("DO NOT EDIT"))) ||
		bytes.Contains(h, []byte("@generated")) || bytes.Contains(h, []byte("autogenerated by")) ||
		bytes.Contains(h, []byte("AUTO-GENERATED FILE"))
}

func analyse(f walk.File, dets *Detectors, honourInline bool) (r fileResult) {
	r.file = f
	defer func() {
		if p := recover(); p != nil {
			r.findings, r.skipped, r.notice = nil, "", fmt.Sprintf("internal error analysing %s: %v (file skipped)", f.Rel, p)
		}
	}()
	src, err := os.ReadFile(f.Abs)
	if err != nil {
		r.skipped = "unreadable"
		return r
	}
	if isBinary(src) {
		r.skipped = "binary"
		return r
	}
	if bytes.Contains(src[:min(len(src), 4096)], []byte("-----BEGIN ")) && bytes.Contains(src, []byte("PRIVATE KEY-----")) && f.Kind == walk.KindSource {
		// Never parse or echo secret material; note only.
		r.notice = "possible private key material in " + f.Rel + " (not parsed, not echoed; check it is not a real key)"
	}
	switch f.Kind {
	case walk.KindManifest:
		ds, err := deps.Parse(f.Rel, src)
		if err != nil {
			r.notice = fmt.Sprintf("could not parse %s: %v", f.Rel, err)
		}
		r.deps = ds
		if path.Base(f.Rel) == "go.mod" {
			if m, err := posture.ParseGoMod(f.Rel, src); err == nil {
				r.gomod = m
			}
		}
		return r
	case walk.KindDockerfile:
		r.findings = posture.Dockerfile(f.Rel, src)
		for i := range r.findings {
			if r.findings[i].Context == "" {
				r.findings[i].Context = f.Context
			}
		}
		return r
	}
	d := dets.byLang[f.Lang]
	if d == nil {
		return r
	}
	ctxt := f.Context
	if ctxt == model.CtxProd && isGeneratedHeader(src) {
		ctxt = model.CtxGenerated
	}
	out, err := d.Detect(detect.Input{Rel: f.Rel, Lang: f.Lang, Src: src, Context: ctxt})
	if err != nil && len(out.Findings) == 0 {
		r.notice = fmt.Sprintf("parse error in %s: %v", f.Rel, err)
	}
	r.facts = out.Facts
	if out.Facts.Generated && ctxt == model.CtxProd {
		ctxt = model.CtxGenerated
	}
	for i := range out.Findings {
		fi := &out.Findings[i]
		fi.Context = ctxt
		if honourInline {
			if ok, why := suppress.Inline(src, fi.Loc.StartLine, fi.RuleID); ok {
				fi.Suppressed, fi.SuppressReason = true, why
			}
		}
	}
	if r.notice != "" && strings.HasPrefix(r.notice, "possible private key") {
		redactKeyMaterial(src, out.Findings)
	}
	r.findings = out.Findings
	return r
}

// Redacted replaces a snippet that could contain key material.
const Redacted = "[redacted: near private key material]"

var base64Run = regexp.MustCompile(`[A-Za-z0-9+/=]{40,}`)

// redactKeyMaterial blanks the snippet of any finding that sits inside a
// PEM private-key block, or whose snippet carries a PEM marker or a long
// base64 run. Reports must never echo secret material.
func redactKeyMaterial(src []byte, fs []model.Finding) {
	type span struct{ from, to int }
	var spans []span
	start := 0
	for i, ln := range strings.Split(string(src), "\n") {
		n := i + 1
		switch {
		case strings.Contains(ln, "-----BEGIN ") && strings.Contains(ln, "PRIVATE KEY"):
			start = n
		case start > 0 && strings.Contains(ln, "-----END ") && strings.Contains(ln, "PRIVATE KEY"):
			spans = append(spans, span{start, n})
			start = 0
		}
	}
	if start > 0 {
		spans = append(spans, span{start, start + 100})
	}
	for i := range fs {
		f := &fs[i]
		bad := strings.Contains(f.Loc.Snippet, "PRIVATE KEY") || base64Run.MatchString(f.Loc.Snippet)
		for _, s := range spans {
			if f.Loc.StartLine >= s.from && f.Loc.StartLine <= s.to {
				bad = true
			}
		}
		if bad {
			f.Loc.Snippet = Redacted
		}
	}
}

// Dedupe merges findings with the same (file, rule, role, algorithm,
// symbol, params), keeping the first location and recording every line.
func Dedupe(in []model.Finding) []model.Finding {
	SortFindings(in)
	idx := map[string]int{}
	var out []model.Finding
	for _, f := range in {
		k := f.DedupeKey()
		if i, ok := idx[k]; ok {
			o := &out[i]
			o.Lines = appendLine(o.Lines, f.Loc.StartLine)
			// a finding stays suppressed only if every occurrence is
			if !f.Suppressed {
				o.Suppressed, o.SuppressReason = false, ""
			}
			if f.Overridden {
				o.Overridden = true
			}
			continue
		}
		f.Lines = appendLine(nil, f.Loc.StartLine)
		idx[k] = len(out)
		out = append(out, f)
	}
	for i := range out {
		if len(out[i].Lines) <= 1 {
			out[i].Lines = nil
		}
	}
	return out
}

func appendLine(ls []int, l int) []int {
	if l <= 0 {
		return ls
	}
	for _, x := range ls {
		if x == l {
			return ls
		}
	}
	ls = append(ls, l)
	sort.Ints(ls)
	return ls
}

// SortFindings orders by file, line, column, rule, algorithm, params.
func SortFindings(fs []model.Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.Loc.File != b.Loc.File {
			return a.Loc.File < b.Loc.File
		}
		if a.Loc.StartLine != b.Loc.StartLine {
			return a.Loc.StartLine < b.Loc.StartLine
		}
		if a.Loc.StartCol != b.Loc.StartCol {
			return a.Loc.StartCol < b.Loc.StartCol
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		if a.Algorithm != b.Algorithm {
			return a.Algorithm < b.Algorithm
		}
		return a.Params < b.Params
	})
}
