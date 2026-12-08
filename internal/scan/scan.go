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
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Jaisev-Sachdev/qready/internal/algid"
	"github.com/Jaisev-Sachdev/qready/internal/deps"
	"github.com/Jaisev-Sachdev/qready/internal/detect"
	"github.com/Jaisev-Sachdev/qready/internal/detect/golang"
	"github.com/Jaisev-Sachdev/qready/internal/detect/java"
	"github.com/Jaisev-Sachdev/qready/internal/detect/lexical"
	"github.com/Jaisev-Sachdev/qready/internal/detect/python"
	"github.com/Jaisev-Sachdev/qready/internal/gitclone"
	"github.com/Jaisev-Sachdev/qready/internal/lineindex"
	"github.com/Jaisev-Sachdev/qready/internal/material"
	"github.com/Jaisev-Sachdev/qready/internal/model"
	"github.com/Jaisev-Sachdev/qready/internal/posture"
	"github.com/Jaisev-Sachdev/qready/internal/profile"
	"github.com/Jaisev-Sachdev/qready/internal/protocol"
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
	ToolCommit    string
	Profile       string       // policy profile id (rules/profiles.yaml); "" = none
	Target        model.Target // optional overrides (name, git url/sha)
	Probes        []model.ProbeResult
	SSHProbes     []model.SSHProbeResult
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
		Tool:           model.ToolInfo{Name: "qready", Version: opts.ToolVersion, Commit: opts.ToolCommit},
		ScoringVersion: rs.Scoring.Version,
		RulesAsOf:      rs.AsOf,
		LibsAsOf:       deps.DefaultDB().AsOf(),
		ScanTime:       opts.Now.UTC(),
		Findings:       []model.Finding{},
		Dependencies:   []model.Dependency{},
		Probes:         opts.Probes,
		SSHProbes:      opts.SSHProbes,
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
		res.Notices = append(res.Notices, "--no-repo-config: .qready.yml, .gitignore and inline qready:ignore are not honoured")
	}

	w, err := walk.Walk(root, walk.Options{MaxFileSize: opts.MaxFileSize, Exclude: cfg.ExcludePaths, NoGitignore: opts.NoRepoConfig})
	if err != nil {
		return nil, err
	}
	if w.Truncated {
		res.Notices = append(res.Notices, "file-count cap reached; scan is partial")
	}
	dets := NewDetectors()
	incl := buildIncludeGraph(w.Files)

	jobs := make(chan walk.File)
	results := make(chan fileResult)
	var wg sync.WaitGroup
	for i := 0; i < opts.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for f := range jobs {
				results <- analyse(f, dets, incl, !opts.NoRepoConfig)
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
		FilesSeen:    w.Seen,
		ByLanguage:   map[string]int{},
		TierFiles:    map[string]int{},
		LanguageTier: map[string]string{},
		Uncovered:    w.Uncovered,
		Omitted:      map[string]int{},
		Skipped:      w.Skipped,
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
			stats.LanguageTier[r.file.Lang] = string(dets.tier[r.file.Lang])
		}
		findings = append(findings, r.findings...)
		res.Dependencies = append(res.Dependencies, r.deps...)
		if r.gomod != nil {
			r.gomod.Context = r.file.Context
			mods = append(mods, r.gomod)
		}
		if r.file.Lang == "go" {
			goFiles = append(goFiles, posture.GoFile{Rel: r.file.Rel, Context: r.file.Context, Imports: r.facts.Imports, GoDebug: r.facts.GoDebug, GoDebugLine: r.facts.GoDebugLine})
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
	// A finding on a walked file (a lockfile, a go.mod) takes that file's
	// context, which Walk may have refined beyond the path rules.
	walked := make(map[string]model.Context, len(w.Files))
	for _, f := range w.Files {
		walked[f.Rel] = f.Context
	}
	for i := range extra {
		if extra[i].Context == "" {
			if strings.Contains(extra[i].Loc.File, "://") {
				extra[i].Context = model.CtxProd
			} else if c, ok := walked[extra[i].Loc.File]; ok {
				extra[i].Context = c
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
	if opts.Profile != "" {
		ps := profile.Default()
		p := ps.Get(opts.Profile)
		if p == nil {
			return nil, fmt.Errorf("unknown profile %q (want one of %s)", opts.Profile, strings.Join(ps.IDs(), ", "))
		}
		res.Profile = ps.Evaluate(p, res)
	}
	return res, nil
}

func isBinary(b []byte) bool {
	n := len(b)
	if n > 8000 {
		n = 8000
	}
	return bytes.IndexByte(b[:n], 0) >= 0
}

// materialContext is the context of a key or certificate finding in a file
// of context ctxt: a certificate or request whose subject or issuer calls
// it a test one ("Test CA", "Go platform verifier testing root") is test
// material wherever it is kept.
func materialContext(ctxt model.Context, f *model.Finding) model.Context {
	if ctxt == model.CtxProd && material.NamesTest(f.Material) {
		return model.CtxTest
	}
	return ctxt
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

func analyse(f walk.File, dets *Detectors, incl *lexical.IncludeGraph, honourInline bool) (r fileResult) {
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
	if isBinary(src) && f.Kind != walk.KindMaterial {
		r.skipped = "binary"
		return r
	}
	if pemPrivateKey.Match(src) {
		// Never echo secret material; note only (path, never content).
		r.notice = "possible private key material in " + f.Rel + " (not echoed; check it is not a real key)"
	}
	// Every snippet is checked, whether or not a PEM block was seen: raw hex
	// keys (wallets) and keys past the start of a file have no marker.
	defer func() { redactKeyMaterial(src, r.findings) }()
	switch f.Kind {
	case walk.KindMaterial:
		r.findings = material.Findings(f.Rel, "", material.Inspect(f.Rel, src))
		for i := range r.findings {
			r.findings[i].Context = materialContext(f.Context, &r.findings[i])
		}
		return r
	case walk.KindXML:
		r.findings = algid.Findings(f.Rel, "xml", src, algid.Inspect("xml", src))
		if len(r.findings) == 0 {
			return r
		}
		inline := inlineDirectives(lineindex.New(src))
		for i := range r.findings {
			fi := &r.findings[i]
			fi.Context = f.Context
			if honourInline {
				if ok, why := inline(fi.Loc.StartLine, fi.RuleID); ok {
					fi.Suppressed, fi.SuppressReason = true, why
				}
			}
		}
		return r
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
		ctxt := f.Context
		if ctxt == model.CtxProd && posture.DockerfileNotForProduction(src) {
			ctxt = model.CtxTest
		}
		for i := range r.findings {
			if r.findings[i].Context == "" {
				r.findings[i].Context = ctxt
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
	lines := lineindex.New(src)
	out, err := d.Detect(detect.Input{Rel: f.Rel, Lang: f.Lang, Src: src, Context: ctxt, Lines: lines, Inherited: incl.Inherited(f.Rel)})
	if err != nil && len(out.Findings) == 0 {
		r.notice = fmt.Sprintf("parse error in %s: %v", f.Rel, err)
	}
	if bytes.Contains(src, []byte("-----BEGIN ")) || bytes.Contains(src, []byte(" AAAA")) {
		// Certificates, public keys and SSH keys embedded in source.
		out.Findings = append(out.Findings, material.Findings(f.Rel, f.Lang, material.Inspect(f.Rel, src))...)
	}
	// Algorithm identifiers no crypto call reveals. One that a code finding
	// on the same line already reports is dropped.
	if ids := algid.Findings(f.Rel, f.Lang, src, algid.Inspect(f.Lang, src)); len(ids) > 0 {
		out.Findings = append(out.Findings, algid.Filter(ids, out.Findings)...)
	}
	// The file decides what some key agreements are: the classical half of
	// an in-code hybrid, or a format GitHub's API mandates.
	protocol.Refine(src, out.Findings)
	r.facts = out.Facts
	if out.Facts.Generated && ctxt == model.CtxProd {
		ctxt = model.CtxGenerated
	}
	inline := inlineDirectives(lines)
	for i := range out.Findings {
		fi := &out.Findings[i]
		fi.Context = ctxt
		if fi.Tier == model.TierMaterial {
			fi.Context = materialContext(ctxt, fi)
		}
		if honourInline {
			if ok, why := inline(fi.Loc.StartLine, fi.RuleID); ok {
				fi.Suppressed, fi.SuppressReason = true, why
			}
		}
	}
	r.findings = out.Findings
	return r
}

// inlineDirectives looks up qready:ignore directives once per line and
// rule: a minified line can carry thousands of findings.
func inlineDirectives(lines *lineindex.Index) func(line int, rule string) (bool, string) {
	type key struct {
		line int
		rule string
	}
	type verdict struct {
		ok  bool
		why string
	}
	seen := map[key]verdict{}
	return func(line int, rule string) (bool, string) {
		k := key{line, rule}
		v, ok := seen[k]
		if !ok {
			v.ok, v.why = suppress.Inline(lines, line, rule)
			seen[k] = v
		}
		return v.ok, v.why
	}
}

// Redacted replaces a snippet that could contain key material.
const Redacted = "[redacted: near private key material]"

var (
	// PEM, OpenSSH, encrypted PKCS#8 and PGP private keys, anywhere in a file.
	pemPrivateKey = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----`)
	base64Run     = regexp.MustCompile(`[A-Za-z0-9+/=_-]{40,}`) // incl. base64url (JWK "d")
	// 32-byte keys as hex (secp256k1 wallet keys, Ed25519 seeds) and longer.
	hexRun = regexp.MustCompile(`(?i)(?:0x)?[0-9a-f]{40,}`)
	// Content digests are public identifiers, not keys (image@sha256:…, SRI).
	digest = regexp.MustCompile(`(?i)sha(?:1|224|256|384|512)[:=-][0-9a-f]{40,}`)
)

// keyish reports whether s could carry secret key material.
func keyish(s string) bool {
	if strings.Contains(s, "PRIVATE KEY") {
		return true
	}
	s = digest.ReplaceAllString(s, "")
	if hexRun.MatchString(s) {
		return true
	}
	// A long run counts as base64 only if it mixes upper case, lower case
	// and digits, as key material does. Long identifiers and paths don't.
	for _, run := range base64Run.FindAllString(s, -1) {
		var up, lo, dig bool
		for _, c := range run {
			switch {
			case c >= 'A' && c <= 'Z':
				up = true
			case c >= 'a' && c <= 'z':
				lo = true
			case c >= '0' && c <= '9':
				dig = true
			}
		}
		if up && lo && dig {
			return true
		}
	}
	return false
}

// redactKeyMaterial blanks the snippet (and params) of any finding that
// sits inside a private-key block, or whose snippet carries a PEM marker,
// a long base64 run or a long hex run. Over-redacting a hash is harmless;
// echoing a key is not. Reports must never contain secret material.
func redactKeyMaterial(src []byte, fs []model.Finding) {
	if len(fs) == 0 {
		return
	}
	type span struct{ from, to int }
	var spans []span
	if pemPrivateKey.Match(src) {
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
	}
	for i := range fs {
		f := &fs[i]
		bad := keyish(f.Loc.Snippet)
		// A material finding's snippet is built from parsed metadata, never
		// copied from the file, so sitting inside a key block is no reason
		// to hide it. The keyish check above still applies.
		for _, s := range spans {
			if f.Tier == model.TierMaterial {
				break
			}
			if f.Loc.StartLine <= s.to && max(f.Loc.EndLine, f.Loc.StartLine) >= s.from {
				bad = true
			}
		}
		if bad {
			f.Loc.Snippet = Redacted
		}
		if keyish(f.Params) {
			f.Params = "[redacted]"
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
			if f.Loc.StartLine > 0 {
				o.Lines = append(o.Lines, f.Loc.StartLine)
			}
			// a finding stays suppressed only if every occurrence is
			if !f.Suppressed {
				o.Suppressed, o.SuppressReason = false, ""
			}
			if f.Overridden {
				o.Overridden = true
			}
			continue
		}
		f.Lines = nil
		if f.Loc.StartLine > 0 {
			f.Lines = []int{f.Loc.StartLine}
		}
		idx[k] = len(out)
		out = append(out, f)
	}
	// Sort and de-duplicate once at the end: per-append sorting is
	// quadratic when one finding repeats on thousands of lines.
	for i := range out {
		ls := out[i].Lines
		sort.Ints(ls)
		ls = slices.Compact(ls)
		if len(ls) <= 1 {
			ls = nil
		}
		out[i].Lines = ls
	}
	return out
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

// buildIncludeGraph reads the #include lines of every C/C++ file so the
// lexical gates can follow project headers (see lexical.IncludeGraph). It
// returns nil when the tree has no C or C++.
func buildIncludeGraph(files []walk.File) *lexical.IncludeGraph {
	var g *lexical.IncludeGraph
	for _, f := range files {
		if f.Kind != walk.KindSource || (f.Lang != "c" && f.Lang != "cpp") {
			continue
		}
		src, err := os.ReadFile(f.Abs)
		if err != nil || isBinary(src) {
			continue
		}
		if g == nil {
			g = lexical.NewIncludeGraph()
		}
		g.Add(f.Rel, src)
	}
	return g
}
