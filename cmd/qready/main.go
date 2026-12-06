// Command qready is a post-quantum readiness scanner: it inventories
// Shor-vulnerable public-key crypto in source, dependencies and live TLS
// endpoints, resolves the effective defaults (Go 1.24+, OpenSSL 3.5+, ...)
// and scores what a team can act on today. No telemetry, ever.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Jaisev-Sachdev/qready/internal/baseline"
	"github.com/Jaisev-Sachdev/qready/internal/batch"
	"github.com/Jaisev-Sachdev/qready/internal/gitclone"
	"github.com/Jaisev-Sachdev/qready/internal/model"
	"github.com/Jaisev-Sachdev/qready/internal/precision"
	"github.com/Jaisev-Sachdev/qready/internal/profile"
	"github.com/Jaisev-Sachdev/qready/internal/report/badge"
	"github.com/Jaisev-Sachdev/qready/internal/report/cbom"
	"github.com/Jaisev-Sachdev/qready/internal/report/html"
	jsonrep "github.com/Jaisev-Sachdev/qready/internal/report/json"
	"github.com/Jaisev-Sachdev/qready/internal/report/markdown"
	"github.com/Jaisev-Sachdev/qready/internal/report/sarif"
	"github.com/Jaisev-Sachdev/qready/internal/report/term"
	"github.com/Jaisev-Sachdev/qready/internal/report/textsafe"
	"github.com/Jaisev-Sachdev/qready/internal/ruleset"
	"github.com/Jaisev-Sachdev/qready/internal/scan"
	"github.com/Jaisev-Sachdev/qready/internal/score"
	"github.com/Jaisev-Sachdev/qready/internal/sshprobe"
	"github.com/Jaisev-Sachdev/qready/internal/tlsprobe"
)

// version is set by the release build (-ldflags "-X main.version=v0.1.0").
var version = "dev"

// Exit codes.
const (
	exitOK       = 0
	exitFindings = 1
	exitError    = 2
)

const usage = `qready: post-quantum readiness scanner

Usage:
  qready scan [path|git-url]    scan code + deps (default: .)
  qready tls <host[:port]>...   probe TLS PQ support and certificate chain
  qready ssh <host[:port]>...   probe SSH post-quantum key exchange (KEXINIT only)
  qready batch <list.yaml>      clone + scan a frozen list, write dataset.jsonl
  qready batch freeze <list.yaml> -o launch-list.yaml
  qready diff <old.json> <new.json>
  qready rules                  list rules, standards refs, data as_of dates
  qready profiles               list policy profiles for scan --profile
  qready precision --labels labels.jsonl <scan.json|dataset.jsonl>...
  qready version

Run 'qready <command> -h' for flags. Exit codes: 0 ok, 1 findings at/above --fail-on, 2 usage/tool error.
No telemetry, ever.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func toolVersion() string {
	if version != "dev" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return version
}

// toolCommit is the VCS revision the binary was built from ("" when the
// build carries no VCS stamp), with "-dirty" for uncommitted changes.
func toolCommit() string {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	var rev, modified string
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			modified = s.Value
		}
	}
	if rev != "" && modified == "true" {
		rev += "-dirty"
	}
	return rev
}

// scanTime is the timestamp written into reports: SOURCE_DATE_EPOCH when
// set (https://reproducible-builds.org/specs/source-date-epoch/), so the
// same inputs give byte-identical output; otherwise the current time.
func scanTime() (time.Time, error) {
	v, ok := os.LookupEnv("SOURCE_DATE_EPOCH")
	if !ok || v == "" {
		return time.Now().UTC(), nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 || n > 253402300799 { // 9999-12-31T23:59:59Z
		return time.Time{}, usageError{"SOURCE_DATE_EPOCH must be whole seconds since 1970-01-01 UTC, got " + strconv.Quote(textsafe.Line(v))}
	}
	return time.Unix(n, 0).UTC(), nil
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitError
	}
	var err error
	code := exitOK
	switch args[0] {
	case "scan":
		code, err = cmdScan(ctx, args[1:], stdout, stderr)
	case "tls":
		code, err = cmdTLS(ctx, args[1:], stdout, stderr)
	case "ssh":
		code, err = cmdSSH(ctx, args[1:], stdout, stderr)
	case "batch":
		code, err = cmdBatch(ctx, args[1:], stdout, stderr)
	case "diff":
		code, err = cmdDiff(args[1:], stdout)
	case "rules":
		code, err = cmdRules(args[1:], stdout)
	case "profiles":
		code, err = cmdProfiles(args[1:], stdout)
	case "precision":
		code, err = cmdPrecision(args[1:], stdout, stderr)
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "qready %s (scoring %s, rules as of %s)\n", toolVersion(), ruleset.Default().Scoring.Version, ruleset.Default().AsOf)
		tiers := scan.NewDetectors().Tiers()
		var ls []string
		for l, t := range tiers {
			ls = append(ls, l+"="+string(t))
		}
		sort.Strings(ls)
		fmt.Fprintf(stdout, "detectors: %s\n", strings.Join(ls, " "))
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usage)
		return exitError
	}
	if err != nil {
		var ue usageError
		if errors.As(err, &ue) || errors.Is(err, flag.ErrHelp) {
			if !errors.Is(err, flag.ErrHelp) {
				fmt.Fprintln(stderr, "qready:", textsafe.Line(err.Error()))
			}
			return exitError
		}
		fmt.Fprintln(stderr, "qready:", textsafe.Line(err.Error()))
		return exitError
	}
	return code
}

type usageError struct{ msg string }

func (u usageError) Error() string { return u.msg }

// multi is a repeatable string flag (also accepts comma-separated values).
type multi []string

func (m *multi) String() string { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error {
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			*m = append(*m, p)
		}
	}
	return nil
}

// parseInterleaved lets flags appear before or after positional arguments.
func parseInterleaved(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return pos, nil
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}

// cloneTimeout bounds `qready scan <git-url>` cloning.
const cloneTimeout = 15 * time.Minute

func cmdScan(ctx context.Context, args []string, stdout, stderr io.Writer) (int, error) {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var formats, tlsTargets, sshTargets multi
	fs.Var(&formats, "format", "output format: text|json|sarif|cbom|html|markdown (repeatable; >1 needs --out-dir)")
	outDir := fs.String("out-dir", "", "directory for output files (qready.json, qready.sarif, qready.cdx.json, qready-report.html)")
	out := fs.String("out", "", "write the single selected format to this file instead of stdout")
	cbomVersion := fs.String("cbom-version", "1.6", "CycloneDX version for --format cbom: 1.6|1.7")
	failOn := fs.String("fail-on", "", "exit 1 on actionable findings: hndl|any|new|none (default none)")
	basePath := fs.String("baseline", "", "previous qready JSON; findings are marked new/existing")
	includeTests := fs.Bool("include-tests", false, "show findings in tests and docs/examples")
	minConf := fs.String("min-confidence", "", "hide findings below this confidence: high|medium|low")
	noRepoConfig := fs.Bool("no-repo-config", false, "ignore .qready.yml and inline qready:ignore (use for untrusted PRs)")
	offline := fs.Bool("offline", false, "never touch the network (refuses git URLs, --tls-target and --ssh-target)")
	badgePath := fs.String("badge", "", "write an SVG badge to this file")
	category := fs.String("sarif-category", "qready", "SARIF automationDetails category (keeps separate runs apart)")
	ref := fs.String("ref", "", "git ref/commit to scan when the target is a git URL")
	workers := fs.Int("workers", 0, "parallel workers (default: CPU count)")
	verbose := fs.Bool("verbose", false, "include informational inventory items in text output")
	noColor := fs.Bool("no-color", false, "disable ANSI colour")
	fs.Var(&tlsTargets, "tls-target", "also probe this host[:port] (only hosts you control; repeatable)")
	fs.Var(&sshTargets, "ssh-target", "also probe this SSH host[:port] (only hosts you control; repeatable)")
	profileID := fs.String("profile", "", "judge the result against a policy profile: "+strings.Join(profile.Default().IDs(), "|")+" (score unchanged)")
	ghOut := fs.String("github-output", "", "append score=, new-findings=, sarif-path= lines to this file (GitHub Actions $GITHUB_OUTPUT)")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return exitError, err
	}
	if len(pos) > 1 {
		return exitError, usageError{"scan takes at most one path or git URL"}
	}
	target := "."
	if len(pos) == 1 {
		target = pos[0]
	}
	if len(formats) == 0 {
		formats = multi{"text"}
	}
	for _, f := range formats {
		switch f {
		case "text", "json", "sarif", "cbom", "html", "markdown":
		default:
			return exitError, usageError{"unknown --format " + f}
		}
	}
	mode := *failOn
	if mode == "" {
		mode = "none"
	}
	switch mode {
	case "none", "hndl", "any", "new":
	default:
		return exitError, usageError{"bad --fail-on " + mode + " (hndl|any|new|none)"}
	}
	if *cbomVersion != "1.6" && *cbomVersion != "1.7" {
		return exitError, usageError{"--cbom-version must be 1.6 or 1.7"}
	}
	if *profileID != "" && profile.Default().Get(*profileID) == nil {
		return exitError, usageError{"unknown --profile " + *profileID + " (" + strings.Join(profile.Default().IDs(), "|") + "; see `qready profiles`)"}
	}
	var mc model.Confidence
	if *minConf != "" {
		c, ok := model.ParseConfidence(*minConf)
		if !ok {
			return exitError, usageError{"bad --min-confidence " + *minConf}
		}
		mc = c
	}
	nonText := 0
	for _, f := range formats {
		if f != "text" {
			nonText++
		}
	}
	if nonText > 1 && *outDir == "" {
		return exitError, usageError{"several --format values need --out-dir"}
	}
	if *out != "" && nonText != 1 {
		return exitError, usageError{"--out needs exactly one non-text --format"}
	}

	now, err := scanTime()
	if err != nil {
		return exitError, err
	}
	opts := scan.Options{IncludeTests: *includeTests, MinConfidence: mc, NoRepoConfig: *noRepoConfig, Workers: *workers, ToolVersion: toolVersion(), ToolCommit: toolCommit(), Now: now, Profile: *profileID}
	if gitclone.IsURL(target) {
		if *offline {
			return exitError, usageError{"--offline cannot scan a git URL"}
		}
		dir, err := os.MkdirTemp("", "qready-clone-")
		if err != nil {
			return exitError, err
		}
		defer func() { _ = os.RemoveAll(dir) }()
		shown := gitclone.Redact(target) // never echo credentials embedded in the URL
		fmt.Fprintf(stderr, "cloning %s (shallow, no hooks, no submodules)…\n", shown)
		// A stalled server must not hold a CI job until the runner's own limit.
		cctx, cancel := context.WithTimeout(ctx, cloneTimeout)
		sha, err := gitclone.Clone(cctx, target, *ref, dir)
		cancel()
		if err != nil {
			return exitError, err
		}
		opts.Root = dir
		opts.Target = model.Target{Name: batch.Slug(shown), GitURL: shown, GitSHA: sha, Path: shown}
	} else {
		opts.Root = target
	}

	var probeErrs []string
	if len(tlsTargets) > 0 {
		if *offline {
			return exitError, usageError{"--offline cannot be combined with --tls-target"}
		}
		if tlsprobe.FirstUse() {
			fmt.Fprintln(stderr, tlsprobe.Notice())
		}
		for _, t := range tlsTargets {
			pr, pf, err := tlsprobe.Probe(ctx, t, tlsprobe.Options{})
			if err != nil {
				msg := fmt.Sprintf("tls %s: %s", textsafe.Line(t), textsafe.Line(err.Error()))
				fmt.Fprintln(stderr, msg)
				probeErrs = append(probeErrs, msg+" (endpoint not measured)")
			}
			if len(pr.Attempts) > 0 {
				opts.Probes = append(opts.Probes, pr)
				opts.ProbeFindings = append(opts.ProbeFindings, pf...)
			}
		}
	}

	if len(sshTargets) > 0 {
		if *offline {
			return exitError, usageError{"--offline cannot be combined with --ssh-target"}
		}
		if sshprobe.FirstUse() {
			fmt.Fprintln(stderr, sshprobe.Notice())
		}
		for _, t := range sshTargets {
			pr, pf, err := sshprobe.Probe(ctx, t, sshprobe.Options{})
			if err != nil {
				msg := fmt.Sprintf("ssh %s: %s", textsafe.Line(t), textsafe.Line(err.Error()))
				fmt.Fprintln(stderr, msg)
				probeErrs = append(probeErrs, msg+" (endpoint not measured)")
				continue
			}
			opts.SSHProbes = append(opts.SSHProbes, pr)
			opts.ProbeFindings = append(opts.ProbeFindings, pf...)
		}
	}

	res, err := scan.Run(ctx, opts)
	if err != nil {
		return exitError, err
	}
	res.Notices = append(res.Notices, probeErrs...)
	if *basePath != "" {
		base, err := jsonrep.Read(*basePath)
		if err != nil {
			return exitError, fmt.Errorf("--baseline: %w", err)
		}
		baseline.Mark(res, base)
	}
	if *outDir != "" {
		if err := os.MkdirAll(*outDir, 0o755); err != nil {
			return exitError, err
		}
	}
	reportPath, sarifPath := "", ""
	for _, f := range formats {
		if f == "text" {
			continue
		}
		w := stdout
		var fh *os.File
		path := *out
		if path == "" && *outDir != "" {
			path = filepath.Join(*outDir, map[string]string{
				"json": "qready.json", "sarif": "qready.sarif", "cbom": "qready.cdx.json", "html": "qready-report.html", "markdown": "qready-summary.md",
			}[f])
		}
		if path != "" {
			fh, err = os.Create(path)
			if err != nil {
				return exitError, err
			}
			w = fh
			switch f {
			case "html":
				reportPath = path
			case "sarif":
				sarifPath = path
			}
		}
		switch f {
		case "json":
			err = jsonrep.Write(w, res)
		case "sarif":
			err = sarif.Write(w, res, ruleset.Default(), sarif.Options{Category: *category})
		case "cbom":
			err = cbom.Write(w, res, *cbomVersion)
		case "html":
			err = html.Write(w, res)
		case "markdown":
			err = markdown.Write(w, res, markdown.Options{})
		}
		if fh != nil {
			if cerr := fh.Close(); err == nil {
				err = cerr
			}
		}
		if err != nil {
			return exitError, fmt.Errorf("write %s: %w", f, err)
		}
	}
	if *badgePath != "" {
		if err := os.WriteFile(*badgePath, badge.SVG(res.Score), 0o644); err != nil {
			return exitError, err
		}
	}
	textOut := stdout
	if nonText > 0 && *outDir == "" && *out == "" {
		textOut = stderr // keep stdout clean for the machine format
	}
	// The human summary is always shown: on stdout, or on stderr when stdout
	// carries a machine format.
	color := term.ColorDefault() && !*noColor && textOut == stdout
	if err := term.Write(textOut, res, term.Options{Color: color, Verbose: *verbose, ReportPath: reportPath}); err != nil {
		return exitError, err
	}
	if *ghOut != "" {
		fh, err := os.OpenFile(*ghOut, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			return exitError, fmt.Errorf("--github-output: %w", err)
		}
		_, err = fmt.Fprintf(fh, "score=%d\nnew-findings=%d\nsarif-path=%s\n", res.Score.Score, baseline.CountNew(res), sarifPath)
		if cerr := fh.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return exitError, fmt.Errorf("--github-output: %w", err)
		}
	}
	if mode == "new" && *basePath == "" {
		fmt.Fprintln(stderr, "note: --fail-on new without --baseline treats every finding as new")
	}
	// An endpoint the user asked to check but that could not be measured is
	// a tool error, not a pass: the reports are written, but CI must not go
	// green on a check that did not run.
	if len(probeErrs) > 0 {
		return exitError, fmt.Errorf("%d of %d endpoint probes failed; see the notes in the report", len(probeErrs), len(tlsTargets)+len(sshTargets))
	}
	if mode != "none" && baseline.FailOn(res, mode) {
		return exitFindings, nil
	}
	return exitOK, nil
}

func cmdTLS(ctx context.Context, args []string, stdout, stderr io.Writer) (int, error) {
	fs := flag.NewFlagSet("tls", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "text", "text|json")
	timeout := fs.Duration("timeout", 10*time.Second, "per-handshake timeout")
	sni := fs.String("sni", "", "SNI server name override")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return exitError, err
	}
	if len(pos) == 0 {
		return exitError, usageError{"tls needs at least one host[:port]"}
	}
	if tlsprobe.FirstUse() {
		fmt.Fprintln(stderr, tlsprobe.Notice())
	}
	now, err := scanTime()
	if err != nil {
		return exitError, err
	}
	rs := ruleset.Default()
	res := probeResult(rs, pos, now)
	failed := 0
	for _, t := range pos {
		pr, pf, err := tlsprobe.Probe(ctx, t, tlsprobe.Options{Timeout: *timeout, ServerName: *sni})
		if err != nil {
			fmt.Fprintf(stderr, "tls %s: %s\n", textsafe.Line(t), textsafe.Line(err.Error()))
			failed++
		}
		if len(pr.Attempts) > 0 {
			res.Probes = append(res.Probes, pr)
		}
		if err := addProbeFindings(rs, res, pf); err != nil {
			return exitError, err
		}
	}
	if err := writeProbeReport(stdout, *format, res); err != nil {
		return exitError, err
	}
	if failed > 0 {
		return exitError, fmt.Errorf("%d of %d endpoints could not be probed", failed, len(pos))
	}
	return exitOK, nil
}

func cmdSSH(ctx context.Context, args []string, stdout, stderr io.Writer) (int, error) {
	fs := flag.NewFlagSet("ssh", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "text", "text|json")
	timeout := fs.Duration("timeout", 10*time.Second, "per-endpoint timeout")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return exitError, err
	}
	if len(pos) == 0 {
		return exitError, usageError{"ssh needs at least one host[:port]"}
	}
	if *format != "text" && *format != "json" {
		return exitError, usageError{"bad --format " + *format}
	}
	if sshprobe.FirstUse() {
		fmt.Fprintln(stderr, sshprobe.Notice())
	}
	now, err := scanTime()
	if err != nil {
		return exitError, err
	}
	rs := ruleset.Default()
	res := probeResult(rs, pos, now)
	failed := 0
	for _, t := range pos {
		pr, pf, err := sshprobe.Probe(ctx, t, sshprobe.Options{Timeout: *timeout})
		if err != nil {
			fmt.Fprintf(stderr, "ssh %s: %s\n", textsafe.Line(t), textsafe.Line(err.Error()))
			failed++
			continue
		}
		res.SSHProbes = append(res.SSHProbes, pr)
		if err := addProbeFindings(rs, res, pf); err != nil {
			return exitError, err
		}
	}
	if err := writeProbeReport(stdout, *format, res); err != nil {
		return exitError, err
	}
	if failed > 0 {
		return exitError, fmt.Errorf("%d of %d endpoints could not be probed", failed, len(pos))
	}
	return exitOK, nil
}

// probeResult is the empty result the tls and ssh commands fill in.
func probeResult(rs *ruleset.Set, targets []string, now time.Time) *model.Result {
	return &model.Result{
		SchemaVersion: model.SchemaVersion, Tool: model.ToolInfo{Name: "qready", Version: toolVersion(), Commit: toolCommit()},
		ScoringVersion: rs.Scoring.Version, RulesAsOf: rs.AsOf, ScanTime: now,
		Target: model.Target{Name: strings.Join(targets, ", ")}, Findings: []model.Finding{}, Dependencies: []model.Dependency{},
	}
}

func addProbeFindings(rs *ruleset.Set, res *model.Result, pf []model.Finding) error {
	for i := range pf {
		pf[i].Context = model.CtxProd
		if err := rs.Apply(&pf[i]); err != nil {
			return err
		}
		pf[i].Fingerprint = pf[i].ComputeFingerprint()
	}
	res.Findings = append(res.Findings, pf...)
	return nil
}

func writeProbeReport(w io.Writer, format string, res *model.Result) error {
	scan.SortFindings(res.Findings)
	res.Score = scoreOnly(res)
	switch format {
	case "json":
		return jsonrep.Write(w, res)
	case "text":
		return term.Write(w, res, term.Options{Color: term.ColorDefault(), Verbose: true})
	}
	return usageError{"bad --format " + format}
}

func cmdBatch(ctx context.Context, args []string, stdout, stderr io.Writer) (int, error) {
	if len(args) > 0 && args[0] == "freeze" {
		fs := flag.NewFlagSet("batch freeze", flag.ContinueOnError)
		fs.SetOutput(stderr)
		out := fs.String("o", "", "write the frozen list here (default: overwrite input)")
		pos, err := parseInterleaved(fs, args[1:])
		if err != nil {
			return exitError, err
		}
		if len(pos) != 1 {
			return exitError, usageError{"batch freeze needs one list.yaml"}
		}
		l, err := batch.Load(pos[0])
		if err != nil {
			return exitError, err
		}
		if err := batch.Freeze(ctx, l, time.Now()); err != nil {
			return exitError, err
		}
		dst := *out
		if dst == "" {
			dst = pos[0]
		}
		if err := batch.Save(dst, l); err != nil {
			return exitError, err
		}
		fmt.Fprintf(stdout, "froze %d repos at %s → %s (commit this file before running the scan)\n", len(l.Repos), l.Frozen, dst)
		return exitOK, nil
	}
	fs := flag.NewFlagSet("batch", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", "dataset.jsonl", "dataset output (JSONL)")
	work := fs.String("work-dir", "", "directory for clones (default: temp)")
	cbomDir := fs.String("cbom-dir", "", "also write one CycloneDX CBOM per repository here")
	keep := fs.Bool("keep", false, "keep clones")
	allow := fs.Bool("allow-unfrozen", false, "scan entries without a frozen sha at their current HEAD")
	repoTimeout := fs.Duration("repo-timeout", batch.DefaultRepoTimeout, "give up on one repository (clone + scan) after this long")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return exitError, err
	}
	if len(pos) != 1 {
		return exitError, usageError{"batch needs one list.yaml"}
	}
	l, err := batch.Load(pos[0])
	if err != nil {
		return exitError, err
	}
	fh, err := os.Create(*out)
	if err != nil {
		return exitError, err
	}
	err = batch.Run(ctx, l, fh, batch.Options{WorkDir: *work, CBOMDir: *cbomDir, Keep: *keep, AllowLatest: *allow, ToolVersion: toolVersion(), Log: stderr, RepoTimeout: *repoTimeout})
	if cerr := fh.Close(); err == nil {
		err = cerr // a failed close is a truncated dataset
	}
	if err != nil {
		return exitError, err
	}
	fmt.Fprintf(stdout, "wrote %s (%d repos)\n", *out, len(l.Repos))
	return exitOK, nil
}

func cmdDiff(args []string, stdout io.Writer) (int, error) {
	if len(args) != 2 {
		return exitError, usageError{"diff needs <old.json> <new.json>"}
	}
	a, err := jsonrep.Read(args[0])
	if err != nil {
		return exitError, err
	}
	b, err := jsonrep.Read(args[1])
	if err != nil {
		return exitError, err
	}
	d := baseline.Compare(a, b)
	fmt.Fprintf(stdout, "score %d → %d   new %d   fixed %d   unchanged %d\n", d.OldScore, d.NewScore, len(d.New), len(d.Fixed), d.Existing)
	for _, f := range d.New {
		fmt.Fprintf(stdout, "+ %s:%d  %s  %s\n", textsafe.Line(f.Loc.File), f.Loc.StartLine, f.RuleID, textsafe.Line(f.Message))
	}
	for _, f := range d.Fixed {
		fmt.Fprintf(stdout, "- %s:%d  %s  %s\n", textsafe.Line(f.Loc.File), f.Loc.StartLine, f.RuleID, textsafe.Line(f.Message))
	}
	return exitOK, nil
}

func cmdRules(args []string, stdout io.Writer) (int, error) {
	fs := flag.NewFlagSet("rules", flag.ContinueOnError)
	format := fs.String("format", "text", "text|json|markdown")
	if _, err := parseInterleaved(fs, args); err != nil {
		return exitError, err
	}
	rs := ruleset.Default()
	switch *format {
	case "json":
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return exitOK, enc.Encode(map[string]any{
			"rules_as_of": rs.AsOf, "algorithms_as_of": rs.AlgAsOf, "scoring": rs.Scoring, "rules": rs.Ordered,
		})
	case "markdown":
		fmt.Fprintf(stdout, "# qready rules\n\nRules data as of %s. Scoring %s. Generated by `qready rules --format markdown`.\n\n", rs.AsOf, rs.Scoring.Version)
		for _, r := range rs.Ordered {
			fmt.Fprintf(stdout, "## %s\n\n**%s** (`%s`)\n\n", strings.ToLower(r.ID), r.ID+": "+r.Title, r.Name)
			fmt.Fprintf(stdout, "- Role: %s · Exposure: %s · Status: %s · Penalty class: %s · Fix availability: %s\n\n", r.Role, r.Exposure, r.Status, orNone(r.Class), r.Availability)
			fmt.Fprintf(stdout, "%s\n", strings.TrimSpace(r.Help))
			if r.Fix != "" {
				fmt.Fprintf(stdout, "\n**Fix:** %s\n", r.Fix)
			}
			if len(r.References) > 0 {
				fmt.Fprintln(stdout, "\n**References:**")
				for _, ref := range r.References {
					fmt.Fprintf(stdout, "- %s\n", ref)
				}
			}
			fmt.Fprintln(stdout)
		}
		return exitOK, nil
	case "text":
		fmt.Fprintf(stdout, "rules as of %s · algorithms as of %s · scoring %s\n\n", rs.AsOf, rs.AlgAsOf, rs.Scoring.Version)
		for _, r := range rs.Ordered {
			fmt.Fprintf(stdout, "%s  %-52s %-8s %-8s class=%s fix=%s\n", r.ID, r.Title, r.Role, r.Exposure, orNone(r.Class), r.Availability)
		}
		fmt.Fprintln(stdout, "\nscoring weights:")
		var cs []string
		for c := range rs.Scoring.Classes {
			cs = append(cs, c)
		}
		sort.Strings(cs)
		for _, c := range cs {
			fmt.Fprintf(stdout, "  %-24s %g\n", c, rs.Scoring.Classes[c])
		}
		return exitOK, nil
	}
	return exitError, usageError{"bad --format " + *format}
}

func cmdProfiles(args []string, stdout io.Writer) (int, error) {
	fs := flag.NewFlagSet("profiles", flag.ContinueOnError)
	format := fs.String("format", "text", "text|json|markdown")
	if _, err := parseInterleaved(fs, args); err != nil {
		return exitError, err
	}
	ps := profile.Default()
	due := func(d profile.Deadline) string {
		if d.Due == "" {
			return "-"
		}
		return d.Due
	}
	switch *format {
	case "json":
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return exitOK, enc.Encode(map[string]any{"as_of": ps.AsOf, "sources": ps.Sources, "profiles": ps.Profiles})
	case "markdown":
		fmt.Fprintf(stdout, "# qready policy profiles\n\nProfile data as of %s. Generated by `qready profiles --format markdown`.\n\n", ps.AsOf)
		fmt.Fprintln(stdout, "`qready scan --profile ID` judges a scan against one of these. A profile never changes the score: it adds dated verdicts, advisories for PQ uses that fall short of the policy, and the policy's timeline.")
		fmt.Fprintln(stdout)
		for _, p := range ps.Profiles {
			fmt.Fprintf(stdout, "## %s\n\n**%s**\n\n%s\n\n", p.ID, p.Title, strings.TrimSpace(p.Summary))
			fmt.Fprintf(stdout, "- Key exchange: %s, due %s\n- Signatures: %s, due %s\n", p.KEX.Label, due(p.KEX), p.SIG.Label, due(p.SIG))
			fmt.Fprintf(stdout, "- Hybrid key exchange: %s\n", p.Hybrid)
			if p.KEMMin > 0 {
				fmt.Fprintf(stdout, "- Minimum ML-KEM parameter set: ML-KEM-%d\n", p.KEMMin)
			}
			if len(p.ClassicalCurves) > 0 {
				fmt.Fprintf(stdout, "- Classical half of a hybrid: %s (others get a classical-curve advisory)\n", strings.Join(p.ClassicalCurves, ", "))
			}
			if len(p.SigFamilies) > 0 {
				fmt.Fprintf(stdout, "- PQ signature families: %s\n", strings.Join(p.SigFamilies, ", "))
			}
			if p.SigMinMLDSA > 0 {
				fmt.Fprintf(stdout, "- Minimum ML-DSA parameter set: ML-DSA-%d\n", p.SigMinMLDSA)
			}
			fmt.Fprintln(stdout, "\n| When | Milestone |\n|---|---|")
			for _, m := range p.Milestones {
				fmt.Fprintf(stdout, "| %s | %s |\n", m.When, m.Label)
			}
			fmt.Fprintln(stdout, "\n**Sources:**")
			seen := map[string]bool{}
			refs := append(append([]string{}, p.KEX.Sources...), p.SIG.Sources...)
			for _, m := range p.Milestones {
				refs = append(refs, m.Sources...)
			}
			for _, k := range refs {
				if seen[k] {
					continue
				}
				seen[k] = true
				src := ps.Sources[k]
				kind := ""
				if !src.Primary {
					kind = " (secondary source)"
				}
				fmt.Fprintf(stdout, "- [%s](%s)%s\n", src.Title, src.URL, kind)
			}
			fmt.Fprintln(stdout)
		}
		return exitOK, nil
	case "text":
		fmt.Fprintf(stdout, "profiles as of %s (use with: qready scan --profile ID)\n\n", ps.AsOf)
		for _, p := range ps.Profiles {
			fmt.Fprintf(stdout, "%-12s %s\n%-12s key exchange due %s · signatures due %s · hybrid %s\n\n", p.ID, p.Title, "", due(p.KEX), due(p.SIG), p.Hybrid)
		}
		return exitOK, nil
	}
	return exitError, usageError{"bad --format " + *format}
}

func scoreOnly(r *model.Result) model.ScoreResult {
	return score.Compute(r.Findings, r.Stats, r.Probes, ruleset.Default())
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

func cmdPrecision(args []string, stdout, stderr io.Writer) (int, error) {
	fs := flag.NewFlagSet("precision", flag.ContinueOnError)
	fs.SetOutput(stderr)
	labels := fs.String("labels", "testdata/labels.jsonl", "hand labels (JSONL: fingerprint, label TP|FP|unclear, reason, labeller)")
	format := fs.String("format", "markdown", "markdown|json")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return exitError, err
	}
	if len(pos) == 0 {
		return exitError, usageError{"precision needs at least one scan JSON or dataset JSONL"}
	}
	ls, err := precision.ReadLabels(*labels)
	if err != nil {
		return exitError, err
	}
	fsx, err := precision.ReadFindings(pos)
	if err != nil {
		return exitError, err
	}
	if um := precision.Unmatched(ls, fsx); len(um) > 0 {
		fmt.Fprintln(stderr, strings.TrimSpace(fmt.Sprintf("%d labels matched no finding (fingerprint changed or finding gone); first: %s %s",
			len(um), um[0].Fingerprint, um[0].Repo)))
	}
	rows := precision.Compute(ls, fsx)
	if *format == "json" {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return exitOK, enc.Encode(rows)
	}
	precision.WriteTable(stdout, rows)
	return exitOK, nil
}
