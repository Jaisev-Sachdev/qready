// Package term renders the human-readable terminal report.
package term

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/Jaisev-Sachdev/qready/internal/model"
	"github.com/Jaisev-Sachdev/qready/internal/report/textsafe"
)

// safe neutralises repository-controlled text (paths, snippets, manifest
// and library names, parse errors, certificate names) for the terminal.
var safe = textsafe.Line

// Options control the terminal output.
type Options struct {
	Color       bool
	Verbose     bool   // include informational inventory findings
	ReportPath  string // HTML report path to mention in the footer
	MaxPerGroup int    // 0 = 25
}

// ColorDefault reports whether stdout is a terminal and NO_COLOR is unset.
func ColorDefault() bool {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	st, err := os.Stdout.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

type painter struct{ on bool }

func (p painter) c(code, s string) string {
	if !p.on || s == "" {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}
func (p painter) bold(s string) string   { return p.c("1", s) }
func (p painter) dim(s string) string    { return p.c("2", s) }
func (p painter) red(s string) string    { return p.c("31", s) }
func (p painter) green(s string) string  { return p.c("32", s) }
func (p painter) yellow(s string) string { return p.c("33", s) }

func (p painter) level(level, s string) string {
	switch level {
	case "good":
		return p.green(s)
	case "warn":
		return p.yellow(s)
	case "bad":
		return p.red(s)
	}
	return s
}

func isInfo(f model.Finding) bool {
	return f.Status == model.StatusInfo && !f.IsPositive()
}

func isKEX(f model.Finding) bool {
	return f.Role == model.RoleKEX || f.Role == model.RoleENC || f.Exposure == model.ExposureHNDL
}

// Write renders r.
func Write(w io.Writer, r *model.Result, o Options) error {
	p := painter{on: o.Color}
	if o.MaxPerGroup <= 0 {
		o.MaxPerGroup = 25
	}
	b := &strings.Builder{}

	// header
	var langs []string
	for l, n := range r.Stats.ByLanguage {
		tier := "AST"
		if r.Stats.TierFiles["lexical"] > 0 && (l == "c" || l == "cpp" || l == "javascript" || l == "typescript") {
			tier = "lexical"
		}
		langs = append(langs, fmt.Sprintf("%s: %s, %d files", l, tier, n))
	}
	sort.Strings(langs)
	manifests := map[string]bool{}
	for _, d := range r.Dependencies {
		manifests[safe(d.Manifest)] = true
	}
	var ms []string
	for m := range manifests {
		ms = append(ms, m)
	}
	sort.Strings(ms)
	if len(ms) > 4 {
		ms = append(ms[:4], fmt.Sprintf("+%d more", len(manifests)-4))
	}
	head := fmt.Sprintf("%s %s  scanning %s", p.bold("qready"), r.Tool.Version, safe(r.Target.Name))
	var paren []string
	if len(langs) > 0 {
		paren = append(paren, strings.Join(langs, "; "))
	}
	if len(ms) > 0 {
		paren = append(paren, "deps: "+strings.Join(ms, ", "))
	}
	if len(paren) > 0 {
		head += "  (" + strings.Join(paren, "; ") + ")"
	}
	fmt.Fprintln(b, head)
	fmt.Fprintln(b)

	vis := r.Visible()
	var kex, sig, dep, mat, ids []model.Finding
	infoHidden := 0
	for _, f := range vis {
		if f.Tier == model.TierMaterial {
			mat = append(mat, f)
			continue
		}
		if f.Tier == model.TierIdentifier && f.Identifier != nil {
			ids = append(ids, f)
			continue
		}
		if isInfo(f) && !o.Verbose {
			infoHidden++
			continue
		}
		switch {
		case f.Tier == model.TierDependency:
			dep = append(dep, f)
		case isKEX(f):
			kex = append(kex, f)
		default:
			sig = append(sig, f)
		}
	}

	section := func(title string, v *model.Verdict, fs []model.Finding) {
		right := ""
		if v != nil {
			right = p.level(v.Level, safe(v.State+": "+v.Reason))
		}
		if right == "" {
			fmt.Fprintln(b, p.bold(title))
		} else {
			// pad the plain title: ANSI codes must not count toward the width
			fmt.Fprintf(b, "%s%s %s\n", p.bold(title), strings.Repeat(" ", max(0, 42-utf8.RuneCountInString(title))), right)
		}
		if len(fs) == 0 {
			fmt.Fprintln(b, p.dim("  (nothing found)"))
			fmt.Fprintln(b)
			return
		}
		shown := fs
		if len(shown) > o.MaxPerGroup {
			shown = shown[:o.MaxPerGroup]
		}
		for _, f := range shown {
			writeFinding(b, p, f)
		}
		if len(fs) > len(shown) {
			fmt.Fprintf(b, p.dim("  … and %d more (see --format json or html)\n"), len(fs)-len(shown))
		}
		fmt.Fprintln(b)
	}
	section("KEY EXCHANGE (recorded traffic)", &r.Score.KEX, kex)
	section("SIGNATURES (forgery, before CRQC)", &r.Score.SIG, sig)
	if len(dep) > 0 {
		section("DEPENDENCIES", nil, dep)
	}
	if len(mat) > 0 {
		writeMaterial(b, p, mat, o.MaxPerGroup)
	}
	if len(ids) > 0 {
		writeIdentifiers(b, p, ids, o.MaxPerGroup)
	}
	for _, pr := range r.Probes {
		writeProbe(b, p, pr)
	}
	for _, pr := range r.SSHProbes {
		writeSSHProbe(b, p, pr)
	}

	s := r.Score
	fmt.Fprintf(b, "%s  (scoring %s)   KEX: %s   SIGNATURES: %s   VISIBILITY: %s\n",
		p.bold(fmt.Sprintf("Score %d/100", s.Score)), s.Version,
		p.level(s.KEX.Level, s.KEX.State), p.level(s.SIG.Level, s.SIG.State), p.level(s.Visibility.Level, safe(s.Visibility.Reason)))
	fmt.Fprintln(b, safe(s.Headline))
	if pr := r.Profile; pr != nil {
		writeProfile(b, p, pr)
	}
	var foot []string
	for _, ctx := range []string{"test", "docs", "vendor", "generated"} {
		if n := r.Stats.Omitted[ctx]; n > 0 {
			hint := ""
			if ctx == "test" || ctx == "docs" {
				hint = " (--include-tests)"
			}
			foot = append(foot, fmt.Sprintf("%d in %s omitted%s", n, ctx, hint))
		}
	}
	if infoHidden > 0 {
		foot = append(foot, fmt.Sprintf("%d informational (--verbose)", infoHidden))
	}
	if r.Stats.Suppressed > 0 {
		foot = append(foot, fmt.Sprintf("%d suppressed", r.Stats.Suppressed))
	}
	if r.Stats.BelowConfidence > 0 {
		foot = append(foot, fmt.Sprintf("%d below --min-confidence", r.Stats.BelowConfidence))
	}
	if o.ReportPath != "" {
		foot = append(foot, "report: "+safe(o.ReportPath))
	}
	if len(foot) > 0 {
		fmt.Fprintln(b, p.dim(strings.Join(foot, ".   ")+"."))
	}
	for _, n := range r.Notices {
		fmt.Fprintln(b, p.dim("note: "+safe(n)))
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// maxAdvisories caps the profile advisories listed in text output.
const maxAdvisories = 5

func writeProfile(b *strings.Builder, p painter, pr *model.ProfileResult) {
	fmt.Fprintf(b, "%s %s\n", p.bold("PROFILE "+safe(pr.ID)), p.dim("· "+safe(pr.Title)+" · score unchanged"))
	for _, side := range []struct {
		name string
		v    model.ProfileVerdict
	}{{"key exchange", pr.KEX}, {"signatures", pr.SIG}} {
		due := ""
		if side.v.Due != "" && side.v.State != "meets" && side.v.State != "not observed" {
			due = " (due " + safe(side.v.Due) + ")"
		}
		fmt.Fprintf(b, "  %-13s %s%s: %s\n", side.name, p.level(side.v.Level, safe(side.v.State)), due, safe(side.v.Reason))
	}
	for i, a := range pr.Advisories {
		if i == maxAdvisories {
			fmt.Fprintf(b, p.dim("  … and %d more advisories (see --format json or html)\n"), len(pr.Advisories)-maxAdvisories)
			break
		}
		fmt.Fprintf(b, "  %s %s %s\n", p.yellow(safe(a.Kind)+" advisory:"), safe(a.Message), p.dim("("+safe(a.Location)+")"))
	}
}

func writeFinding(b *strings.Builder, p painter, f model.Finding) {
	locs := safe(f.Loc.File)
	if f.Loc.StartLine > 0 {
		locs = fmt.Sprintf("%s:%d", locs, f.Loc.StartLine)
	}
	if n := len(f.Lines); n > 1 {
		locs += fmt.Sprintf(" (+%d)", n-1)
	}
	mark := " "
	switch {
	case f.IsPositive() && !f.Overridden:
		mark = p.green("✓")
	case f.Penalisable():
		mark = p.red("✗")
	case f.Status == model.StatusVulnerable:
		mark = p.yellow("!")
	}
	tag := ""
	switch f.Tier {
	case model.TierPosture:
		tag = "  [posture]"
	case model.TierProbe:
		tag = "  [probe]"
	case model.TierLexical:
		tag = "  [lexical]"
	}
	snip := f.Loc.Snippet
	if snip == "" || f.Tier == model.TierPosture || f.Tier == model.TierDependency || f.Tier == model.TierProbe {
		snip = f.Message
	}
	fmt.Fprintf(b, "%s %s  %s%s\n", mark, p.dim(locs), safe(snip), p.dim(tag))
	fix := string(f.Fix.Availability)
	detail := f.Message
	if snip == f.Message {
		detail = f.Title
	}
	// Nothing to fix: a positive, or an informational item with no fix text
	// (a PQ identifier, a hybrid's classical half).
	if f.IsPositive() || (f.Status == model.StatusInfo && f.Fix.Target == "") {
		fmt.Fprintf(b, "        ↳ %s   %s\n", safe(detail), p.dim(f.RuleID))
		return
	}
	fmt.Fprintf(b, "        ↳ %s   %s  fix: %s\n", safe(detail), p.dim(f.RuleID), fix)
	if f.Status == model.StatusVulnerable && f.Fix.Target != "" {
		fmt.Fprintf(b, "          %s\n", p.dim(safe(f.Fix.Target)))
	}
}

// materialKinds orders and names the kinds in the inventory summary.
var materialKinds = []struct{ kind, one, many string }{
	{"certificate", "certificate", "certificates"},
	{"csr", "certificate request", "certificate requests"},
	{"public-key", "public key", "public keys"},
	{"private-key", "private key", "private keys"},
	{"keystore", "keystore", "keystores"},
}

// writeMaterial lists keys, certificates and keystores found in the
// repository. They are inventory: never scored, so no verdict and no ✗.
func writeMaterial(b *strings.Builder, p painter, fs []model.Finding, maxN int) {
	count := map[string]int{}
	for _, f := range fs {
		if f.Material != nil {
			count[f.Material.Kind]++
		}
	}
	var parts []string
	for _, k := range materialKinds {
		switch n := count[k.kind]; {
		case n == 1:
			parts = append(parts, "1 "+k.one)
		case n > 1:
			parts = append(parts, fmt.Sprintf("%d %s", n, k.many))
		}
	}
	title := "KEYS AND CERTIFICATES"
	fmt.Fprintf(b, "%s%s %s\n", p.bold(title), strings.Repeat(" ", 42-len(title)), p.dim(strings.Join(parts, ", ")+" · inventory, not scored"))
	shown := fs
	if len(shown) > maxN {
		shown = shown[:maxN]
	}
	for _, f := range shown {
		locs := safe(f.Loc.File)
		if f.Loc.StartLine > 0 {
			locs = fmt.Sprintf("%s:%d", locs, f.Loc.StartLine)
		}
		if n := len(f.Lines); n > 1 {
			locs += fmt.Sprintf(" (+%d)", n-1)
		}
		mark := " "
		switch {
		case f.Material != nil && f.Material.PQ:
			mark = p.green("✓")
		case f.Material != nil && f.Material.Kind == "private-key":
			mark = p.yellow("!")
		}
		fmt.Fprintf(b, "%s %s  %s\n", mark, p.dim(locs), safe(f.Loc.Snippet))
		fmt.Fprintf(b, "        ↳ %s   %s\n", safe(f.Title), p.dim(f.RuleID))
	}
	if len(fs) > len(shown) {
		fmt.Fprintf(b, p.dim("  … and %d more (see --format json or cbom)\n"), len(fs)-len(shown))
	}
	fmt.Fprintln(b)
}

// identifierSpaces orders and names the namespaces in the identifier
// summary.
var identifierSpaces = []struct{ ns, label string }{
	{"ssh-kex", "SSH KEX"},
	{"jose", "JOSE"},
	{"cose", "COSE"},
	{"xmlenc", "XML Encryption"},
	{"xmldsig", "XML Signature"},
	{"jca", "JCA"},
}

// writeIdentifiers lists the algorithm identifiers found in the repository,
// one row per identifier with the number of places it appears. They are
// inventory: never scored, so no verdict and no ✗.
func writeIdentifiers(b *strings.Builder, p painter, fs []model.Finding, maxN int) {
	type row struct {
		first model.Finding
		n     int
	}
	rows := map[string]*row{}
	var keys []string
	total := 0
	for _, f := range fs {
		// Dedupe has already merged the repeats of one finding in a file
		// into its Lines.
		n := max(1, len(f.Lines))
		total += n
		k := f.Identifier.Namespace + " " + f.Identifier.Value
		if r := rows[k]; r != nil {
			r.n += n
			continue
		}
		rows[k] = &row{first: f, n: n}
		keys = append(keys, k)
	}
	rank := map[string]int{}
	for i, s := range identifierSpaces {
		rank[s.ns] = i
	}
	// post-quantum first, then by namespace; within one, first seen first
	sort.SliceStable(keys, func(i, j int) bool {
		a, c := rows[keys[i]].first.Identifier, rows[keys[j]].first.Identifier
		if a.PQ != c.PQ {
			return a.PQ
		}
		return rank[a.Namespace] < rank[c.Namespace]
	})
	count := map[string]int{}
	for _, k := range keys {
		count[rows[k].first.Identifier.Namespace]++
	}
	var parts []string
	for _, s := range identifierSpaces {
		if n := count[s.ns]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, s.label))
		}
	}
	places := "1 place"
	if total > 1 {
		places = fmt.Sprintf("%d places", total)
	}
	title := "ALGORITHM IDENTIFIERS"
	fmt.Fprintf(b, "%s%s %s\n", p.bold(title), strings.Repeat(" ", 42-len(title)), p.dim(strings.Join(parts, ", ")+" in "+places+" · inventory, not scored"))
	shown := keys
	if len(shown) > maxN {
		shown = shown[:maxN]
	}
	for _, k := range shown {
		r := rows[k]
		f, id := r.first, r.first.Identifier
		locs := safe(f.Loc.File)
		if f.Loc.StartLine > 0 {
			locs = fmt.Sprintf("%s:%d", locs, f.Loc.StartLine)
		}
		if r.n > 1 {
			locs += fmt.Sprintf(" (+%d)", r.n-1)
		}
		mark := " "
		if id.PQ {
			mark = p.green("✓")
		}
		fmt.Fprintf(b, "%s %s %s  %s\n", mark, p.dim(id.Namespace), safe(id.Display()), p.dim(locs))
		fmt.Fprintf(b, "        ↳ %s   %s\n", safe(identifierMeaning(f)), p.dim(f.RuleID))
	}
	if len(keys) > len(shown) {
		fmt.Fprintf(b, p.dim("  … and %d more (see --format json or cbom)\n"), len(keys)-len(shown))
	}
	fmt.Fprintln(b)
}

// identifierMeaning says what an identifier names: "RSA signature",
// "ML-KEM key exchange, post-quantum".
func identifierMeaning(f model.Finding) string {
	s := f.Algorithm
	switch f.Role {
	case model.RoleSIG:
		s += " signature"
	case model.RoleENC:
		s += " key transport"
	case model.RoleKEX:
		s += " key exchange"
	}
	if f.Identifier.PQ {
		s += ", post-quantum"
	}
	return s
}

func writeProbe(b *strings.Builder, p painter, pr model.ProbeResult) {
	fmt.Fprintf(b, "%s %s (%s)\n", p.bold("TLS ENDPOINT"), safe(pr.Target), pr.Scope)
	for _, a := range pr.Attempts {
		status := p.red("rejected")
		if a.OK {
			status = p.green("ok") + " " + safe(a.Version+" "+a.Group)
		}
		fmt.Fprintf(b, "  %-24s %s\n", a.Name, status)
	}
	if len(pr.Chain) > 0 {
		leaf := pr.Chain[0]
		fmt.Fprintf(b, "  certificate: %s %s, signed %s by %s (trusted: %v)\n", safe(leaf.KeyAlgorithm), safe(leaf.KeyParams), safe(leaf.SigAlgorithm), safe(leaf.Issuer), pr.ChainTrusted)
	}
	if pr.CDN != "" {
		fmt.Fprintf(b, "  %s\n", p.yellow("CDN ("+safe(pr.CDN)+", heuristic): this measures the edge only; the origin leg is invisible"))
	}
	fmt.Fprintln(b)
}

func writeSSHProbe(b *strings.Builder, p painter, pr model.SSHProbeResult) {
	sw := ""
	if pr.Software != "" {
		sw = " (" + safe(pr.Software) + ")"
	}
	fmt.Fprintf(b, "%s %s%s\n", p.bold("SSH ENDPOINT"), safe(pr.Target), sw)
	if len(pr.PQKEX) > 0 {
		fmt.Fprintf(b, "  post-quantum key exchange: %s\n", p.green(safe(strings.Join(pr.PQKEX, ", "))))
	} else {
		fmt.Fprintf(b, "  post-quantum key exchange: %s\n", p.red("none offered"))
	}
	fmt.Fprintf(b, "  offered: %s\n", safe(strings.Join(pr.KEX, ", ")))
	for _, n := range pr.Notes {
		fmt.Fprintf(b, "  %s\n", p.yellow(safe(n)))
	}
	fmt.Fprintln(b)
}
