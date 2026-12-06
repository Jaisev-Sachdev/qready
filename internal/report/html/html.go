// Package html renders a single self-contained HTML report: inline CSS, no
// JavaScript, no external requests, works offline and from file://.
//
// Above the fold: the generated verdict sentence, three tiles (Key exchange,
// Signatures, Visibility), the score as a secondary number and a deadline
// timeline with the user's worst finding marked on it. Below: findings
// grouped Fix now / Plan / Informational, dependencies, TLS probes and a
// "what we could not see" box.
package html

import (
	"fmt"
	"html/template"
	"io"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	qdeps "github.com/Jaisev-Sachdev/qready/internal/deps"
	"github.com/Jaisev-Sachdev/qready/internal/model"
	"github.com/Jaisev-Sachdev/qready/internal/ruleset"
)

// ruleLookup resolves rule metadata (title, references). Tests replace it
// so golden output does not depend on rule text edits.
var ruleLookup = func(id string) *model.Rule { return ruleset.Default().Rule(id) }

type tile struct {
	Name, State, Reason, Level string
}

type tlItem struct {
	When, Label string
	Notes       []int
	Marked      bool
	Mark        string
}

type footnote struct {
	N    int
	Text string
}

type row struct {
	Loc, Snippet, Title, RuleID, Algorithm, Fix, Avail, Confidence, Tier, Status, Context string
	Refs                                                                                  []string
	Exposure                                                                              string
}

type group struct {
	ID, Name, Blurb string
	Rows            []row
}

type depRow struct {
	Ecosystem, Name, Version, Manifest, Kind, Status, RuleID string
}

type attemptRow struct {
	Name, Offered, MaxVersion, Result, Group, Cipher, Error string
	OK                                                      bool
}

type certRow struct {
	Pos, Subject, Issuer, Key, Sig, Until string
	CA                                    bool
}

type probeView struct {
	Target, Address, Scope, Caveat, Preferred, Trust string
	TLS13, TLS12, HybridPQ                           bool
	AcceptedPQ, RejectedPQ                           string
	Attempts                                         []attemptRow
	Chain                                            []certRow
	Notes                                            []string
	Connections                                      int
}

type sshProbeView struct {
	Target, Address, Software, Banner string
	PQ, KEX, HostKeys                 string
	Notes                             []string
}

type kv struct{ K, V string }

type view struct {
	Title, Headline, Meta string
	Score                 int
	ScoringVersion        string
	Tiles                 []tile
	Profile               *profileView
	Timeline              []tlItem
	Footnotes             []footnote
	WorstNote             string
	Groups                []group
	HiddenNote            string
	Deps                  []depRow
	Probes                []probeView
	SSHProbes             []sshProbeView
	Limits                []string
	Penalties             []model.PenaltyLine
	Credits               []model.CreditLine
	Facts                 []kv
}

// Write renders the report.
func Write(w io.Writer, r *model.Result) error {
	if r == nil {
		return fmt.Errorf("html: nil result")
	}
	return page.Execute(w, build(r))
}

func build(r *model.Result) view {
	name := r.Target.Name
	if name == "" {
		name = r.Target.Path
	}
	sv := r.Score.Version
	if sv == "" {
		sv = r.ScoringVersion
	}
	if sv == "" {
		sv = "v1"
	}
	v := view{
		Title:          "qready report: " + name,
		Headline:       r.Score.Headline,
		Score:          r.Score.Score,
		ScoringVersion: sv,
		Penalties:      r.Score.Penalties,
		Credits:        r.Score.Credits,
	}
	if v.Headline == "" {
		v.Headline = "No verdict was generated for this scan."
	}
	v.Meta = metaLine(r, name)
	v.Tiles = []tile{
		mkTile("Key exchange", r.Score.KEX),
		mkTile("Signatures", r.Score.SIG),
		mkTile("Visibility", r.Score.Visibility),
	}

	visible := make([]model.Finding, 0, len(r.Findings))
	hidden := map[string]int{}
	suppressed := 0
	for _, f := range r.Findings {
		switch {
		case f.Suppressed:
			suppressed++
		case f.Hidden:
			hidden[hiddenLabel(f)]++
		default:
			visible = append(visible, f)
		}
	}
	sortFindings(visible)
	v.Groups = groups(visible)
	v.HiddenNote = hiddenNote(hidden, suppressed)
	if r.Profile != nil {
		v.Profile = profileTiles(r.Profile)
		v.Timeline, v.Footnotes, v.WorstNote = profileTimeline(r.Profile, visible)
	} else {
		v.Timeline, v.Footnotes, v.WorstNote = timeline(visible, r.Score.KEX, r.Score.SIG)
	}
	v.Deps = deps(r)
	for _, p := range r.Probes {
		v.Probes = append(v.Probes, probe(p))
	}
	for _, p := range r.SSHProbes {
		v.SSHProbes = append(v.SSHProbes, sshProbeView{
			Target: p.Target, Address: p.Address, Software: p.Software, Banner: p.Banner,
			PQ: strings.Join(p.PQKEX, ", "), KEX: strings.Join(p.KEX, ", "), HostKeys: strings.Join(p.HostKeys, ", "), Notes: p.Notes,
		})
	}
	v.Limits = limits(r)
	v.Facts = facts(r)
	return v
}

func mkTile(name string, vd model.Verdict) tile {
	t := tile{Name: name, State: vd.State, Reason: vd.Reason, Level: vd.Level}
	if t.State == "" {
		t.State = "not assessed"
	}
	switch t.Level {
	case "good", "warn", "bad", "neutral":
	default:
		t.Level = "neutral"
	}
	return t
}

func metaLine(r *model.Result, name string) string {
	parts := []string{}
	tool := r.Tool.Name
	if tool == "" {
		tool = "qready"
	}
	parts = append(parts, strings.TrimSpace(tool+" "+r.Tool.Version))
	target := name
	if r.Target.GitSHA != "" {
		sha := r.Target.GitSHA
		if len(sha) > 12 {
			sha = sha[:12]
		}
		target += " @ " + sha
	}
	parts = append(parts, target)
	if !r.ScanTime.IsZero() {
		parts = append(parts, "scanned "+r.ScanTime.UTC().Format("2006-01-02 15:04 UTC"))
	}
	if r.RulesAsOf != "" {
		parts = append(parts, "rules as of "+r.RulesAsOf)
	}
	return strings.Join(parts, " · ")
}

func hiddenLabel(f model.Finding) string {
	if f.HiddenReason != "" && f.HiddenReason != string(f.Context) {
		if strings.Contains(f.HiddenReason, "confidence") {
			return "below the confidence threshold"
		}
	}
	switch f.Context {
	case model.CtxTest:
		return "in tests"
	case model.CtxVendor:
		return "in vendored code"
	case model.CtxGenerated:
		return "in generated code"
	case model.CtxDocs:
		return "in docs/examples"
	}
	if f.HiddenReason != "" {
		return "hidden (" + f.HiddenReason + ")"
	}
	return "hidden"
}

func hiddenNote(hidden map[string]int, suppressed int) string {
	labels := make([]string, 0, len(hidden))
	for k := range hidden {
		labels = append(labels, k)
	}
	sort.Strings(labels)
	var parts []string
	for _, l := range labels {
		parts = append(parts, fmt.Sprintf("%d more %s", hidden[l], l))
	}
	if suppressed > 0 {
		parts = append(parts, fmt.Sprintf("%d suppressed", suppressed))
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, ", ") + " (not shown; use --include-tests or check the JSON output)."
}

func sortFindings(fs []model.Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if (a.Exposure == model.ExposureHNDL) != (b.Exposure == model.ExposureHNDL) {
			return a.Exposure == model.ExposureHNDL
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		if a.Loc.File != b.Loc.File {
			return a.Loc.File < b.Loc.File
		}
		return a.Loc.StartLine < b.Loc.StartLine
	})
}

func groupOf(f model.Finding) int {
	if f.Penalisable() && (f.Fix.Availability == model.AvailNow || f.Fix.Availability == model.AvailLibraryUpgrade) {
		return 0
	}
	if f.Status == model.StatusVulnerable || f.Status == model.StatusPrestandard {
		return 1
	}
	return 2
}

func groups(fs []model.Finding) []group {
	gs := []group{
		{ID: "fix-now", Name: "Fix now", Blurb: "Counted in the score: a fix exists today (configuration change or library/toolchain upgrade)."},
		{ID: "plan", Name: "Plan", Blurb: "Classical crypto with no deployable post-quantum path yet, or inventory items whose use is unresolved. Not penalised."},
		{ID: "info", Name: "Informational", Blurb: "Post-quantum adoption, effective defaults and inventory."},
	}
	for _, f := range fs {
		g := groupOf(f)
		gs[g].Rows = append(gs[g].Rows, mkRow(f))
	}
	return gs
}

func mkRow(f model.Finding) row {
	loc := f.Loc.File
	if f.Loc.StartLine > 0 {
		loc += ":" + strconv.Itoa(f.Loc.StartLine)
	}
	if len(f.Lines) > 1 {
		var more []string
		for _, ln := range f.Lines {
			if ln != f.Loc.StartLine {
				more = append(more, strconv.Itoa(ln))
			}
		}
		if len(more) > 0 {
			loc += " (also " + strings.Join(more, ", ") + ")"
		}
	}
	title := f.Title
	var refs []string
	if rule := ruleLookup(f.RuleID); rule != nil {
		if title == "" {
			title = rule.Title
		}
		refs = rule.References
	}
	if title == "" {
		title = f.Message
	}
	alg := f.Algorithm
	if f.Params != "" {
		alg += " " + f.Params
	}
	if f.Identifier != nil {
		alg += " · " + f.Identifier.Namespace // which registry: jose, cose, ssh-kex
	}
	return row{
		Loc: loc, Snippet: f.Loc.Snippet, Title: title, RuleID: f.RuleID, Algorithm: alg,
		Fix: f.Fix.Target, Avail: string(f.Fix.Availability), Confidence: string(f.Confidence),
		Tier: string(f.Tier), Status: statusLabel(f), Context: string(f.Context), Refs: refs,
		Exposure: string(f.Exposure),
	}
}

func statusLabel(f model.Finding) string {
	switch f.Status {
	case model.StatusHybrid:
		if f.Overridden {
			return "hybrid (overridden)"
		}
		return "hybrid PQ"
	case model.StatusPQReady:
		return "PQ"
	case model.StatusPrestandard:
		return "pre-standard"
	case model.StatusInfo:
		return "info"
	}
	switch f.Exposure {
	case model.ExposureHNDL:
		return "recorded-traffic risk"
	case model.ExposureForgery:
		return "forgery risk"
	}
	return "classical"
}

type profileView struct {
	ID, Title  string
	Tiles      []tile
	Advisories []model.ProfileAdvisory
}

func profileTiles(pr *model.ProfileResult) *profileView {
	pv := &profileView{ID: pr.ID, Title: pr.Title, Advisories: pr.Advisories}
	for _, s := range []struct {
		name string
		v    model.ProfileVerdict
	}{{"Key exchange", pr.KEX}, {"Signatures", pr.SIG}} {
		state := s.v.State
		if s.v.Due != "" && state != "meets" && state != "not observed" {
			state += " by " + s.v.Due
		}
		pv.Tiles = append(pv.Tiles, mkTile(s.name, model.Verdict{State: state, Reason: s.v.Reason, Level: s.v.Level}))
	}
	return pv
}

// worstFindings picks the first classical recorded-traffic finding and the
// first classical signing finding, which the timeline marks. Like the
// verdicts, it looks only at production code and at findings with a scoring
// class: the unclassed posture notes (QR503, QR505, QR508, QR509: a runtime
// or library default qready cannot see in use) are informational. kexOn and
// sigOn say whether that side's verdict is classical at all; a side whose
// verdict is not gets no worst finding, so the timeline never contradicts
// the tiles.
func worstFindings(fs []model.Finding, kexOn, sigOn bool) (hndl, sig *model.Finding) {
	for i := range fs {
		f := &fs[i]
		if f.Context != model.CtxProd || f.Class == "" ||
			(f.Status != model.StatusVulnerable && f.Status != model.StatusPrestandard) {
			continue
		}
		if kexOn && f.Exposure == model.ExposureHNDL && hndl == nil {
			hndl = f
		}
		if sigOn && f.Exposure == model.ExposureForgery && f.Role == model.RoleSIG && sig == nil {
			sig = f
		}
	}
	return hndl, sig
}

// classicalState reports whether a verdict state is one of states. An empty
// state (a result that was never scored) counts as classical, so the
// timeline still marks what the findings show.
func classicalState(state string, states ...string) bool {
	return state == "" || slices.Contains(states, state)
}

func findingAt(f *model.Finding) string {
	s := f.Loc.File
	if f.Loc.StartLine > 0 {
		s += ":" + strconv.Itoa(f.Loc.StartLine)
	}
	return s
}

// profileTimeline draws the selected profile's milestones. A classical
// recorded-traffic finding marks "Now" and the key-exchange milestones; a
// classical signature marks the signature milestones.
func profileTimeline(pr *model.ProfileResult, fs []model.Finding) ([]tlItem, []footnote, string) {
	var notes []footnote
	for i, s := range pr.Sources {
		t := s.Title + ". " + s.URL
		if !s.Primary {
			t += " (secondary source)"
		}
		notes = append(notes, footnote{i + 1, t})
	}
	hndl, sig := worstFindings(fs, classicalState(pr.KEX.State, "migrate"), classicalState(pr.SIG.State, "migrate"))
	applies := func(m model.ProfileMilestone, side string) bool {
		for _, a := range m.Applies {
			if a == side {
				return true
			}
		}
		return false
	}
	items := make([]tlItem, 0, len(pr.Milestones))
	for _, m := range pr.Milestones {
		it := tlItem{When: m.When, Label: m.Label, Notes: m.Sources}
		switch {
		case hndl != nil && (m.When == "Now" || applies(m, "kex")):
			it.Marked, it.Mark = true, "your key exchange"
		case hndl == nil && sig != nil && applies(m, "sig"):
			it.Marked, it.Mark = true, "your signatures"
		}
		items = append(items, it)
	}
	note := "No classical public-key exposure found in the scanned surface."
	switch {
	case hndl != nil:
		note = "Worst finding: recorded traffic is exposed today (" + hndl.RuleID + " at " + findingAt(hndl) + ")." + reasonSuffix(pr.KEX.Reason)
	case sig != nil:
		note = "Worst finding: classical signatures (" + sig.RuleID + " at " + findingAt(sig) + ")." + reasonSuffix(pr.SIG.Reason)
	}
	return items, notes, note
}

// reasonSuffix appends a profile verdict's reason as its own sentence.
func reasonSuffix(r string) string {
	if r == "" {
		return ""
	}
	c, n := utf8.DecodeRuneInString(r)
	return " " + string(unicode.ToUpper(c)) + r[n:] + "."
}

// timeline returns the deadline strip, its footnotes and a note on the
// marked worst finding. kex and sig are the score's verdicts.
func timeline(fs []model.Finding, kex, sig model.Verdict) ([]tlItem, []footnote, string) {
	notes := []footnote{
		{1, "NIST IR 8547 (final, Oct 2026): quantum-vulnerable public-key algorithms (RSA, ECDSA, EdDSA, ECDH, DH) deprecated after 2030 and disallowed after 2035, whatever the key size. csrc.nist.gov/pubs/ir/8547/final"},
		{2, "EO 14412 Sec. 4(b) and OMB M-26-15: high-value assets and high-impact federal systems (excluding national security systems) move to PQC key establishment by 2030-12-31 and PQC digital signatures by 2031-12-31. whitehouse.gov/presidential-actions/2026/06/securing-the-nation-against-advanced-cryptographic-attacks/"},
		{3, "NSA CNSA 2.0 advisory: software/firmware signing and VPNs by 2030; web browsers/servers, cloud services and OSes exclusively CNSA 2.0 by 2033. media.defense.gov (CSA_CNSA_2.0_ALGORITHMS.PDF)"},
		{4, "NSA CNSA 2.0 FAQ v2.2 (Oct 2026), citing CNSSP 15: CNSA 2.0 required in all new NSS acquisitions from 2027-01-01 and mandated by 2031-12-31. media.defense.gov (CSI_CNSA_2.0_FAQ_.PDF)"},
	}
	items := []tlItem{
		{When: "Now", Label: "Harvest-now-decrypt-later: traffic recorded today is decryptable once a CRQC exists"},
		{When: "2027-01-01", Label: "CNSA 2.0 required in new national-security-system acquisitions", Notes: []int{4}},
		{When: "2030", Label: "NIST deprecates RSA/ECDSA; 2030-12-31 federal PQC key-establishment deadline", Notes: []int{1, 2}},
		{When: "2031-12-31", Label: "Federal PQC signatures deadline; CNSSP 15 mandates CNSA 2.0", Notes: []int{2, 4}},
		{When: "2033", Label: "CNSA 2.0 exclusive for web browsers/servers, cloud and operating systems", Notes: []int{3}},
		{When: "2035", Label: "NIST disallows RSA/ECDSA", Notes: []int{1}},
	}
	hndl, sigF := worstFindings(fs, classicalState(kex.State, "at risk", "plan"), classicalState(sig.State, "migrate", "plan"))
	note := "No classical public-key exposure found in the scanned surface."
	switch {
	case hndl != nil:
		items[0].Marked, items[0].Mark = true, "your worst finding"
		note = "Worst finding: recorded traffic is exposed today (" + hndl.RuleID + " at " + findingAt(hndl) + ")."
	case sigF != nil:
		items[2].Marked, items[2].Mark = true, "your signatures deprecated"
		items[5].Marked, items[5].Mark = true, "your signatures disallowed"
		note = "Worst finding: classical signatures (" + sigF.RuleID + " at " + findingAt(sigF) + ") are deprecated after 2030 and disallowed after 2035."
	}
	return items, notes, note
}

// depStatusKey identifies a dependency finding: one per library per manifest
// directory (svc-a/go.mod and svc-b/go.mod each get their own), with the
// name normalised as deps groups it.
func depStatusKey(manifest, symbol string) string {
	return path.Dir(manifest) + "\x00" + qdeps.SymbolKey(symbol)
}

func deps(r *model.Result) []depRow {
	status := map[string]model.Finding{}
	for _, f := range r.Findings {
		if f.Tier == model.TierDependency && f.Symbol != "" && !f.Suppressed {
			status[depStatusKey(f.Loc.File, f.Symbol)] = f
		}
	}
	rows := make([]depRow, 0, len(r.Dependencies))
	for _, d := range r.Dependencies {
		m := d.Manifest
		if d.Line > 0 {
			m += ":" + strconv.Itoa(d.Line)
		}
		kind := "transitive"
		if d.Direct {
			kind = "direct"
		}
		if d.Dev {
			kind += ", dev"
		}
		dr := depRow{Ecosystem: d.Ecosystem, Name: d.Name, Version: d.Version, Manifest: m, Kind: kind}
		if f, ok := status[depStatusKey(d.Manifest, d.Ecosystem+":"+d.Name)]; ok {
			dr.RuleID = f.RuleID
			dr.Status = f.Title
			if dr.Status == "" {
				if rule := ruleLookup(f.RuleID); rule != nil {
					dr.Status = rule.Title
				}
			}
		}
		rows = append(rows, dr)
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].Ecosystem != rows[j].Ecosystem {
			return rows[i].Ecosystem < rows[j].Ecosystem
		}
		return rows[i].Name < rows[j].Name
	})
	return rows
}

func probe(p model.ProbeResult) probeView {
	pv := probeView{
		Target: p.Target, Address: p.Address, Scope: p.Scope, Preferred: p.Preferred,
		TLS13: p.TLS13, TLS12: p.TLS12, HybridPQ: p.HybridPQ, Notes: p.Notes, Connections: p.Connections,
		AcceptedPQ: strings.Join(p.AcceptedPQ, ", "), RejectedPQ: strings.Join(p.RejectedPQ, ", "),
	}
	if pv.Scope == "" {
		pv.Scope = "direct"
	}
	switch {
	case p.CDN != "" || p.Scope == "edge":
		cdn := p.CDN
		if cdn == "" {
			cdn = "a CDN"
		}
		pv.Caveat = "Measured at the edge of " + cdn + " (heuristic"
		if p.CDNEvidence != "" {
			pv.Caveat += ": " + p.CDNEvidence
		}
		pv.Caveat += "). The origin leg is invisible to this probe; origin PQ support usually lags the edge."
	case p.Scope == "origin unknown":
		pv.Caveat = "Origin unknown: the handshake may terminate at a proxy or load balancer."
	}
	if p.ChainTrusted {
		pv.Trust = "chain verified against system roots"
	} else if p.TrustError != "" {
		pv.Trust = "chain not trusted: " + p.TrustError
	} else if len(p.Chain) > 0 {
		pv.Trust = "chain not verified"
	}
	for _, a := range p.Attempts {
		res := "rejected"
		if a.OK {
			res = "accepted"
		}
		pv.Attempts = append(pv.Attempts, attemptRow{
			Name: a.Name, Offered: strings.Join(a.Offered, ", "), MaxVersion: a.MaxVersion,
			Result: res, OK: a.OK, Group: a.Group, Cipher: a.Cipher, Error: a.Error,
		})
	}
	for i, c := range p.Chain {
		key := strings.TrimSpace(c.KeyAlgorithm + " " + c.KeyParams)
		until := ""
		if !c.NotAfter.IsZero() {
			until = c.NotAfter.UTC().Format(time.DateOnly)
		}
		pos := "leaf"
		if i > 0 {
			pos = "#" + strconv.Itoa(i)
		}
		pv.Chain = append(pv.Chain, certRow{Pos: pos, Subject: c.Subject, Issuer: c.Issuer, Key: key, Sig: c.SigAlgorithm, Until: until, CA: c.IsCA})
	}
	return pv
}

func limits(r *model.Result) []string {
	var out []string
	langs := make([]string, 0, len(r.Stats.Uncovered))
	for l := range r.Stats.Uncovered {
		langs = append(langs, l)
	}
	sort.Strings(langs)
	for _, l := range langs {
		out = append(out, fmt.Sprintf("%s: %d source file(s) not analysed (no source tier in v0.1; dependencies only where a lockfile exists).", l, r.Stats.Uncovered[l]))
	}
	ast, lex := r.Stats.TierFiles["ast"], r.Stats.TierFiles["lexical"]
	if lex > 0 {
		out = append(out, fmt.Sprintf("%d of %d analysed files used the lexical tier (import-gated symbol matching, MEDIUM confidence).", lex, ast+lex))
	}
	reasons := make([]string, 0, len(r.Stats.Skipped))
	for k := range r.Stats.Skipped {
		reasons = append(reasons, k)
	}
	sort.Strings(reasons)
	for _, k := range reasons {
		out = append(out, fmt.Sprintf("%d file(s) skipped: %s.", r.Stats.Skipped[k], k))
	}
	out = append(out,
		"Native bindings: crypto implemented in C behind a wrapper (e.g. PyNaCl over libsodium) is seen only through the dependency database.",
		"Vendored or generated C/C++ outside the covered tiers, and anything shipped only as a binary or container image (see cbomkit-theia for images).",
		"Crypto handled by a TLS terminator, proxy, service mesh or cloud load balancer in front of this code.",
	)
	for _, p := range r.Probes {
		if p.Scope == "edge" || p.CDN != "" {
			out = append(out, "TLS probe of "+p.Target+" measured a CDN edge; the origin leg was not observed.")
		}
	}
	out = append(out, r.Notices...)
	return out
}

func facts(r *model.Result) []kv {
	var out []kv
	if r.Stats.FilesAnalysed > 0 || r.Stats.FilesSeen > 0 {
		out = append(out, kv{"Files analysed", fmt.Sprintf("%d of %d seen", r.Stats.FilesAnalysed, r.Stats.FilesSeen)})
	}
	langs := make([]string, 0, len(r.Stats.ByLanguage))
	for l := range r.Stats.ByLanguage {
		langs = append(langs, l)
	}
	sort.Strings(langs)
	var lp []string
	for _, l := range langs {
		lp = append(lp, fmt.Sprintf("%s %d", l, r.Stats.ByLanguage[l]))
	}
	if len(lp) > 0 {
		out = append(out, kv{"Languages", strings.Join(lp, ", ")})
	}
	if len(r.Dependencies) > 0 {
		out = append(out, kv{"Dependencies", strconv.Itoa(len(r.Dependencies))})
	}
	if len(r.Probes) > 0 {
		out = append(out, kv{"TLS endpoints probed", strconv.Itoa(len(r.Probes))})
	}
	if len(r.SSHProbes) > 0 {
		out = append(out, kv{"SSH endpoints probed", strconv.Itoa(len(r.SSHProbes))})
	}
	return out
}

var page = template.Must(template.New("report").Funcs(template.FuncMap{
	"join": strings.Join,
	"pen":  func(f float64) string { return strconv.FormatFloat(f, 'f', -1, 64) },
	"inc":  func(i int) int { return i + 1 },
}).Parse(pageTemplate))
