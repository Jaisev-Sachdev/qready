// Package score implements scoring v1 (spec §7):
//
//	per-class penalty = w × min(1 + log2(n_distinct_sites), cap) × confidence multiplier
//	score = clamp(100 − Σ penalties + credits, 0, 100)
//
// Only prod-context, visible, non-suppressed findings count, and only
// findings a team can act on (fix availability now / library-upgrade).
// The verdict text, not the number, is the primary output.
package score

import (
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/Jaisev-Sachdev/qready/internal/model"
	"github.com/Jaisev-Sachdev/qready/internal/ruleset"
)

func considered(fs []model.Finding) []model.Finding {
	var out []model.Finding
	for _, f := range fs {
		if f.Suppressed || f.Hidden || f.Context != model.CtxProd {
			continue
		}
		out = append(out, f)
	}
	return out
}

type site struct {
	file string
	line int
}

// Compute scores a result.
func Compute(all []model.Finding, stats model.Stats, probes []model.ProbeResult, rs *ruleset.Set) model.ScoreResult {
	fs := considered(all)
	sc := rs.Scoring
	out := model.ScoreResult{Version: sc.Version, Penalties: []model.PenaltyLine{}, Credits: []model.CreditLine{}}

	// ---- penalties ----
	type acc struct {
		sites map[site]bool
		mult  float64
		n     int
	}
	classes := map[string]*acc{}
	for _, f := range fs {
		if !f.Penalisable() {
			continue
		}
		w, ok := sc.Classes[f.Class]
		if !ok || w == 0 {
			continue
		}
		a := classes[f.Class]
		if a == nil {
			a = &acc{sites: map[site]bool{}}
			classes[f.Class] = a
		}
		lines := f.Lines
		if len(lines) == 0 {
			lines = []int{f.Loc.StartLine}
		}
		m := sc.ConfidenceMultiplier[string(f.Confidence)]
		if m == 0 {
			m = f.Confidence.Multiplier()
		}
		for _, l := range lines {
			s := site{f.Loc.File, l}
			if !a.sites[s] {
				a.sites[s] = true
				a.mult += m
				a.n++
			}
		}
	}
	var kexPos, sigPos []model.Finding
	var inCodeKEX *model.Finding
	for i, f := range fs {
		if !f.IsPositive() || f.Overridden {
			continue
		}
		switch f.Role {
		case model.RoleSIG:
			sigPos = append(sigPos, f)
		default:
			kexPos = append(kexPos, f)
			if inCodeKEX == nil && (f.Tier == model.TierAST || f.Tier == model.TierLexical) {
				inCodeKEX = &fs[i]
			}
		}
	}

	total := 0.0
	names := make([]string, 0, len(classes))
	for c := range classes {
		names = append(names, c)
	}
	sort.Strings(names)
	for _, c := range names {
		a := classes[c]
		w := sc.Classes[c]
		mult := a.mult / float64(a.n)
		factor := math.Min(1+math.Log2(float64(a.n)), sc.SiteCap)
		raw := w * factor * mult
		note := ""
		if c == model.ClassKEXClassical && inCodeKEX != nil && sc.KEXHybridAvailableFactor > 0 && sc.KEXHybridAvailableFactor < 1 {
			raw *= sc.KEXHybridAvailableFactor
			note = fmt.Sprintf("×%g: the code already ships hybrid/PQ key exchange (%s); classical sites count as fallback or not-yet-default", sc.KEXHybridAvailableFactor, loc(*inCodeKEX))
		}
		p := round1(raw)
		total += p
		out.Penalties = append(out.Penalties, model.PenaltyLine{Class: c, Weight: w, Sites: a.n, Multiplier: round2(mult), Penalty: p, Note: note})
	}

	// ---- credits ----
	credit := 0.0
	if len(kexPos) > 0 && sc.Credits.PQKEX > 0 {
		credit += sc.Credits.PQKEX
		out.Credits = append(out.Credits, model.CreditLine{Reason: "hybrid/PQ key exchange: " + describePositive(kexPos[0]), Points: sc.Credits.PQKEX})
	}
	if len(sigPos) > 0 && sc.Credits.PQSignature > 0 {
		credit += sc.Credits.PQSignature
		out.Credits = append(out.Credits, model.CreditLine{Reason: "PQ signatures in use: " + describePositive(sigPos[0]), Points: sc.Credits.PQSignature})
	}
	s := 100 - total + credit
	out.Score = int(math.Round(math.Max(0, math.Min(100, s))))

	out.KEX = kexVerdict(fs, kexPos)
	out.SIG = sigVerdict(fs, sigPos)
	out.Visibility = visibility(stats, probes, sshEndpoints(fs))
	out.Headline = headline(out)
	return out
}

func round1(x float64) float64 { return math.Round(x*10) / 10 }
func round2(x float64) float64 { return math.Round(x*100) / 100 }

func loc(f model.Finding) string {
	if f.Loc.StartLine > 0 {
		return fmt.Sprintf("%s:%d", f.Loc.File, f.Loc.StartLine)
	}
	return f.Loc.File
}

func describePositive(f model.Finding) string {
	switch f.RuleID {
	case "QR500":
		return "Go default hybrid ML-KEM (" + f.Params + ")"
	case "QR502":
		return "OpenSSL >= 3.5 default (" + f.Loc.File + ")"
	case "QR504":
		return "OpenSSH PQ default (" + f.Loc.File + ")"
	case "QR506":
		return "rustls + aws-lc-rs default"
	case "QR507":
		return f.Params + " default (" + f.Loc.File + ")"
	case "QR603":
		return "SSH endpoint offers " + f.Algorithm + " (" + strings.TrimPrefix(f.Loc.File, "ssh://") + ")"
	case "QR602":
		return "endpoint negotiates " + f.Algorithm + " (" + strings.TrimPrefix(f.Loc.File, "tls://") + ")"
	}
	name := f.Algorithm
	// Params that already name the algorithm (a group list such as
	// "X25519MLKEM768:X25519") add nothing to the headline.
	if f.Params != "" && !strings.Contains(name, f.Params) && !strings.Contains(f.Params, name) {
		name += " " + f.Params
	}
	return name + " at " + loc(f)
}

func isKEXSide(f model.Finding) bool {
	return f.Exposure == model.ExposureHNDL || f.Role == model.RoleKEX || f.Role == model.RoleENC
}

const kexNotObserved = "no key exchange or TLS use seen"

// kexVerdict adds, when nothing stronger shows PQ, the post-quantum
// libraries found in lockfiles (QR403). They earn no credit (spec §7 credits
// PQ in code or on an endpoint), but a repo whose source qready cannot read
// (libsignal's Rust) must not be headlined as plainly classical.
func kexVerdict(fs []model.Finding, pos []model.Finding) model.Verdict {
	v := kexVerdictCore(fs, pos)
	if len(pos) == 0 {
		if libs := pqDepLibs(fs); libs != "" {
			v.Reason += "; PQ libraries in dependencies, use not verified in code: " + libs
		}
	}
	return v
}

func pqDepLibs(fs []model.Finding) string {
	seen := map[string]bool{}
	var names []string
	for _, f := range fs {
		if f.RuleID != "QR403" {
			continue
		}
		name := f.Algorithm
		if _, n, ok := strings.Cut(f.Symbol, ":"); ok && n != "" {
			name = n
		}
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	sort.Strings(names)
	if len(names) > 3 {
		return strings.Join(names[:3], ", ") + fmt.Sprintf(" and %d more", len(names)-3)
	}
	return strings.Join(names, ", ")
}

func kexVerdictCore(fs []model.Finding, pos []model.Finding) model.Verdict {
	var bad, plan []model.Finding
	var overridden *model.Finding
	for i, f := range fs {
		if f.RuleID == "QR500" && f.Overridden {
			overridden = &fs[i]
		}
		if !isKEXSide(f) || (f.Status != model.StatusVulnerable && f.Status != model.StatusPrestandard) {
			continue
		}
		if f.Penalisable() {
			bad = append(bad, f)
		} else {
			plan = append(plan, f)
		}
	}
	switch {
	case len(bad) > 0:
		reason := ""
		var probeBad *model.Finding
		for i, f := range bad {
			if f.Tier == model.TierProbe {
				probeBad = &bad[i]
			}
		}
		switch {
		case overridden != nil:
			reason = "hybrid default overridden"
			for _, f := range bad {
				if f.RuleID == "QR301" || f.RuleID == "QR302" || f.RuleID == "QR304" {
					reason += " (" + loc(f) + ")"
					break
				}
			}
		case probeBad != nil:
			reason = "endpoint " + strings.TrimPrefix(probeBad.Loc.File, "tls://") + " does not negotiate hybrid ML-KEM"
			if h, ok := strings.CutPrefix(probeBad.Loc.File, "ssh://"); ok {
				reason = "SSH endpoint " + h + " offers no post-quantum key exchange"
			}
		default:
			reason = fmt.Sprintf("%d classical key-exchange %s with a fix available", len(bad), plural(len(bad), "site", "sites"))
		}
		if len(pos) > 0 {
			reason += "; partial PQ: " + describePositive(pos[0])
		}
		return model.Verdict{State: "at risk", Reason: reason, Level: "bad"}
	case len(pos) > 0:
		r := describePositive(pos[0])
		if len(plan) > 0 {
			r += fmt.Sprintf("; %d informational classical %s", len(plan), plural(len(plan), "item", "items"))
		}
		return model.Verdict{State: "protected", Reason: r, Level: "good"}
	case len(plan) > 0:
		return model.Verdict{State: "plan", Reason: fmt.Sprintf("%d classical key-exchange %s, none scored as fixable today (e.g. %s)", len(plan), plural(len(plan), "item", "items"), loc(plan[0])), Level: "warn"}
	}
	return model.Verdict{State: "not observed", Reason: kexNotObserved, Level: "neutral"}
}

func sigVerdict(fs []model.Finding, pos []model.Finding) model.Verdict {
	var fixable, noneYet []model.Finding
	long := 0
	for _, f := range fs {
		if f.Exposure != model.ExposureForgery || f.Status != model.StatusVulnerable || f.RuleID == "QR110" {
			continue
		}
		if f.Class == model.ClassSIGLongLived {
			long++
		}
		if f.Fix.Availability == model.AvailNoneYet {
			noneYet = append(noneYet, f)
		} else {
			fixable = append(fixable, f)
		}
	}
	n := len(fixable) + len(noneYet)
	switch {
	case n == 0 && len(pos) > 0:
		return model.Verdict{State: "PQ in use", Reason: describePositive(pos[0]), Level: "good"}
	case n == 0:
		return model.Verdict{State: "not observed", Reason: "no public-key signatures seen", Level: "neutral"}
	}
	parts := []string{fmt.Sprintf("%d classical signing %s", n, plural(n, "path", "paths"))}
	if long > 0 {
		parts = append(parts, fmt.Sprintf("%d long-lived", long))
	}
	level := "warn"
	if long > 0 {
		level = "bad"
	}
	state := "plan"
	switch {
	case len(fixable) > 0 && len(noneYet) > 0:
		parts = append(parts, fmt.Sprintf("ML-DSA path for %d, no PQ path in the ecosystem yet for %d", len(fixable), len(noneYet)))
		state = "migrate"
	case len(fixable) > 0:
		parts = append(parts, "ML-DSA available")
		state = "migrate"
	default:
		parts = append(parts, "no PQ path available in the ecosystem yet")
	}
	if len(pos) > 0 {
		parts = append(parts, "PQ signatures also in use")
	}
	return model.Verdict{State: state, Reason: strings.Join(parts, ", "), Level: level}
}

// sshEndpoints counts the SSH endpoints probed: each successful probe
// yields one QR603 or QR312 finding at ssh://host:port.
func sshEndpoints(fs []model.Finding) int {
	seen := map[string]bool{}
	for _, f := range fs {
		if f.Tier == model.TierProbe && strings.HasPrefix(f.Loc.File, "ssh://") {
			seen[f.Loc.File] = true
		}
	}
	return len(seen)
}

func visibility(st model.Stats, probes []model.ProbeResult, ssh int) model.Verdict {
	ast, lex := st.TierFiles["ast"], st.TierFiles["lexical"]
	unc := 0
	var uncLangs []string
	for l, n := range st.Uncovered {
		unc += n
		uncLangs = append(uncLangs, fmt.Sprintf("%s %d", l, n))
	}
	sort.Strings(uncLangs)
	total := ast + lex + unc
	var parts []string
	if total == 0 {
		parts = append(parts, "no source files in covered languages")
	} else {
		parts = append(parts, fmt.Sprintf("AST %d%%", pct(ast, total)))
		if lex > 0 {
			parts = append(parts, fmt.Sprintf("lexical %d%%", pct(lex, total)))
		}
		if unc > 0 {
			parts = append(parts, "not covered: "+strings.Join(uncLangs, ", ")+" (deps only)")
		}
	}
	if len(probes) > 0 {
		parts = append(parts, fmt.Sprintf("TLS probed (%d)", len(probes)))
	}
	if ssh > 0 {
		parts = append(parts, fmt.Sprintf("SSH probed (%d)", ssh))
	}
	state, level := "full", "good"
	switch {
	case total == 0 && len(probes) == 0 && ssh == 0:
		state, level = "none", "neutral"
	case total > 0 && pct(ast, total) >= 90:
	case total > 0 && pct(ast+lex, total) >= 50:
		state, level = "partial", "warn"
	case total > 0:
		state, level = "limited", "bad"
	}
	return model.Verdict{State: state, Reason: strings.Join(parts, " · "), Level: level}
}

func pct(a, b int) int {
	if b == 0 {
		return 0
	}
	return int(math.Round(100 * float64(a) / float64(b)))
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func headline(s model.ScoreResult) string {
	var kex string
	switch s.KEX.State {
	case "protected":
		kex = "protected (" + s.KEX.Reason + ")"
	case "at risk":
		kex = "at risk: " + s.KEX.Reason
	case "plan":
		kex = "classical, no actionable fix flagged (" + s.KEX.Reason + ")"
	default:
		kex = "no key exchange observed"
		if extra := strings.TrimPrefix(s.KEX.Reason, kexNotObserved+"; "); extra != s.KEX.Reason {
			kex += " (" + extra + ")"
		}
	}
	var sig string
	switch s.SIG.State {
	case "PQ in use":
		sig = "post-quantum in use"
	case "not observed":
		sig = "none observed"
	default:
		sig = s.SIG.Reason
	}
	return "Recorded traffic: " + kex + ". Signatures: " + sig + "."
}
