package posture

import (
	"fmt"
	"sort"

	"github.com/Jaisev-Sachdev/qready/internal/deps"
	"github.com/Jaisev-Sachdev/qready/internal/model"
)

// rustls release facts (https://github.com/rustls/rustls/releases, checked
// 2026-12-04): 0.23.22 supports X25519MLKEM768 by default with the
// aws-lc-rs provider at low priority; 0.23.27 adds prefer-post-quantum to
// the default features, making it the most preferred group.
// 0.23.46 fixes GHSA-w44r-93j7-qv28: before it, an unauthenticated
// ServerHello can push a client's later handshakes to that server name down
// to a classical X25519 key share.
const (
	rustlsPQSupported = "0.23.22"
	rustlsPQPreferred = "0.23.27"
	rustlsPQNoDowngrd = "0.23.46"
)

// Rust reports QR506 for each Cargo.lock that resolves rustls >= 0.23.22
// together with aws-lc-rs (the provider that implements ML-KEM; the ring
// provider has none). Feature selection is not visible in Cargo.lock, so
// confidence is MEDIUM. A rustls below 0.23.46 also gets QR509 (the
// GHSA-w44r-93j7-qv28 downgrade).
func Rust(all []model.Dependency) []model.Finding {
	type lock struct {
		rustls []model.Dependency
		awsLC  bool
	}
	locks := map[string]*lock{}
	for _, d := range all {
		if d.Ecosystem != deps.EcoCargo {
			continue
		}
		l := locks[d.Manifest]
		if l == nil {
			l = &lock{}
			locks[d.Manifest] = l
		}
		switch d.Name {
		case "rustls":
			l.rustls = append(l.rustls, d)
		case "aws-lc-rs":
			l.awsLC = true
		}
	}
	names := make([]string, 0, len(locks))
	for k := range locks {
		names = append(names, k)
	}
	sort.Strings(names)

	var out []model.Finding
	for _, m := range names {
		l := locks[m]
		if !l.awsLC || len(l.rustls) == 0 {
			continue
		}
		best := l.rustls[0]
		for _, d := range l.rustls[1:] {
			if deps.CompareFor(deps.EcoCargo, d.Version, best.Version) > 0 {
				best = d
			}
		}
		if deps.CompareFor(deps.EcoCargo, best.Version, rustlsPQSupported) < 0 {
			continue
		}
		msg := fmt.Sprintf("Cargo.lock resolves rustls %s with aws-lc-rs: X25519MLKEM768 is the preferred key exchange by default (rustls >= %s)",
			best.Version, rustlsPQPreferred)
		if deps.CompareFor(deps.EcoCargo, best.Version, rustlsPQPreferred) < 0 {
			msg = fmt.Sprintf("Cargo.lock resolves rustls %s with aws-lc-rs: X25519MLKEM768 is supported by default but at low priority; >= %s prefers it",
				best.Version, rustlsPQPreferred)
		}
		loc := model.Location{File: best.Manifest, StartLine: best.Line, StartCol: 1, EndLine: best.Line}
		out = append(out, model.Finding{
			RuleID: "QR506", Algorithm: "X25519MLKEM768", Params: "rustls " + best.Version,
			Symbol: "cargo:rustls", Message: msg, Status: model.StatusHybrid,
			Tier: model.TierPosture, Confidence: model.ConfMedium, Language: "rust", Loc: loc,
		})
		if deps.CompareFor(deps.EcoCargo, best.Version, rustlsPQNoDowngrd) < 0 {
			out = append(out, model.Finding{
				RuleID: "QR509", Algorithm: "X25519MLKEM768", Params: "rustls " + best.Version,
				Symbol: "cargo:rustls", Tier: model.TierPosture, Confidence: model.ConfMedium, Language: "rust", Loc: loc,
				Message: fmt.Sprintf("Cargo.lock resolves rustls %s: as a TLS client it can be pushed to a classical X25519-only key share by an unauthenticated ServerHello (GHSA-w44r-93j7-qv28); %s fixes it",
					best.Version, rustlsPQNoDowngrd),
			})
		}
	}
	return out
}
