package html

import (
	"strings"
	"testing"

	"github.com/Jaisev-Sachdev/qready/internal/model"
	"github.com/Jaisev-Sachdev/qready/internal/profile"
)

// With a profile, the report shows the profile's verdicts and advisories and
// draws the profile's own timeline with its sources as footnotes.
func TestProfileSection(t *testing.T) {
	r := fixtureResult()
	ps := profile.Default()
	r.Profile = ps.Evaluate(ps.Get("cnsa2"), r)
	out := render(t, r)
	for _, want := range []string{
		"Profile: CNSA 2.0 (NSA, national security systems)",
		"(cnsa2; score unchanged)",
		"migrate by 2031-12-31",
		"CNSA 2.0 algorithms required in all new NSS acquisitions",
		"CSI_CNSA_2.0_FAQ_.PDF",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report with --profile cnsa2 lacks %q", want)
		}
	}
	if strings.Contains(out, "NIST disallows RSA/ECDSA") {
		t.Error("profile timeline should replace the default one")
	}
	if !strings.Contains(out, `class="tl marked"`) {
		t.Error("the worst finding should mark a profile milestone")
	}
	if !strings.Contains(out, "Worst finding: recorded traffic is exposed today (") || !strings.Contains(out, "). Classical key exchange in production code (") {
		t.Error("the worst-finding note should carry the profile's key-exchange reason as its own sentence")
	}
}

// When the profile's key-exchange verdict is not "migrate", the timeline
// marks no key-exchange milestone and the note does not call an
// informational finding (QR509) exposed.
func TestProfileTimelineFollowsVerdict(t *testing.T) {
	r := fixtureResult()
	var keep []model.Finding
	for _, f := range r.Findings {
		if f.Exposure != model.ExposureHNDL {
			keep = append(keep, f)
		}
	}
	r.Findings = append(keep, model.Finding{RuleID: "QR509", Algorithm: "X25519MLKEM768", Role: model.RoleKEX,
		Exposure: model.ExposureHNDL, Status: model.StatusVulnerable, Loc: model.Location{File: "rs/Cargo.lock", StartLine: 210},
		Tier: model.TierPosture, Confidence: model.ConfMedium, Context: model.CtxProd})
	r.Score.KEX = model.Verdict{State: "protected", Reason: "ML-KEM in use", Level: "good"}
	ps := profile.Default()
	r.Profile = ps.Evaluate(ps.Get("cnsa2"), r)
	if r.Profile.KEX.State == "migrate" {
		t.Fatalf("profile key exchange = %q, want a non-classical state", r.Profile.KEX.State)
	}
	out := render(t, r)
	if strings.Contains(out, "your key exchange") || strings.Contains(out, "QR509 at") {
		t.Error("a non-classical key-exchange verdict still marked the timeline")
	}
}
