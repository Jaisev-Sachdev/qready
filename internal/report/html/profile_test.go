package html

import (
	"strings"
	"testing"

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
}
