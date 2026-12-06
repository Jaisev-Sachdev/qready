// Package profile judges a scan against a named migration policy (US
// federal, NIST IR 8547, CNSA 2.0, EU, UK NCSC, Australia's ASD).
//
// A profile never changes the score. It re-dates the key-exchange and
// signature verdicts with the policy's deadlines, flags PQ and hybrid uses
// that fall short of what the policy specifies (parameter set, classical
// curve, non-NIST algorithm), and supplies the timeline the HTML report
// draws. The data is rules/profiles.yaml; every date cites its source.
package profile

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	"github.com/Jaisev-Sachdev/qready/internal/model"
	"github.com/Jaisev-Sachdev/qready/rules"
)

// Source is a document cited by profiles.
type Source struct {
	Title   string `yaml:"title" json:"title,omitempty"`
	URL     string `yaml:"url" json:"url,omitempty"`
	Primary bool   `yaml:"primary" json:"primary,omitempty"`
}

// Deadline is one side's due date under a profile.
type Deadline struct {
	Due     string   `yaml:"due" json:"due,omitempty"`
	Label   string   `yaml:"label" json:"label,omitempty"`
	Sources []string `yaml:"sources" json:"sources,omitempty"`
}

// Milestone is a dated step on a profile's timeline.
type Milestone struct {
	When    string   `yaml:"when" json:"when,omitempty"`
	Label   string   `yaml:"label" json:"label,omitempty"`
	Applies []string `yaml:"applies" json:"applies,omitempty"`
	Sources []string `yaml:"sources" json:"sources,omitempty"`
}

// Profile is one named policy.
type Profile struct {
	ID      string   `yaml:"id" json:"id,omitempty"`
	Title   string   `yaml:"title" json:"title,omitempty"`
	Summary string   `yaml:"summary" json:"summary,omitempty"`
	KEX     Deadline `yaml:"kex" json:"kex,omitempty"`
	SIG     Deadline `yaml:"sig" json:"sig,omitempty"`

	// Hybrid is "accepted" (hybrid key exchange counts as PQ) or
	// "advisory" (allowed, but each hybrid use gets an advisory).
	Hybrid   string `yaml:"hybrid" json:"hybrid,omitempty"`
	HybridNo string `yaml:"hybrid_note" json:"hybrid_note,omitempty"` // advisory wording for Hybrid: advisory

	KEMMin  int    `yaml:"kem_min" json:"kem_min,omitempty"`   // minimum ML-KEM parameter set (512/768/1024); 0 = any
	KEMNote string `yaml:"kem_note" json:"kem_note,omitempty"` // advisory wording below KEMMin; default "<name> specifies ML-KEM-<min>"
	// ClassicalCurves lists the classical halves a hybrid may use; empty =
	// any. A hybrid outside it gets a classical-curve advisory.
	ClassicalCurves []string `yaml:"classical_curves" json:"classical_curves,omitempty"`
	NISTOnly        bool     `yaml:"nist_only" json:"nist_only,omitempty"` // non-NIST KEMs (sntrup761) get an advisory

	SigFamilies []string `yaml:"sig_families" json:"sig_families,omitempty"`   // allowed PQ signature families; empty = any
	SigMinMLDSA int      `yaml:"sig_min_mldsa" json:"sig_min_mldsa,omitempty"` // minimum ML-DSA level (44/65/87); 0 = any
	SigNote     string   `yaml:"sig_note" json:"sig_note,omitempty"`           // advisory wording below SigMinMLDSA

	Milestones []Milestone `yaml:"milestones" json:"milestones,omitempty"`
}

type file struct {
	AsOf     string            `yaml:"as_of"`
	Sources  map[string]Source `yaml:"sources"`
	Profiles []Profile         `yaml:"profiles"`
}

// Set is the loaded profile data.
type Set struct {
	AsOf     string
	Sources  map[string]Source
	Profiles []Profile
	byID     map[string]*Profile
}

var (
	once   sync.Once
	def    *Set
	defErr error
)

// Default returns the embedded profiles. It panics if they do not load;
// tests guarantee they do.
func Default() *Set {
	once.Do(func() { def, defErr = Load() })
	if defErr != nil {
		panic(defErr)
	}
	return def
}

// Load parses and checks rules/profiles.yaml.
func Load() (*Set, error) {
	b, err := rules.FS.ReadFile("profiles.yaml")
	if err != nil {
		return nil, err
	}
	var f file
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("parse profiles.yaml: %w", err)
	}
	s := &Set{AsOf: f.AsOf, Sources: f.Sources, Profiles: f.Profiles, byID: map[string]*Profile{}}
	for i := range s.Profiles {
		p := &s.Profiles[i]
		if p.ID == "" || s.byID[p.ID] != nil {
			return nil, fmt.Errorf("profiles.yaml: missing or duplicate id %q", p.ID)
		}
		if p.Hybrid != "accepted" && p.Hybrid != "advisory" {
			return nil, fmt.Errorf("profiles.yaml: %s: hybrid must be accepted or advisory", p.ID)
		}
		refs := append(append([]string{}, p.KEX.Sources...), p.SIG.Sources...)
		for _, m := range p.Milestones {
			refs = append(refs, m.Sources...)
			for _, a := range m.Applies {
				if a != "kex" && a != "sig" {
					return nil, fmt.Errorf("profiles.yaml: %s: milestone %q applies to %q", p.ID, m.When, a)
				}
			}
		}
		for _, r := range refs {
			if _, ok := s.Sources[r]; !ok {
				return nil, fmt.Errorf("profiles.yaml: %s cites unknown source %q", p.ID, r)
			}
		}
		s.byID[p.ID] = p
	}
	return s, nil
}

// Get returns the profile with the given id, or nil.
func (s *Set) Get(id string) *Profile { return s.byID[id] }

// IDs lists the profile ids in file order.
func (s *Set) IDs() []string {
	out := make([]string, len(s.Profiles))
	for i, p := range s.Profiles {
		out[i] = p.ID
	}
	return out
}

// ---- evaluation ----

var (
	kemRe     = regexp.MustCompile(`(?i)(?:ml-?kem|kyber)[-_ ]?(512|768|1024)`)
	sntrupRe  = regexp.MustCompile(`(?i)sntrup\d+`)
	mldsaRe   = regexp.MustCompile(`(?i)ml-?dsa[-_ ]?(44|65|87)`)
	curveName = []struct {
		re   *regexp.Regexp
		name string
	}{
		{regexp.MustCompile(`(?i)x25519|curve25519`), "X25519"},
		{regexp.MustCompile(`(?i)x448`), "X448"},
		{regexp.MustCompile(`(?i)secp256r1|p-?256`), "P-256"},
		{regexp.MustCompile(`(?i)secp384r1|p-?384`), "P-384"},
		{regexp.MustCompile(`(?i)secp521r1|p-?521`), "P-521"},
	}
)

// desc names what a finding uses. Posture params describe the context
// ("go 1.25"), not the algorithm, so they are left out.
func desc(f model.Finding) string {
	if f.Tier == model.TierPosture {
		return f.Algorithm
	}
	return strings.TrimSpace(f.Algorithm + " " + f.Params)
}

// kemLevel returns the ML-KEM parameter set named by a finding (0 if not
// stated) and the non-NIST KEM it uses, if any.
func kemLevel(f model.Finding) (int, string) {
	d := desc(f)
	if m := kemRe.FindStringSubmatch(d); m != nil {
		n, _ := strconv.Atoi(m[1])
		return n, ""
	}
	if m := sntrupRe.FindString(d); m != "" {
		return 0, strings.ToLower(m)
	}
	return 0, ""
}

// classicalHalf names the classical component of a hybrid, "" if none is
// named.
func classicalHalf(f model.Finding) string {
	d := desc(f)
	for _, c := range curveName {
		if c.re.MatchString(d) {
			return c.name
		}
	}
	return ""
}

func sigFamily(f model.Finding) (string, int) {
	d := desc(f)
	if m := mldsaRe.FindStringSubmatch(d); m != nil {
		n, _ := strconv.Atoi(m[1])
		return "ML-DSA", n
	}
	up := strings.ToUpper(d)
	for _, fam := range []string{"ML-DSA", "SLH-DSA", "LMS", "XMSS", "FALCON", "FN-DSA"} {
		if strings.Contains(up, fam) {
			if fam == "FALCON" {
				fam = "FN-DSA"
			}
			return fam, 0
		}
	}
	return f.Algorithm, 0
}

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

func locOf(f model.Finding) string {
	if f.Loc.StartLine > 0 {
		return f.Loc.File + ":" + strconv.Itoa(f.Loc.StartLine)
	}
	return f.Loc.File
}

// shortTitle is the profile's name for messages ("CNSA 2.0").
func (p *Profile) shortTitle() string {
	if i := strings.Index(p.Title, " ("); i > 0 {
		return p.Title[:i]
	}
	return p.Title
}

func (p *Profile) kexAdvisories(f model.Finding) []model.ProfileAdvisory {
	var out []model.ProfileAdvisory
	add := func(kind, msg string) {
		out = append(out, model.ProfileAdvisory{Kind: kind, RuleID: f.RuleID, Location: locOf(f), Message: msg})
	}
	name := p.shortTitle()
	lvl, nonNIST := kemLevel(f)
	if nonNIST != "" && p.NISTOnly {
		add("non-nist", fmt.Sprintf("%s uses %s, which is not a NIST-standardised KEM; %s expects ML-KEM (FIPS 203)", desc(f), nonNIST, name))
	}
	if lvl > 0 && p.KEMMin > 0 && lvl < p.KEMMin {
		note := p.KEMNote
		if note == "" {
			note = fmt.Sprintf("%s specifies ML-KEM-%d", name, p.KEMMin)
		}
		add("parameter-set", fmt.Sprintf("%s uses ML-KEM-%d; %s", desc(f), lvl, note))
	}
	hybrid := f.Status == model.StatusHybrid
	half := classicalHalf(f)
	if half != "" {
		hybrid = true
	}
	if hybrid && half != "" && len(p.ClassicalCurves) > 0 && !contains(p.ClassicalCurves, half) {
		add("classical-curve", fmt.Sprintf("the classical half of %s is %s; %s lists %s", desc(f), half, name, strings.Join(p.ClassicalCurves, ", ")))
	}
	if hybrid && p.Hybrid == "advisory" {
		msg := p.HybridNo
		if msg == "" {
			msg = name + " permits hybrid key exchange but does not recommend it"
		}
		add("hybrid", desc(f)+": "+msg)
	}
	return out
}

func (p *Profile) sigAdvisories(f model.Finding) []model.ProfileAdvisory {
	var out []model.ProfileAdvisory
	name := p.shortTitle()
	fam, lvl := sigFamily(f)
	if len(p.SigFamilies) > 0 && !contains(p.SigFamilies, fam) {
		out = append(out, model.ProfileAdvisory{Kind: "family", RuleID: f.RuleID, Location: locOf(f),
			Message: fmt.Sprintf("%s is not in %s (allowed: %s)", fam, name, strings.Join(p.SigFamilies, ", "))})
	}
	if fam == "ML-DSA" && lvl > 0 && p.SigMinMLDSA > 0 && lvl < p.SigMinMLDSA {
		note := p.SigNote
		if note == "" {
			note = fmt.Sprintf("%s specifies ML-DSA-%d", name, p.SigMinMLDSA)
		}
		out = append(out, model.ProfileAdvisory{Kind: "parameter-set", RuleID: f.RuleID, Location: locOf(f),
			Message: fmt.Sprintf("%s uses ML-DSA-%d; %s", desc(f), lvl, note)})
	}
	return out
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

// Evaluate judges res (already scored) against p.
func (s *Set) Evaluate(p *Profile, res *model.Result) *model.ProfileResult {
	out := &model.ProfileResult{ID: p.ID, Title: p.Title, AsOf: s.AsOf}

	// Sources in order of first citation; milestones point into them.
	idx := map[string]int{}
	cite := func(keys []string) []int {
		var ns []int
		for _, k := range keys {
			n, ok := idx[k]
			if !ok {
				src := s.Sources[k]
				out.Sources = append(out.Sources, model.ProfileSource{Title: src.Title, URL: src.URL, Primary: src.Primary})
				n = len(out.Sources)
				idx[k] = n
			}
			ns = append(ns, n)
		}
		return ns
	}
	cite(p.KEX.Sources)
	cite(p.SIG.Sources)
	for _, m := range p.Milestones {
		out.Milestones = append(out.Milestones, model.ProfileMilestone{When: m.When, Label: m.Label, Applies: m.Applies, Sources: cite(m.Sources)})
	}

	var kexAdv, sigAdv []model.ProfileAdvisory
	seen := map[string]bool{}
	var kexPos, sigPos int
	for _, f := range considered(res.Findings) {
		if !f.IsPositive() || f.Overridden {
			continue
		}
		var adv []model.ProfileAdvisory
		if f.Role == model.RoleSIG {
			sigPos++
			adv = p.sigAdvisories(f)
		} else {
			kexPos++
			adv = p.kexAdvisories(f)
		}
		for _, a := range adv {
			k := a.Kind + "\x00" + a.RuleID + "\x00" + a.Location + "\x00" + a.Message
			if seen[k] {
				continue
			}
			seen[k] = true
			if f.Role == model.RoleSIG {
				sigAdv = append(sigAdv, a)
			} else {
				kexAdv = append(kexAdv, a)
			}
		}
	}
	sortAdv(kexAdv)
	sortAdv(sigAdv)
	out.Advisories = append(append(out.Advisories, kexAdv...), sigAdv...)

	out.KEX = p.side(res.Score.KEX, p.KEX, kexAdv, kexPos, "key exchange", map[string]bool{"at risk": true, "plan": true}, "protected")
	out.SIG = p.side(res.Score.SIG, p.SIG, sigAdv, sigPos, "signatures", map[string]bool{"migrate": true, "plan": true}, "PQ in use")
	return out
}

// kindRank orders advisories by weight: a wrong algorithm or parameter set
// matters more than the classical half or the use of a hybrid at all.
var kindRank = map[string]int{"non-nist": 0, "family": 0, "parameter-set": 1, "classical-curve": 2, "hybrid": 3}

func sortAdv(a []model.ProfileAdvisory) {
	sort.SliceStable(a, func(i, j int) bool {
		if a[i].Location != a[j].Location {
			return a[i].Location < a[j].Location
		}
		if kindRank[a[i].Kind] != kindRank[a[j].Kind] {
			return kindRank[a[i].Kind] < kindRank[a[j].Kind]
		}
		return a[i].Message < a[j].Message
	})
}

// side maps a score verdict onto the profile: classical exposure becomes
// "migrate" with the profile's due date; PQ use is "meets" unless an
// advisory applies, then "review".
func (p *Profile) side(v model.Verdict, d Deadline, adv []model.ProfileAdvisory, pos int, what string, classical map[string]bool, pqState string) model.ProfileVerdict {
	due := d.Label // the date itself is in Due, shown next to the state
	switch {
	case classical[v.State]:
		level := "warn"
		if v.Level == "bad" {
			level = "bad"
		}
		r := "classical " + what + " in production code (" + v.Reason + ")"
		if due != "" {
			r += "; " + due
		}
		return model.ProfileVerdict{State: "migrate", Due: d.Due, Reason: r, Level: level}
	case v.State == pqState && len(adv) > 0:
		short := map[string]bool{}
		for _, a := range adv {
			short[a.RuleID+"\x00"+a.Location] = true
		}
		r := fmt.Sprintf("%d of the PQ %s findings fall short of %s: %s", min(len(short), pos), what, p.shortTitle(), adv[0].Message)
		if len(adv) > 1 {
			r += fmt.Sprintf(" (and %d more)", len(adv)-1)
		}
		return model.ProfileVerdict{State: "review", Due: d.Due, Reason: r, Level: "warn"}
	case v.State == pqState:
		return model.ProfileVerdict{State: "meets", Due: d.Due, Reason: "PQ " + what + " in use as " + p.shortTitle() + " specifies (" + v.Reason + ")", Level: "good"}
	}
	r := "nothing to judge (" + v.Reason + ")"
	if v.Reason == "" {
		r = "nothing to judge"
	}
	return model.ProfileVerdict{State: "not observed", Due: d.Due, Reason: r, Level: "neutral"}
}
