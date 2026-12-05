// Package ruleset loads the embedded rule, algorithm and scoring data and
// applies rule metadata to findings.
package ruleset

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/Jaisev-Sachdev/qready/internal/model"
	"github.com/Jaisev-Sachdev/qready/rules"
	"gopkg.in/yaml.v3"
)

// Algorithm is one entry of algorithms.yaml.
type Algorithm struct {
	Name             string `yaml:"name"`
	Family           string `yaml:"family"`
	Primitive        string `yaml:"primitive"`
	Quantum          string `yaml:"quantum"`
	ClassicalLevel   int    `yaml:"classical_level"`
	NISTQuantumLevel int    `yaml:"nist_quantum_level"`
	Curve            string `yaml:"curve"`
}

// Scoring is scoring.yaml.
type Scoring struct {
	Version              string             `yaml:"version"`
	Classes              map[string]float64 `yaml:"classes"`
	SiteCap              float64            `yaml:"site_cap"`
	ConfidenceMultiplier map[string]float64 `yaml:"confidence_multiplier"`
	Credits              struct {
		PQKEX       float64 `yaml:"pq_kex"`
		PQSignature float64 `yaml:"pq_signature"`
	} `yaml:"credits"`
	KEXHybridAvailableFactor float64  `yaml:"kex_hybrid_available_factor"`
	LongLivedPathHints       []string `yaml:"longlived_path_hints"`
}

// Set is the loaded rule data.
type Set struct {
	AsOf       string
	References map[string]string
	Ordered    []model.Rule
	byID       map[string]*model.Rule
	Algorithms map[string]Algorithm
	AlgAsOf    string
	Scoring    Scoring
	longLived  *regexp.Regexp
}

var (
	once    sync.Once
	def     *Set
	loadErr error
)

// Default returns the embedded rule set. Embedded data is validated by
// tests, so a load failure is a build defect and panics.
func Default() *Set {
	once.Do(func() { def, loadErr = Load() })
	if loadErr != nil {
		panic(loadErr)
	}
	return def
}

// Load parses the embedded YAML files.
func Load() (*Set, error) {
	s := &Set{byID: map[string]*model.Rule{}, Algorithms: map[string]Algorithm{}}

	var rf struct {
		AsOf       string            `yaml:"as_of"`
		References map[string]string `yaml:"references"`
		Rules      []model.Rule      `yaml:"rules"`
	}
	if err := readYAML("rules.yaml", &rf); err != nil {
		return nil, err
	}
	s.AsOf, s.References = rf.AsOf, rf.References
	for i := range rf.Rules {
		r := rf.Rules[i]
		if r.ID == "" {
			return nil, fmt.Errorf("rules.yaml: rule %d has no id", i)
		}
		if _, dup := s.byID[r.ID]; dup {
			return nil, fmt.Errorf("rules.yaml: duplicate rule %s", r.ID)
		}
		for j, ref := range r.References {
			if txt, ok := rf.References[ref]; ok {
				r.References[j] = txt
			}
		}
		s.Ordered = append(s.Ordered, r)
	}
	sort.Slice(s.Ordered, func(i, j int) bool { return s.Ordered[i].ID < s.Ordered[j].ID })
	for i := range s.Ordered {
		s.byID[s.Ordered[i].ID] = &s.Ordered[i]
	}

	var af struct {
		AsOf       string      `yaml:"as_of"`
		Algorithms []Algorithm `yaml:"algorithms"`
	}
	if err := readYAML("algorithms.yaml", &af); err != nil {
		return nil, err
	}
	s.AlgAsOf = af.AsOf
	for _, a := range af.Algorithms {
		s.Algorithms[a.Name] = a
	}

	if err := readYAML("scoring.yaml", &s.Scoring); err != nil {
		return nil, err
	}
	if len(s.Scoring.LongLivedPathHints) > 0 {
		parts := make([]string, len(s.Scoring.LongLivedPathHints))
		for i, h := range s.Scoring.LongLivedPathHints {
			parts[i] = regexp.QuoteMeta(strings.ToLower(h))
		}
		// match whole path segments or segment prefixes split on _ - .
		s.longLived = regexp.MustCompile(`(^|[/_.\-])(` + strings.Join(parts, "|") + `)([/_.\-]|$)`)
	}
	return s, nil
}

func readYAML(name string, v any) error {
	b, err := rules.FS.ReadFile(name)
	if err != nil {
		return fmt.Errorf("read %s: %w", name, err)
	}
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("parse %s: %w", name, err)
	}
	return nil
}

// Rule returns the rule with the given id, or nil.
func (s *Set) Rule(id string) *model.Rule { return s.byID[id] }

// LangKey maps a detector language to the key used in *_by_language maps.
func LangKey(lang string) string {
	switch lang {
	case "typescript", "javascript":
		return "javascript"
	case "c", "cpp":
		return "c"
	}
	return lang
}

// IsLongLivedPath reports whether a path looks like release, firmware,
// update or certificate signing code.
func (s *Set) IsLongLivedPath(p string) bool {
	if s.longLived == nil {
		return false
	}
	return s.longLived.MatchString(strings.ToLower(p))
}

// exposureFor returns the rule's exposure, adjusted when the detector gave
// the finding a different role than the rule's: a pre-standard Dilithium
// signature (QR303, a KEX/HNDL rule) is a forgery risk, never key exchange.
func exposureFor(r *model.Rule, role model.Role) model.Exposure {
	if role == r.Role || r.Exposure == model.ExposureNone {
		return r.Exposure
	}
	switch role {
	case model.RoleSIG:
		return model.ExposureForgery
	case model.RoleKEX, model.RoleENC:
		return model.ExposureHNDL
	}
	return r.Exposure
}

// Apply fills rule-derived fields the detector left empty.
func (s *Set) Apply(f *model.Finding) error {
	r := s.byID[f.RuleID]
	if r == nil {
		return fmt.Errorf("unknown rule %q", f.RuleID)
	}
	if f.Title == "" {
		f.Title = r.Title
	}
	if f.Role == "" {
		f.Role = r.Role
	}
	if f.Exposure == "" {
		f.Exposure = exposureFor(r, f.Role)
	}
	if f.Status == "" {
		f.Status = r.Status
	}
	if f.Class == "" {
		f.Class = r.Class
		// QR201: signatures on release/firmware/update/cert paths are long-lived.
		if f.Class == model.ClassSIGShortLived && f.RuleID == "QR201" && s.IsLongLivedPath(f.Loc.File) {
			f.Class = model.ClassSIGLongLived
		}
	}
	lk := LangKey(f.Language)
	if f.Fix.Availability == "" {
		f.Fix.Availability = r.Availability
		if a, ok := r.AvailabilityByLanguage[lk]; ok {
			f.Fix.Availability = a
		}
	}
	if f.Fix.Target == "" {
		f.Fix.Target = r.Fix
		if t, ok := r.FixByLanguage[lk]; ok {
			f.Fix.Target = t
		}
	}
	if f.Message == "" {
		f.Message = r.Title
	}
	if f.Confidence == "" {
		f.Confidence = model.ConfMedium
	}
	return nil
}
