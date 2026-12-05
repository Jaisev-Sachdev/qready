// Package lexical is the lexical detection tier (tier: lexical, confidence
// MEDIUM) for C/C++ and JS/TS, plus a smaller fallback rule set for Python
// and Java used when the tree-sitter AST tier is not compiled in.
//
// Rules are data (rules/lexical.yaml): groups of API-shaped regular
// expressions gated on an #include / import / require in the same file.
// Matching runs on comment-stripped source (see Strip), a match that starts
// inside a string literal is ignored, and a PQ guard stops code that names
// ML-KEM / ML-DSA / SLH-DSA / Kyber / Dilithium from producing a classical
// finding.
package lexical

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/Jaisev-Sachdev/qready/internal/detect"
	"github.com/Jaisev-Sachdev/qready/internal/model"
	"github.com/Jaisev-Sachdev/qready/rules"
	"gopkg.in/yaml.v3"
)

// Languages lists every language the lexical rule file may target.
var Languages = []string{"c", "cpp", "javascript", "typescript", "python", "java"}

// ---- rule file schema ----

type mapYAML struct {
	Match  string `yaml:"match"`
	Rule   string `yaml:"rule"`
	Alg    string `yaml:"alg"`
	Params string `yaml:"params"`
	Status string `yaml:"status"`
	Role   string `yaml:"role"`
}

type patternYAML struct {
	Re      string    `yaml:"re"`
	Rule    string    `yaml:"rule"`
	Alg     string    `yaml:"alg"`
	Params  string    `yaml:"params"`
	Symbol  string    `yaml:"symbol"`
	Status  string    `yaml:"status"`
	Role    string    `yaml:"role"`
	Capture int       `yaml:"capture"`
	Each    string    `yaml:"each"`
	Require string    `yaml:"require"`
	Map     []mapYAML `yaml:"map"`
}

type groupYAML struct {
	Name     string        `yaml:"name"`
	Langs    []string      `yaml:"langs"`
	Gate     []string      `yaml:"gate"`
	Patterns []patternYAML `yaml:"patterns"`
	// InString lets gates and patterns match inside string literals. Only for
	// names that are unambiguous on their own (e.g. SSH KEX identifiers).
	InString bool `yaml:"in_string"`
}

type fileYAML struct {
	AsOf   string      `yaml:"as_of"`
	Groups []groupYAML `yaml:"groups"`
}

// ---- compiled form ----

type outcome struct {
	rule, alg, params, status, role string
}

type mapEntry struct {
	re *regexp.Regexp
	outcome
}

type pattern struct {
	re      *regexp.Regexp
	each    *regexp.Regexp
	require *regexp.Regexp
	capture int
	symbol  string
	outcome
	mp []mapEntry
}

type group struct {
	name     string
	langs    map[string]bool
	gates    []*regexp.Regexp
	patterns []pattern
	inString bool
}

var (
	loadOnce  sync.Once
	allGroups []*group
	asOf      string
	loadErr   error
)

// macros keep quote classes readable in YAML.
var macros = strings.NewReplacer(
	"{Q}", "['\"`]", // any quote character
	"{NQ}", "[^'\"`]", // any non-quote character
)

func compile(where, re string) (*regexp.Regexp, error) {
	r, err := regexp.Compile(macros.Replace(re))
	if err != nil {
		return nil, fmt.Errorf("lexical.yaml %s: %w", where, err)
	}
	return r, nil
}

// load parses and compiles rules/lexical.yaml.
func load() ([]*group, string, error) {
	b, err := rules.FS.ReadFile("lexical.yaml")
	if err != nil {
		return nil, "", fmt.Errorf("read lexical.yaml: %w", err)
	}
	var f fileYAML
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, "", fmt.Errorf("parse lexical.yaml: %w", err)
	}
	valid := map[string]bool{}
	for _, l := range Languages {
		valid[l] = true
	}
	var out []*group
	for gi, gy := range f.Groups {
		g := &group{name: gy.Name, langs: map[string]bool{}, inString: gy.InString}
		if g.name == "" {
			g.name = "#" + strconv.Itoa(gi)
		}
		for _, l := range gy.Langs {
			if !valid[l] {
				return nil, "", fmt.Errorf("lexical.yaml group %s: unknown language %q", g.name, l)
			}
			g.langs[l] = true
		}
		if len(gy.Gate) == 0 {
			return nil, "", fmt.Errorf("lexical.yaml group %s: no gate", g.name)
		}
		for i, gs := range gy.Gate {
			r, err := compile(fmt.Sprintf("group %s gate %d", g.name, i), gs)
			if err != nil {
				return nil, "", err
			}
			g.gates = append(g.gates, r)
		}
		for pi, py := range gy.Patterns {
			where := fmt.Sprintf("group %s pattern %d", g.name, pi)
			p := pattern{
				symbol:  py.Symbol,
				capture: py.Capture,
				outcome: outcome{rule: py.Rule, alg: py.Alg, params: py.Params, status: py.Status, role: py.Role},
			}
			if p.re, err = compile(where, py.Re); err != nil {
				return nil, "", err
			}
			if py.Each != "" {
				if p.each, err = compile(where+" each", py.Each); err != nil {
					return nil, "", err
				}
			}
			if py.Require != "" {
				if p.require, err = compile(where+" require", py.Require); err != nil {
					return nil, "", err
				}
			}
			for mi, my := range py.Map {
				r, err := compile(fmt.Sprintf("%s map %d", where, mi), my.Match)
				if err != nil {
					return nil, "", err
				}
				p.mp = append(p.mp, mapEntry{re: r, outcome: outcome{rule: my.Rule, alg: my.Alg, params: my.Params, status: my.Status, role: my.Role}})
			}
			if len(p.mp) > 0 && p.capture == 0 {
				p.capture = 1
			}
			if len(p.mp) == 0 && (p.rule == "" || p.alg == "") {
				return nil, "", fmt.Errorf("lexical.yaml %s: rule and alg are required without a map", where)
			}
			if p.capture > p.re.NumSubexp() {
				return nil, "", fmt.Errorf("lexical.yaml %s: capture %d but regex has %d groups", where, p.capture, p.re.NumSubexp())
			}
			g.patterns = append(g.patterns, p)
		}
		out = append(out, g)
	}
	return out, f.AsOf, nil
}

func groups() ([]*group, error) {
	loadOnce.Do(func() { allGroups, asOf, loadErr = load() })
	return allGroups, loadErr
}

// AsOf returns the as_of date of the lexical rule file.
func AsOf() string {
	_, _ = groups()
	return asOf
}

// Detector implements detect.Detector for the lexical tier.
type Detector struct {
	langs  map[string]bool
	groups []*group
}

// New returns a detector for the given languages (c, cpp, javascript,
// typescript, python, java). The rule file is embedded and validated by
// tests, so a load failure is a build defect and panics.
func New(langs ...string) *Detector {
	gs, err := groups()
	if err != nil {
		panic(err)
	}
	d := &Detector{langs: map[string]bool{}}
	for _, l := range langs {
		d.langs[l] = true
	}
	for _, g := range gs {
		for l := range g.langs {
			if d.langs[l] {
				d.groups = append(d.groups, g)
				break
			}
		}
	}
	return d
}

// Handles reports whether the detector was built for lang.
func (d *Detector) Handles(lang string) bool { return d.langs[lang] }

// pqGuard matches names of post-quantum algorithms; code naming them never
// yields a classical finding.
var pqGuard = regexp.MustCompile(`(?i)ml[-_]?kem|ml[-_]?dsa|slh[-_]?dsa|kyber|dilithium|sphincs`)

// positive rules are exempt from the PQ guard.
var positive = map[string]bool{"QR600": true, "QR601": true, "QR303": true}

var identChain = regexp.MustCompile(`[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*`)
var templateRef = regexp.MustCompile(`\{(cap|m[1-9]|[1-9])\}`)

// Detect analyses one file.
func (d *Detector) Detect(in detect.Input) (detect.Output, error) {
	var out detect.Output
	if !d.langs[in.Lang] || len(in.Src) == 0 {
		return out, nil
	}
	code, inStr := Strip(in.Src, in.Lang)
	imports := map[string]bool{}
	seen := map[string]bool{}

	for _, g := range d.groups {
		if !g.langs[in.Lang] {
			continue
		}
		gated := false
		for _, gr := range g.gates {
			for _, m := range gr.FindAllSubmatchIndex(code, -1) {
				if inStr[m[0]] && !g.inString {
					continue
				}
				gated = true
				imports[importName(code, m)] = true
			}
			// Includes reached through project headers open the gate too.
			for _, m := range gr.FindAllSubmatchIndex(in.Inherited, -1) {
				gated = true
				imports[importName(in.Inherited, m)] = true
			}
		}
		if !gated {
			continue
		}
		for pi := range g.patterns {
			p := &g.patterns[pi]
			if p.require != nil && !p.require.Match(code) {
				continue
			}
			for _, m := range p.re.FindAllSubmatchIndex(code, -1) {
				if inStr[m[0]] && !g.inString {
					continue
				}
				d.emitMatch(in, code, p, m, seen, &out)
			}
		}
	}

	for k := range imports {
		if k != "" {
			out.Facts.Imports = append(out.Facts.Imports, k)
		}
	}
	sort.Strings(out.Facts.Imports)
	sort.SliceStable(out.Findings, func(i, j int) bool {
		a, b := out.Findings[i], out.Findings[j]
		if a.Loc.StartLine != b.Loc.StartLine {
			return a.Loc.StartLine < b.Loc.StartLine
		}
		if a.Loc.StartCol != b.Loc.StartCol {
			return a.Loc.StartCol < b.Loc.StartCol
		}
		return a.RuleID < b.RuleID
	})
	return out, nil
}

// importName returns the first non-empty capture of a gate match, or the
// trimmed match text.
func importName(code []byte, m []int) string {
	for k := 2; k+1 < len(m); k += 2 {
		if m[k] >= 0 && m[k+1] > m[k] {
			return string(code[m[k]:m[k+1]])
		}
	}
	return strings.TrimSpace(string(code[m[0]:m[1]]))
}

func (d *Detector) emitMatch(in detect.Input, code []byte, p *pattern, m []int, seen map[string]bool, out *detect.Output) {
	subs := make([]string, len(m)/2)
	for k := range subs {
		if m[2*k] >= 0 {
			subs[k] = string(code[m[2*k]:m[2*k+1]])
		}
	}
	matchText := subs[0]

	if len(p.mp) == 0 {
		if !positive[p.rule] && (pqGuard.MatchString(matchText) || pqGuard.MatchString(lineAt(code, m[0]))) {
			return
		}
		d.add(in, p, p.outcome, subs, "", nil, m[0], seen, out)
		return
	}

	capText, capOff := subs[p.capture], m[2*p.capture]
	if capOff < 0 {
		capText, capOff = "", m[0]
	}
	if p.each != nil {
		for _, sm := range p.each.FindAllStringSubmatchIndex(capText, -1) {
			a, b := sm[0], sm[1]
			if len(sm) >= 4 && sm[2] >= 0 {
				a, b = sm[2], sm[3]
			}
			val := capText[a:b]
			oc, mm, ok := resolve(p.mp, val)
			if !ok {
				continue
			}
			if !positive[oc.rule] && pqGuard.MatchString(val) {
				continue
			}
			d.add(in, p, oc, subs, val, mm, capOff+a, seen, out)
		}
		return
	}
	oc, mm, ok := resolve(p.mp, capText)
	if !ok {
		return
	}
	if !positive[oc.rule] && (pqGuard.MatchString(capText) || pqGuard.MatchString(lineAt(code, m[0]))) {
		return
	}
	d.add(in, p, oc, subs, capText, mm, m[0], seen, out)
}

// resolve picks the first map entry matching val. An entry with an empty
// rule means "known, but no finding" and stops the search.
func resolve(mp []mapEntry, val string) (outcome, []string, bool) {
	for _, e := range mp {
		if mm := e.re.FindStringSubmatch(val); mm != nil {
			if e.rule == "" {
				return outcome{}, nil, false
			}
			return e.outcome, mm, true
		}
	}
	return outcome{}, nil, false
}

func lineAt(code []byte, off int) string {
	a := off
	for a > 0 && code[a-1] != '\n' {
		a--
	}
	b := off
	for b < len(code) && code[b] != '\n' {
		b++
	}
	return string(code[a:b])
}

func expand(tpl string, subs []string, capVal string, mm []string) string {
	if !strings.Contains(tpl, "{") {
		return tpl
	}
	return templateRef.ReplaceAllStringFunc(tpl, func(ref string) string {
		key := ref[1 : len(ref)-1]
		switch {
		case key == "cap":
			return capVal
		case key[0] == 'm':
			i := int(key[1] - '0')
			if i < len(mm) {
				return mm[i]
			}
			return ""
		default:
			i := int(key[0] - '0')
			if i < len(subs) {
				return subs[i]
			}
			return ""
		}
	})
}

func defaultSymbol(matchText string) string {
	for _, loc := range identChain.FindAllStringIndex(matchText, 2) {
		s := strings.Join(strings.Fields(matchText[loc[0]:loc[1]]), "")
		if s == "new" {
			continue
		}
		return s
	}
	return ""
}

func (d *Detector) add(in detect.Input, p *pattern, oc outcome, subs []string, capVal string, mm []string, off int, seen map[string]bool, out *detect.Output) {
	alg := expand(oc.alg, subs, capVal, mm)
	params := strings.TrimSpace(expand(oc.params, subs, capVal, mm))
	sym := p.symbol
	if sym == "" {
		sym = defaultSymbol(subs[0])
	} else {
		sym = expand(sym, subs, capVal, mm)
	}
	line, col := in.LineCol(off)
	key := strings.Join([]string{oc.rule, alg, params, sym, strconv.Itoa(line)}, "\x1f")
	if seen[key] {
		return
	}
	seen[key] = true
	f := detect.New(in, oc.rule, alg, params, sym, line, col, model.TierLexical, model.ConfMedium)
	if oc.status != "" {
		f.Status = model.Status(oc.status)
	}
	if oc.role != "" {
		f.Role = model.Role(oc.role)
	}
	out.Findings = append(out.Findings, f)
}
