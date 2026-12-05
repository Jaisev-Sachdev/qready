package deps

import (
	"regexp"
	"strings"
)

// vtoken is one segment of a version: numeric or a qualifier string.
type vtoken struct {
	num   string // digits without leading zeros ("" for a string token)
	str   string // lower-case qualifier
	isNum bool
}

// qualifier ranks: pre-releases sort below a release, post/sp above.
var qualRank = map[string]int{
	"dev": -6, "alpha": -5, "a": -5, "beta": -4, "b": -4,
	"milestone": -3, "m": -3, "rc": -2, "cr": -2, "c": -2, "pre": -2, "preview": -2,
	"snapshot": -1,
	"":         0, "ga": 0, "final": 0, "release": 0,
	"post": 1, "sp": 1, "p": 1, "patch": 1, "r": 1, "rev": 1,
}

func rank(s string) int {
	if r, ok := qualRank[s]; ok {
		return r
	}
	return 0 // unknown qualifiers (e.g. "jre", "jdk18on") sort as releases
}

func tokenize(v string) []vtoken {
	v = strings.TrimSpace(strings.ToLower(v))
	v = strings.TrimLeft(v, "=v ")
	if i := strings.IndexByte(v, '+'); i >= 0 { // semver build metadata
		v = v[:i]
	}
	if i := strings.IndexByte(v, ':'); i >= 0 && i < 4 { // debian/rpm epoch "1:"
		allDigits := true
		for _, c := range v[:i] {
			if c < '0' || c > '9' {
				allDigits = false
			}
		}
		if allDigits {
			v = v[i+1:]
		}
	}
	var out []vtoken
	i := 0
	for i < len(v) {
		c := v[i]
		switch {
		case c >= '0' && c <= '9':
			j := i
			for j < len(v) && v[j] >= '0' && v[j] <= '9' {
				j++
			}
			n := strings.TrimLeft(v[i:j], "0")
			out = append(out, vtoken{num: n, isNum: true})
			i = j
		case (c >= 'a' && c <= 'z'):
			j := i
			for j < len(v) && v[j] >= 'a' && v[j] <= 'z' {
				j++
			}
			out = append(out, vtoken{str: v[i:j]})
			i = j
		default:
			i++ // separators . - _ ~ etc.
		}
	}
	return out
}

func cmpNum(a, b string) int {
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	return strings.Compare(a, b)
}

// cmpDigits compares two digit strings numerically ("" counts as 0).
func cmpDigits(a, b string) int {
	return cmpNum(strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0"))
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// CompareVersions compares two version strings whose ecosystem is not
// known. Two strict semver versions (MAJOR.MINOR.PATCH, optional v prefix)
// are compared by semver 2.0 rules, so a pre-release (including a Go
// pseudo-version such as v1.2.4-0.20210101000000-abcdef123456, and
// "1.0.0-1") sorts below its release. Anything else is compared tolerantly:
// PEP 440 epochs ("1!1.0"), Maven qualifiers, PEP 440 pre/post releases,
// Debian epochs and arbitrarily long numeric segments; a numeric suffix
// after "-" there is a revision ("1.0-1" > "1.0", as in Maven and Debian).
// It returns -1, 0 or 1. Missing numeric segments count as 0 ("1.2" ==
// "1.2.0"). Use CompareFor when the ecosystem is known.
func CompareVersions(a, b string) int {
	if c, ok := compareSemver(a, b, false); ok {
		return c
	}
	return compareTolerant(a, b)
}

// CompareFor compares two versions of a package from ecosystem eco using
// that ecosystem's rules: semver 2.0 for go, npm and cargo (Go
// pseudo-versions are semver pre-releases), PEP 440 for pypi (epochs,
// pre-, post- and dev releases), and the tolerant comparator, which knows
// Maven qualifiers, for everything else. Versions that do not parse under
// the ecosystem's grammar fall back to the tolerant comparator.
func CompareFor(eco, a, b string) int {
	switch eco {
	case EcoGo, EcoNPM, EcoCargo:
		if c, ok := compareSemver(a, b, true); ok {
			return c
		}
	case EcoPyPI:
		if c, ok := comparePEP440(a, b); ok {
			return c
		}
	}
	return compareTolerant(a, b)
}

// compareTolerant is the ecosystem-agnostic comparison described on
// CompareVersions.
func compareTolerant(a, b string) int {
	ea, ra := splitPEPEpoch(a)
	eb, rb := splitPEPEpoch(b)
	if c := cmpDigits(ea, eb); c != 0 {
		return c
	}
	ta, tb := tokenize(ra), tokenize(rb)
	n := len(ta)
	if len(tb) > n {
		n = len(tb)
	}
	for i := 0; i < n; i++ {
		var x, y *vtoken
		if i < len(ta) {
			x = &ta[i]
		}
		if i < len(tb) {
			y = &tb[i]
		}
		switch {
		case x == nil:
			return -tail(tb[i:])
		case y == nil:
			return tail(ta[i:])
		case x.isNum && y.isNum:
			if c := cmpNum(x.num, y.num); c != 0 {
				return c
			}
		case !x.isNum && !y.isNum:
			rx, ry := rank(x.str), rank(y.str)
			if rx != ry {
				if rx < ry {
					return -1
				}
				return 1
			}
			if c := strings.Compare(x.str, y.str); c != 0 {
				return c
			}
		case x.isNum: // number vs qualifier: the number is the later version
			return 1
		default:
			return -1
		}
	}
	return 0
}

// splitPEPEpoch splits a PEP 440 epoch ("2!1.0" -> "2", "1.0"). Versions
// without one have epoch "" (0).
func splitPEPEpoch(v string) (string, string) {
	t := strings.TrimSpace(v)
	if i := strings.IndexByte(t, '!'); i > 0 && isDigits(t[:i]) {
		return t[:i], t[i+1:]
	}
	return "", v
}

// tail decides the sign contributed by extra tokens after a common prefix:
// +1 when they make the version later, -1 when earlier, 0 when equal.
func tail(rest []vtoken) int {
	for _, t := range rest {
		if t.isNum {
			if t.num != "" { // non-zero number
				return 1
			}
			continue
		}
		r := rank(t.str)
		switch {
		case r < 0:
			return -1
		case r > 0:
			return 1
		}
	}
	return 0
}

// ---------------------------------------------------------------- semver

type semver struct {
	core [3]string // digit strings
	pre  string    // dot-separated pre-release identifiers, "" for a release
}

var reSemver = regexp.MustCompile(`^(\d+)(?:\.(\d+)(?:\.(\d+))?)?` +
	`(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)

// parseSemver parses a semver 2.0 version with an optional "v" or "="
// prefix. With partial set, "6" and "6.1" are accepted as 6.0.0 and 6.1.0.
func parseSemver(v string, partial bool) (semver, bool) {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "=")
	if len(v) > 0 && (v[0] == 'v' || v[0] == 'V') {
		v = v[1:]
	}
	m := reSemver.FindStringSubmatch(v)
	if m == nil || (!partial && (m[2] == "" || m[3] == "")) {
		return semver{}, false
	}
	return semver{core: [3]string{m[1], m[2], m[3]}, pre: m[4]}, true
}

func compareSemver(a, b string, partial bool) (int, bool) {
	x, ok := parseSemver(a, partial)
	if !ok {
		return 0, false
	}
	y, ok := parseSemver(b, partial)
	if !ok {
		return 0, false
	}
	for i := range x.core {
		if c := cmpDigits(x.core[i], y.core[i]); c != 0 {
			return c, true
		}
	}
	return comparePre(x.pre, y.pre), true
}

// comparePre orders semver pre-release strings (semver 2.0 §11): a release
// ("") is later than any pre-release; identifiers compare numerically when
// both are numeric, numeric ones sort first, others compare in ASCII order,
// and a longer list wins when all shared identifiers are equal.
func comparePre(a, b string) int {
	switch {
	case a == b:
		return 0
	case a == "":
		return 1
	case b == "":
		return -1
	}
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) && i < len(pb); i++ {
		x, y := pa[i], pb[i]
		xn, yn := isDigits(x), isDigits(y)
		switch {
		case xn && yn:
			if c := cmpDigits(x, y); c != 0 {
				return c
			}
		case xn:
			return -1
		case yn:
			return 1
		default:
			if c := strings.Compare(x, y); c != 0 {
				return c
			}
		}
	}
	switch {
	case len(pa) < len(pb):
		return -1
	case len(pa) > len(pb):
		return 1
	}
	return 0
}

// --------------------------------------------------------------- PEP 440

var rePEP440 = regexp.MustCompile(`^v?(?:(\d+)!)?(\d+(?:\.\d+)*)` +
	`(?:[-_.]?(alpha|a|beta|b|preview|pre|c|rc)[-_.]?(\d+)?)?` +
	`(?:-(\d+)|[-_.]?(post|rev|r)[-_.]?(\d+)?)?` +
	`(?:[-_.]?(dev)[-_.]?(\d+)?)?` +
	`(?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?$`)

type pep440 struct {
	epoch   string
	release []string
	preRank int // -1 dev-only release, 0 a, 1 b, 2 rc, 3 none
	preNum  string
	post    bool
	postNum string
	dev     bool
	devNum  string
}

func parsePEP440(v string) (pep440, bool) {
	m := rePEP440.FindStringSubmatch(strings.ToLower(strings.TrimSpace(v)))
	if m == nil {
		return pep440{}, false
	}
	p := pep440{epoch: m[1], release: strings.Split(m[2], "."), preRank: 3}
	switch m[3] {
	case "alpha", "a":
		p.preRank, p.preNum = 0, m[4]
	case "beta", "b":
		p.preRank, p.preNum = 1, m[4]
	case "c", "rc", "pre", "preview":
		p.preRank, p.preNum = 2, m[4]
	}
	if m[5] != "" || m[6] != "" {
		p.post, p.postNum = true, m[5]+m[7]
	}
	if m[8] != "" {
		p.dev, p.devNum = true, m[9]
		if m[3] == "" && !p.post {
			p.preRank = -1 // 1.0.dev1 sorts before 1.0a1
		}
	}
	return p, true
}

func comparePEP440(a, b string) (int, bool) {
	x, ok := parsePEP440(a)
	if !ok {
		return 0, false
	}
	y, ok := parsePEP440(b)
	if !ok {
		return 0, false
	}
	if c := cmpDigits(x.epoch, y.epoch); c != 0 {
		return c, true
	}
	n := len(x.release)
	if len(y.release) > n {
		n = len(y.release)
	}
	for i := 0; i < n; i++ {
		var r, s string
		if i < len(x.release) {
			r = x.release[i]
		}
		if i < len(y.release) {
			s = y.release[i]
		}
		if c := cmpDigits(r, s); c != 0 {
			return c, true
		}
	}
	if x.preRank != y.preRank {
		return sign(x.preRank - y.preRank), true
	}
	if c := cmpDigits(x.preNum, y.preNum); c != 0 {
		return c, true
	}
	if x.post != y.post {
		if x.post {
			return 1, true
		}
		return -1, true
	}
	if c := cmpDigits(x.postNum, y.postNum); c != 0 {
		return c, true
	}
	if x.dev != y.dev { // a dev release sorts before the same version without one
		if x.dev {
			return -1, true
		}
		return 1, true
	}
	return cmpDigits(x.devNum, y.devNum), true
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}

// ---------------------------------------------------------------- ranges

// rangeKind is what a declared version range guarantees at its low end.
type rangeKind int

const (
	rangeUnknown   rangeKind = iota // not a version range qready can read (dist-tag, URL, alias)
	rangeUnbounded                  // no lower bound: "<7", "<=50", "*", "(,1.80]"
	rangeFloored                    // every version the range allows is >= the floor
)

// rangeFloor returns the lowest version a declared range can resolve to.
// Only lower-bounding operators give a floor (>=, >, ^, ~, ~=, ==, ===,
// exact and partial versions, Maven [x, ...); "<" and "<=" alone give none,
// and alternatives ("||", Maven unions) take the lowest floor of any
// alternative.
func rangeFloor(eco, spec string) (string, rangeKind) {
	switch eco {
	case EcoPyPI:
		return pep440Floor(spec)
	case EcoMaven:
		return mavenFloor(spec)
	}
	return npmFloor(spec)
}

var (
	reNPMOpSpace = regexp.MustCompile(`(>=|<=|>|<|=|~>|~|\^)\s+`)
	reNPMHyphen  = regexp.MustCompile(`^(\S+)\s+-\s+(\S+)$`)
	reNPMComp    = regexp.MustCompile(`^(>=|<=|>|<|=|~>|~|\^)?[vV]?((?:\d+|[xX*])(?:\.(?:\d+|[xX*])){0,2}(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$`)
)

// npmFloor reads node-semver ranges (also used for go and cargo).
func npmFloor(spec string) (string, rangeKind) {
	floor, unbounded := "", false
	for _, alt := range strings.Split(spec, "||") {
		f, k := npmAltFloor(strings.TrimSpace(alt))
		switch k {
		case rangeUnknown:
			return "", rangeUnknown
		case rangeUnbounded:
			unbounded = true
		default:
			if floor == "" || CompareFor(EcoNPM, f, floor) < 0 {
				floor = f
			}
		}
	}
	if unbounded {
		return "", rangeUnbounded
	}
	return floor, rangeFloored
}

// npmAltFloor reads one alternative: a hyphen range or a set of comparators
// that must all hold, whose floor is the highest lower bound among them.
func npmAltFloor(alt string) (string, rangeKind) {
	if m := reNPMHyphen.FindStringSubmatch(alt); m != nil {
		lo := reNPMComp.FindStringSubmatch(m[1])
		if lo == nil || lo[1] != "" || reNPMComp.FindStringSubmatch(m[2]) == nil {
			return "", rangeUnknown
		}
		if f := npmPad(lo[2]); f != "" {
			return f, rangeFloored
		}
		return "", rangeUnbounded
	}
	floor := ""
	for _, c := range strings.Fields(reNPMOpSpace.ReplaceAllString(alt, "$1")) {
		m := reNPMComp.FindStringSubmatch(c)
		if m == nil {
			return "", rangeUnknown
		}
		if m[1] == "<" || m[1] == "<=" {
			continue // an upper bound says nothing about the low end
		}
		if f := npmPad(m[2]); f != "" && (floor == "" || CompareFor(EcoNPM, f, floor) > 0) {
			floor = f
		}
	}
	if floor == "" {
		return "", rangeUnbounded // "", "*", "x", or only upper bounds
	}
	return floor, rangeFloored
}

// npmPad turns a possibly partial or x-range version into the lowest full
// version it matches ("6" -> "6.0.0", "6.1.x" -> "6.1.0"); "" for "*".
func npmPad(v string) string {
	core, rest := v, ""
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		core, rest = v[:i], v[i:]
	}
	if i := strings.IndexByte(rest, '+'); i >= 0 {
		rest = rest[:i]
	}
	parts := strings.Split(core, ".")
	for i, p := range parts {
		if p == "x" || p == "X" || p == "*" {
			parts, rest = parts[:i], ""
			break
		}
	}
	if len(parts) == 0 {
		return ""
	}
	for len(parts) < 3 {
		parts = append(parts, "0")
	}
	return strings.Join(parts, ".") + rest
}

var rePEPSpec = regexp.MustCompile(`^(~=|===|==|!=|<=|>=|<|>)\s*(\S+)$`)

// pep440Floor reads PEP 440 specifier sets (requirements.txt).
func pep440Floor(spec string) (string, rangeKind) {
	spec = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(spec), "("), ")"))
	if spec == "" || spec == "*" {
		return "", rangeUnbounded
	}
	floor := ""
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		m := rePEPSpec.FindStringSubmatch(part)
		if m == nil {
			return "", rangeUnknown
		}
		op, v := m[1], m[2]
		switch op {
		case "<", "<=", "!=":
			continue
		case "==":
			v = strings.TrimSuffix(v, ".*") // ==46.* matches 46 and up within 46
		}
		if _, ok := parsePEP440(v); !ok {
			return "", rangeUnknown
		}
		if floor == "" || CompareFor(EcoPyPI, v, floor) > 0 {
			floor = v
		}
	}
	if floor == "" {
		return "", rangeUnbounded
	}
	return floor, rangeFloored
}

var reMavenSet = regexp.MustCompile(`[\[(]([^\[\]()]*)[\])]`)

// mavenFloor reads Maven version ranges: "[1.0,2.0)", "[1.80,)", "(,1.80]",
// "[1.5]" and unions of them.
func mavenFloor(spec string) (string, rangeKind) {
	spec = strings.TrimSpace(spec)
	sets := reMavenSet.FindAllStringSubmatch(spec, -1)
	if len(sets) == 0 {
		return "", rangeUnknown // LATEST, RELEASE, an unresolved property
	}
	floor, unbounded := "", false
	for _, s := range sets {
		lo, _, _ := strings.Cut(s[1], ",")
		if lo = strings.TrimSpace(lo); lo == "" {
			unbounded = true
			continue
		}
		if floor == "" || CompareFor(EcoMaven, lo, floor) < 0 {
			floor = lo
		}
	}
	if unbounded {
		return "", rangeUnbounded
	}
	return floor, rangeFloored
}

// IsExactVersion reports whether v names a single version, not a range.
func IsExactVersion(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" || v == "latest" || v == "*" {
		return false
	}
	if strings.ContainsAny(v, "^~<>=*|, []()") {
		return false
	}
	low := strings.ToLower(v)
	if strings.HasSuffix(low, ".x") || strings.Contains(low, ".x.") || low == "x" {
		return false
	}
	if strings.Contains(v, "${") || strings.Contains(v, "$(") {
		return false
	}
	return v[0] >= '0' && v[0] <= '9' || (len(v) > 1 && (v[0] == 'v' || v[0] == 'V') && v[1] >= '0' && v[1] <= '9')
}

// isExactFor is IsExactVersion in eco's manifest syntax: in npm a partial
// version ("6", "6.1") is a range (6.x, 6.1.x), not a pin.
func isExactFor(eco, v string) bool {
	if !IsExactVersion(v) {
		return false
	}
	if eco == EcoNPM {
		_, ok := parseSemver(v, false)
		return ok
	}
	return true
}
