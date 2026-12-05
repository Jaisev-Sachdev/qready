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

// CompareVersions compares two version strings tolerantly: v-prefixes,
// semver pre-releases, Maven qualifiers, PEP 440 pre/post releases,
// Debian epochs and arbitrarily long numeric segments. It returns -1, 0 or
// 1. Missing numeric segments count as 0 ("1.2" == "1.2.0").
func CompareVersions(a, b string) int {
	ta, tb := tokenize(a), tokenize(b)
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

var reFirstVersion = regexp.MustCompile(`\d+(?:\.\d+)*(?:[-.]?[A-Za-z][A-Za-z0-9.]*)?`)

// FloorVersion returns the first version number in a range expression
// ("^1.2.3 || ^2" -> "1.2.3", ">=2.0,<3" -> "2.0"), or "".
func FloorVersion(spec string) string {
	return reFirstVersion.FindString(spec)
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
