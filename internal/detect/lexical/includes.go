package lexical

import (
	"path"
	"regexp"
	"sort"
	"strings"
)

// IncludeGraph links the C and C++ files of one tree through their quoted
// #include directives. A lexical group is gated on an include such as
// <openssl/evp.h>, but many projects include their crypto library only from
// a project header ("crypto.h" -> "openssl.h" -> <openssl/evp.h>), so a
// per-file gate misses every call site. Inherited returns the include lines
// a file reaches through project headers, which the gates also see.
//
// The graph is built once before the parallel scan and is read-only after
// that, so Inherited is safe for concurrent use.
type IncludeGraph struct {
	nodes  map[string]*incNode // by slash path relative to the scan root
	byBase map[string][]string // header base name -> paths
}

type incNode struct {
	directives []string // normalised `#include <x>` / `#include "x"` lines
	quoted     []string // raw quoted include paths, for resolution
}

// Include lines at the start of a line. Add reads them from the
// comment-stripped source with dead #if 0 groups blanked, so commented-out
// and disabled includes never open a gate.
var includeRe = regexp.MustCompile(`(?m)^[ \t]*#[ \t]*include[ \t]*([<"])([^>"\r\n]+)[>"]`)

// Limits for pathological trees: nodes visited per file, and resolution
// candidates considered per quoted include.
const (
	maxInheritNodes = 2000
	maxCandidates   = 64
)

// NewIncludeGraph returns an empty graph.
func NewIncludeGraph() *IncludeGraph {
	return &IncludeGraph{nodes: map[string]*incNode{}, byBase: map[string][]string{}}
}

// Add records the include directives of one C/C++ file.
func (g *IncludeGraph) Add(rel string, src []byte) {
	n := &incNode{}
	src, _ = Strip(src, "c")
	for _, m := range includeRe.FindAllSubmatch(src, -1) {
		p := strings.TrimSpace(string(m[2]))
		if p == "" {
			continue
		}
		if m[1][0] == '"' {
			n.directives = append(n.directives, `#include "`+p+`"`)
			n.quoted = append(n.quoted, p)
		} else {
			n.directives = append(n.directives, "#include <"+p+">")
		}
	}
	g.nodes[rel] = n
	base := path.Base(rel)
	g.byBase[base] = append(g.byBase[base], rel)
}

// resolve finds the file a quoted include in from refers to: the including
// file's directory first (as compilers do), then the one file whose path
// ends with the include path, preferring the closest directory. Ambiguous
// or missing headers resolve to nothing.
func (g *IncludeGraph) resolve(from, inc string) string {
	inc = path.Clean(strings.ReplaceAll(inc, `\`, "/"))
	if strings.HasPrefix(inc, "../") || inc == ".." || path.IsAbs(inc) {
		if p := path.Join(path.Dir(from), inc); g.nodes[p] != nil {
			return p
		}
		return ""
	}
	if p := path.Join(path.Dir(from), inc); g.nodes[p] != nil {
		return p
	}
	cands := g.byBase[path.Base(inc)]
	if len(cands) > maxCandidates {
		return "" // a name like config.h in hundreds of directories
	}
	best, bestScore, tie := "", -1, false
	for _, c := range cands {
		if c != inc && !strings.HasSuffix(c, "/"+inc) {
			continue
		}
		s := commonDirs(path.Dir(from), path.Dir(c))
		switch {
		case s > bestScore:
			best, bestScore, tie = c, s, false
		case s == bestScore:
			tie = true
		}
	}
	if tie {
		return ""
	}
	return best
}

// commonDirs counts the leading directory names a and b share.
func commonDirs(a, b string) int {
	as, bs := strings.Split(a, "/"), strings.Split(b, "/")
	n := 0
	for n < len(as) && n < len(bs) && as[n] == bs[n] && as[n] != "." {
		n++
	}
	return n
}

// Inherited returns the include lines that rel reaches through the project
// headers it includes with quotes (transitively), one per line, or nil. A
// nil graph returns nil.
func (g *IncludeGraph) Inherited(rel string) []byte {
	if g == nil || g.nodes[rel] == nil {
		return nil
	}
	seen := map[string]bool{rel: true}
	queue := []string{rel}
	lines := map[string]bool{}
	for len(queue) > 0 && len(seen) <= maxInheritNodes {
		cur := queue[0]
		queue = queue[1:]
		n := g.nodes[cur]
		if cur != rel {
			for _, d := range n.directives {
				lines[d] = true
			}
		}
		for _, q := range n.quoted {
			if p := g.resolve(cur, q); p != "" && !seen[p] {
				seen[p] = true
				queue = append(queue, p)
			}
		}
	}
	if len(lines) == 0 {
		return nil
	}
	out := make([]string, 0, len(lines))
	for l := range lines {
		out = append(out, l)
	}
	sort.Strings(out)
	return []byte(strings.Join(out, "\n") + "\n")
}
