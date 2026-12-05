// Package deps parses dependency manifests and lockfiles and maps the
// resolved packages to the curated crypto library database (data/libs.yaml)
// to produce QR4xx findings. Parsers never execute anything: no `go list`,
// no `npm install`, no `pip`.
package deps

import (
	"bufio"
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/Jaisev-Sachdev/qready/internal/model"
	"golang.org/x/mod/modfile"
)

// Ecosystem names used in model.Dependency.Ecosystem.
const (
	EcoGo    = "go"
	EcoNPM   = "npm"
	EcoPyPI  = "pypi"
	EcoMaven = "maven"
	EcoCargo = "cargo"
)

// IsLockfile reports whether the manifest pins exact resolved versions.
func IsLockfile(rel string) bool {
	switch base := path.Base(rel); {
	case base == "go.mod", base == "package-lock.json", base == "poetry.lock", base == "uv.lock",
		base == "Cargo.lock", base == "gradle.lockfile", strings.HasSuffix(base, ".lockfile"):
		return true
	}
	return false
}

// Parse dispatches on the manifest's base name. Unknown files return
// (nil, nil). Parse errors return what could be parsed plus the error.
func Parse(rel string, src []byte) ([]model.Dependency, error) {
	rel = strings.ReplaceAll(rel, "\\", "/")
	base := path.Base(rel)
	switch {
	case base == "go.mod":
		return parseGoMod(rel, src)
	case base == "package.json":
		return parsePackageJSON(rel, src)
	case base == "package-lock.json":
		return parsePackageLock(rel, src)
	case strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt"):
		return parseRequirements(rel, src)
	case base == "poetry.lock" || base == "uv.lock":
		return parseTOMLPackages(rel, src, EcoPyPI, true)
	case base == "Cargo.lock":
		return parseTOMLPackages(rel, src, EcoCargo, false)
	case base == "pom.xml":
		return parsePom(rel, src)
	case base == "gradle.lockfile" || strings.HasSuffix(base, ".lockfile"):
		return parseGradleLock(rel, src)
	}
	return nil, nil
}

// ---------------------------------------------------------------- go.mod

func parseGoMod(rel string, src []byte) ([]model.Dependency, error) {
	f, err := modfile.ParseLax(rel, src, nil)
	if err != nil {
		return nil, err
	}
	reps := goReplaces(f)
	var out []model.Dependency
	for _, r := range f.Require {
		if r == nil {
			continue
		}
		d := model.Dependency{Ecosystem: EcoGo, Name: r.Mod.Path, Version: r.Mod.Version, Manifest: rel, Direct: !r.Indirect}
		if r.Syntax != nil {
			d.Line = r.Syntax.Start.Line
		}
		if rp := matchReplace(reps, r.Mod.Path, r.Mod.Version); rp != nil {
			d.Line = rp.line
			if rp.local {
				// Built from a directory: the required version is not what
				// is compiled, so make no version claim.
				d.Version = ""
			} else {
				d.Name, d.Version = rp.newPath, rp.newVersion
			}
		}
		out = append(out, d)
	}
	return out, nil
}

// goReplace is one replace directive of a go.mod.
type goReplace struct {
	oldPath, oldVersion string // oldVersion "" replaces every version
	newPath, newVersion string
	local               bool // the replacement is a directory
	line                int
}

// goReplaces reads replace directives from the syntax tree (ParseLax drops
// them, as they only apply to the main module; each scanned go.mod is
// treated as a main module).
func goReplaces(f *modfile.File) []goReplace {
	if f.Syntax == nil {
		return nil
	}
	var out []goReplace
	add := func(l *modfile.Line, args []string) {
		arrow := -1
		for i, a := range args {
			if a == "=>" {
				arrow = i
			}
		}
		right := len(args) - arrow - 1
		if arrow < 1 || arrow > 2 || right < 1 || right > 2 {
			return
		}
		for i := range args {
			if u, err := strconv.Unquote(args[i]); err == nil {
				args[i] = u
			}
		}
		r := goReplace{oldPath: args[0], newPath: args[arrow+1], line: l.Start.Line}
		if arrow == 2 {
			r.oldVersion = args[1]
		}
		if right == 2 {
			r.newVersion = args[arrow+2]
		} else if r.local = modfile.IsDirectoryPath(r.newPath); !r.local {
			return // a module path without a version is invalid
		}
		out = append(out, r)
	}
	for _, st := range f.Syntax.Stmt {
		switch x := st.(type) {
		case *modfile.Line:
			if len(x.Token) > 1 && x.Token[0] == "replace" {
				add(x, append([]string(nil), x.Token[1:]...))
			}
		case *modfile.LineBlock:
			if len(x.Token) == 1 && x.Token[0] == "replace" {
				for _, l := range x.Line {
					add(l, append([]string(nil), l.Token...))
				}
			}
		}
	}
	return out
}

// matchReplace returns the replace directive that applies to path@version:
// one naming that exact version wins over one for every version.
func matchReplace(reps []goReplace, path, version string) *goReplace {
	var wildcard *goReplace
	for i := range reps {
		r := &reps[i]
		if r.oldPath != path {
			continue
		}
		if r.oldVersion == version {
			return r
		}
		if r.oldVersion == "" {
			wildcard = r
		}
	}
	return wildcard
}

// ---------------------------------------------------------- package.json

func parsePackageJSON(rel string, src []byte) ([]model.Dependency, error) {
	var pj struct {
		Dependencies         map[string]any `json:"dependencies"`
		DevDependencies      map[string]any `json:"devDependencies"`
		OptionalDependencies map[string]any `json:"optionalDependencies"`
	}
	if err := json.Unmarshal(src, &pj); err != nil {
		return nil, fmt.Errorf("%s: %w", rel, err)
	}
	lines := jsonKeyLines(src)
	var out []model.Dependency
	add := func(section string, m map[string]any, dev bool) {
		for name, v := range m {
			if name == "" {
				continue
			}
			ver, _ := v.(string)
			out = append(out, model.Dependency{Ecosystem: EcoNPM, Name: name, Version: ver, Manifest: rel,
				Line: lines[jsonPath(section, name)], Direct: true, Dev: dev})
		}
	}
	add("dependencies", pj.Dependencies, false)
	add("optionalDependencies", pj.OptionalDependencies, false)
	add("devDependencies", pj.DevDependencies, true)
	sortDeps(out)
	return out, nil
}

// jsonPath joins object keys into the key path used by jsonKeyLines.
func jsonPath(keys ...string) string { return strings.Join(keys, "\x00") }

// jsonKeyLines maps the key path of every object member (jsonPath of the
// keys from the root, e.g. jsonPath("dependencies", "a", "dependencies",
// "jose")) to the line its key is on, so a package is located on its own
// entry rather than on the first line that mentions its name (often in
// another package's "requires").
func jsonKeyLines(src []byte) map[string]int {
	type frame struct {
		obj, wantKey bool
		path, key    string
	}
	member := func(f *frame) string {
		if f.path == "" {
			return f.key
		}
		return f.path + "\x00" + f.key
	}
	m := map[string]int{}
	line, off := 1, 0
	lineAt := func(end int) int { // offsets only grow: count incrementally
		if end > len(src) {
			end = len(src)
		}
		if end > off {
			line += bytes.Count(src[off:end], []byte{'\n'})
			off = end
		}
		return line
	}
	dec := json.NewDecoder(bytes.NewReader(src))
	var stack []frame
	for {
		tok, err := dec.Token()
		if err != nil {
			return m
		}
		var top *frame
		if len(stack) > 0 {
			top = &stack[len(stack)-1]
		}
		switch t := tok.(type) {
		case json.Delim:
			if t == '{' || t == '[' {
				p := ""
				if top != nil {
					p = top.path
					if top.obj {
						p = member(top)
					}
				}
				stack = append(stack, frame{obj: t == '{', wantKey: t == '{', path: p})
			} else {
				stack = stack[:len(stack)-1]
				if n := len(stack); n > 0 && stack[n-1].obj {
					stack[n-1].wantKey = true
				}
			}
			continue
		case string:
			if top != nil && top.obj && top.wantKey {
				top.key, top.wantKey = t, false
				if k := member(top); m[k] == 0 {
					m[k] = lineAt(int(dec.InputOffset()))
				}
				continue
			}
		}
		if top != nil && top.obj {
			top.wantKey = true // a scalar member value
		}
	}
}

// ----------------------------------------------------- package-lock.json

type lockV1Dep struct {
	Version      string               `json:"version"`
	Dev          bool                 `json:"dev"`
	Requires     json.RawMessage      `json:"requires"`
	Dependencies map[string]lockV1Dep `json:"dependencies"`
}

func parsePackageLock(rel string, src []byte) ([]model.Dependency, error) {
	var pl struct {
		LockfileVersion int `json:"lockfileVersion"`
		Packages        map[string]struct {
			Version         string            `json:"version"`
			Dev             bool              `json:"dev"`
			Link            bool              `json:"link"`
			Name            string            `json:"name"`
			Dependencies    map[string]string `json:"dependencies"`
			DevDependencies map[string]string `json:"devDependencies"`
			OptionalDeps    map[string]string `json:"optionalDependencies"`
		} `json:"packages"`
		Dependencies map[string]lockV1Dep `json:"dependencies"`
	}
	if err := json.Unmarshal(src, &pl); err != nil {
		return nil, fmt.Errorf("%s: %w", rel, err)
	}
	lines := jsonKeyLines(src)
	var out []model.Dependency
	if len(pl.Packages) > 0 {
		root := pl.Packages[""]
		direct := map[string]bool{}
		for _, m := range []map[string]string{root.Dependencies, root.DevDependencies, root.OptionalDeps} {
			for k := range m {
				direct[k] = true
			}
		}
		for key, p := range pl.Packages {
			if key == "" || p.Link {
				continue
			}
			i := strings.LastIndex(key, "node_modules/")
			if i < 0 {
				continue // workspace package, not a dependency
			}
			name := key[i+len("node_modules/"):]
			if name == "" {
				continue
			}
			hoisted := !strings.Contains(key[:i], "node_modules/")
			out = append(out, model.Dependency{Ecosystem: EcoNPM, Name: name, Version: p.Version, Manifest: rel,
				Line: lines[jsonPath("packages", key)], Direct: hoisted && direct[name], Dev: p.Dev})
		}
	} else {
		// lockfileVersion 1 does not list the root's own dependencies. A
		// hoisted package that no other package requires must be one; one
		// that others require may or may not be, so it is not called direct
		// (a package.json next to the lockfile settles it in Findings).
		required := map[string]bool{}
		var collect func(m map[string]lockV1Dep, depth int)
		collect = func(m map[string]lockV1Dep, depth int) {
			for _, d := range m {
				var req map[string]any
				if json.Unmarshal(d.Requires, &req) == nil {
					for k := range req {
						required[k] = true
					}
				}
				if depth < 64 {
					collect(d.Dependencies, depth+1)
				}
			}
		}
		collect(pl.Dependencies, 0)
		var walk func(m map[string]lockV1Dep, path string, depth int)
		walk = func(m map[string]lockV1Dep, path string, depth int) {
			for name, d := range m {
				if name == "" {
					continue
				}
				p := jsonPath(path, name)
				out = append(out, model.Dependency{Ecosystem: EcoNPM, Name: name, Version: d.Version, Manifest: rel,
					Line: lines[p], Direct: depth == 0 && !required[name], Dev: d.Dev})
				if depth < 64 {
					walk(d.Dependencies, jsonPath(p, "dependencies"), depth+1)
				}
			}
		}
		walk(pl.Dependencies, "dependencies", 0)
	}
	sortDeps(out)
	return out, nil
}

// ------------------------------------------------------ requirements.txt

var (
	reReqName = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(.*)$`)
	rePEP503  = regexp.MustCompile(`[-_.]+`)
)

// NormalizePyPI applies PEP 503 name normalisation.
func NormalizePyPI(name string) string {
	return strings.ToLower(rePEP503.ReplaceAllString(name, "-"))
}

func parseRequirements(rel string, src []byte) ([]model.Dependency, error) {
	var out []model.Dependency
	lines := strings.Split(strings.ReplaceAll(string(src), "\r\n", "\n"), "\n")
	for i := 0; i < len(lines); i++ {
		start := i + 1
		line := lines[i]
		for strings.HasSuffix(strings.TrimRight(line, " \t"), "\\") && i+1 < len(lines) {
			line = strings.TrimSuffix(strings.TrimRight(line, " \t"), "\\") + " " + lines[i+1]
			i++
		}
		if j := strings.Index(line, " #"); j >= 0 {
			line = line[:j]
		}
		if j := strings.Index(line, " --"); j >= 0 { // per-requirement options such as --hash
			line = line[:j]
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") || strings.Contains(line, "://") && !strings.Contains(line, " @ ") {
			continue
		}
		if j := strings.Index(line, ";"); j >= 0 { // environment markers
			line = strings.TrimSpace(line[:j])
		}
		m := reReqName.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		name, rest := m[1], strings.TrimSpace(m[3])
		ver := ""
		switch {
		case strings.HasPrefix(rest, "@"):
			ver = "" // direct URL reference
		case strings.HasPrefix(rest, "==="):
			ver = strings.TrimSpace(rest[3:])
		case strings.HasPrefix(rest, "==") && !strings.ContainsAny(rest[2:], ",<>~*") && !strings.Contains(rest[2:], "!="):
			// "==1!2.0" is an exact pin with a PEP 440 epoch
			ver = strings.TrimSpace(rest[2:])
		default:
			ver = rest // a range such as ">=2.0,<3" (or empty)
		}
		out = append(out, model.Dependency{Ecosystem: EcoPyPI, Name: NormalizePyPI(name), Version: ver,
			Manifest: rel, Line: start, Direct: true})
	}
	return out, nil
}

// ---------------------------------- poetry.lock / uv.lock / Cargo.lock

var (
	reTOMLStr = regexp.MustCompile(`^([A-Za-z0-9_-]+)\s*=\s*"((?:[^"\\]|\\.)*)"`)
)

// parseTOMLPackages reads the [[package]] tables shared by poetry.lock,
// uv.lock and Cargo.lock without a TOML dependency: only top-level
// `name = "..."`, `version = "..."` and (poetry) `category = "dev"` keys of
// each [[package]] table are used.
func parseTOMLPackages(rel string, src []byte, eco string, pypi bool) ([]model.Dependency, error) {
	var out []model.Dependency
	type pkg struct {
		name, version, category string
		line                    int
	}
	var cur *pkg
	inPkg, inArray := false, false
	flush := func() {
		if cur != nil && cur.name != "" {
			name := cur.name
			if pypi {
				name = NormalizePyPI(name)
			}
			out = append(out, model.Dependency{Ecosystem: eco, Name: name, Version: cur.version, Manifest: rel,
				Line: cur.line, Dev: cur.category == "dev"})
		}
		cur = nil
	}
	sc := bufio.NewScanner(bytes.NewReader(src))
	sc.Buffer(make([]byte, 64*1024), 16<<20)
	n := 0
	for sc.Scan() {
		n++
		raw := sc.Text()
		line := strings.TrimSpace(raw)
		if inArray {
			if strings.HasPrefix(line, "]") {
				inArray = false
			}
			continue
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			if line == "[[package]]" {
				flush()
				cur, inPkg = &pkg{line: n}, true
			} else {
				inPkg = false // sub-table ([package.dependencies], [metadata], ...)
			}
			continue
		}
		if !inPkg || cur == nil {
			if strings.Contains(line, "= [") && !strings.Contains(line, "]") {
				inArray = true
			}
			continue
		}
		if m := reTOMLStr.FindStringSubmatch(line); m != nil {
			switch m[1] {
			case "name":
				cur.name = m[2]
				cur.line = n
			case "version":
				cur.version = m[2]
			case "category":
				cur.category = m[2]
			}
			continue
		}
		if strings.Contains(line, "= [") && !strings.Contains(line, "]") {
			inArray = true
		}
	}
	flush()
	if eco == EcoCargo || pypi {
		// direct/transitive is not recorded in these lockfiles
		for i := range out {
			out[i].Direct = false
		}
	}
	return out, sc.Err()
}

// ---------------------------------------------------------------- pom.xml

type pomDep struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
	Scope      string `xml:"scope"`
}

type pomProp struct {
	XMLName xml.Name
	Value   string `xml:",chardata"`
}

type pomFile struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
	Parent     struct {
		GroupID string `xml:"groupId"`
		Version string `xml:"version"`
	} `xml:"parent"`
	Properties struct {
		Any []pomProp `xml:",any"`
	} `xml:"properties"`
	DependencyManagement struct {
		Dependencies []pomDep `xml:"dependencies>dependency"`
	} `xml:"dependencyManagement"`
	Dependencies []pomDep `xml:"dependencies>dependency"`
}

var rePomProp = regexp.MustCompile(`\$\{([^}]+)\}`)

func parsePom(rel string, src []byte) ([]model.Dependency, error) {
	var p pomFile
	dec := xml.NewDecoder(bytes.NewReader(src))
	dec.Strict = false
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("%s: %w", rel, err)
	}
	props := map[string]string{}
	for _, pp := range p.Properties.Any {
		props[pp.XMLName.Local] = strings.TrimSpace(pp.Value)
	}
	version := p.Version
	if version == "" {
		version = p.Parent.Version
	}
	props["project.version"], props["version"], props["pom.version"] = version, version, version
	props["project.parent.version"], props["parent.version"] = p.Parent.Version, p.Parent.Version
	groupID := p.GroupID
	if groupID == "" {
		groupID = p.Parent.GroupID
	}
	props["project.groupId"] = groupID
	resolve := func(s string) string {
		s = strings.TrimSpace(s)
		for i := 0; i < 8 && strings.Contains(s, "${"); i++ {
			s = rePomProp.ReplaceAllStringFunc(s, func(m string) string {
				if v, ok := props[m[2:len(m)-1]]; ok {
					return v
				}
				return m
			})
		}
		if strings.Contains(s, "${") {
			return ""
		}
		return s
	}
	managed := map[string]string{}
	for _, d := range p.DependencyManagement.Dependencies {
		managed[resolve(d.GroupID)+":"+resolve(d.ArtifactID)] = resolve(d.Version)
	}
	var out []model.Dependency
	for _, d := range p.Dependencies {
		g, a := resolve(d.GroupID), resolve(d.ArtifactID)
		if g == "" || a == "" {
			continue
		}
		v := resolve(d.Version)
		if v == "" {
			v = managed[g+":"+a]
		}
		out = append(out, model.Dependency{Ecosystem: EcoMaven, Name: g + ":" + a, Version: v, Manifest: rel,
			Line: lineOf(src, "<artifactId>"+d.ArtifactID+"</artifactId>"), Direct: true,
			Dev: strings.EqualFold(strings.TrimSpace(d.Scope), "test")})
	}
	return out, nil
}

func lineOf(src []byte, needle string) int {
	i := bytes.Index(src, []byte(needle))
	if i < 0 {
		return 0
	}
	return 1 + bytes.Count(src[:i], []byte{'\n'})
}

// -------------------------------------------------------- gradle.lockfile

func parseGradleLock(rel string, src []byte) ([]model.Dependency, error) {
	var out []model.Dependency
	sc := bufio.NewScanner(bytes.NewReader(src))
	sc.Buffer(make([]byte, 64*1024), 16<<20)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "empty=") {
			continue
		}
		coord, confs, _ := strings.Cut(line, "=")
		parts := strings.Split(coord, ":")
		if len(parts) < 3 || parts[0] == "" || parts[1] == "" {
			continue
		}
		dev := confs != ""
		for _, c := range strings.Split(confs, ",") {
			if c = strings.TrimSpace(c); c != "" && !strings.Contains(strings.ToLower(c), "test") {
				dev = false
			}
		}
		out = append(out, model.Dependency{Ecosystem: EcoMaven, Name: parts[0] + ":" + parts[1], Version: parts[2],
			Manifest: rel, Line: n, Dev: dev})
	}
	return out, sc.Err()
}

func sortDeps(d []model.Dependency) {
	sort.SliceStable(d, func(i, j int) bool {
		if d[i].Name != d[j].Name {
			return d[i].Name < d[j].Name
		}
		if d[i].Line != d[j].Line {
			return d[i].Line < d[j].Line
		}
		return d[i].Version < d[j].Version // lines unknown: still independent of map order
	})
}
