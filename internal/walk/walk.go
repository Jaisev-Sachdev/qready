// Package walk enumerates the files of a scan root: .gitignore aware, never
// follows symlinks, applies size and count caps, classifies language, file
// kind and context (prod/test/vendor/generated/docs).
package walk

import (
	"bufio"
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/Jaisev-Sachdev/qready/internal/fsutil"
	"github.com/Jaisev-Sachdev/qready/internal/material"
	"github.com/Jaisev-Sachdev/qready/internal/model"
)

// Kind is what a file is used for by the scanner.
type Kind string

const (
	KindSource     Kind = "source"
	KindManifest   Kind = "manifest"
	KindDockerfile Kind = "dockerfile"
	// KindMaterial is a key, certificate or keystore file (by name).
	KindMaterial Kind = "material"
	// KindXML is an XML file other than a manifest (pom.xml), read only for
	// XML Signature and Encryption algorithm URIs (SAML metadata and
	// configuration).
	KindXML Kind = "xml"
)

// File is one file selected for analysis.
type File struct {
	Abs     string
	Rel     string // slash-separated, relative to root
	Size    int64
	Lang    string // go, python, java, c, cpp, javascript, typescript; "" for manifests, material and XML
	Kind    Kind
	Context model.Context
}

// Options control the walk.
type Options struct {
	MaxFileSize int64    // bytes; 0 = 2 MiB
	MaxFiles    int      // 0 = 200000
	Exclude     []string // gitignore-style globs relative to root (from .qready.yml)
	// NoGitignore ignores the tree's .gitignore files. Set for untrusted
	// scans (--no-repo-config): git ignores only untracked files, so a PR
	// could otherwise hide tracked source with a one-line .gitignore.
	NoGitignore bool
}

// Result of a walk.
type Result struct {
	Files     []File
	Seen      int
	Skipped   map[string]int
	Uncovered map[string]int // language -> source files with no detector
	Truncated bool
}

var skipDirs = map[string]bool{
	".git": true, ".hg": true, ".svn": true, "node_modules": true, "bower_components": true,
	".venv": true, "venv": true, "__pycache__": true, ".tox": true, ".nox": true,
	".mypy_cache": true, ".pytest_cache": true, ".idea": true, ".vscode": true,
	".gradle": true, "target": true, ".next": true, ".nuxt": true, ".cache": true,
	"coverage": true, "site-packages": true, ".terraform": true, ".qready": true,
}

var sourceExt = map[string]string{
	".go": "go", ".py": "python", ".java": "java",
	".c": "c", ".h": "c",
	".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp", ".hpp": "cpp", ".hh": "cpp", ".hxx": "cpp", ".ipp": "cpp",
	".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
	".ts": "typescript", ".tsx": "typescript", ".mts": "typescript", ".cts": "typescript",
}

// Languages with no source tier in v0.1; counted for the Visibility verdict.
var uncoveredExt = map[string]string{
	".rs": "rust", ".cs": "csharp", ".rb": "ruby", ".php": "php", ".swift": "swift",
	".kt": "kotlin", ".kts": "kotlin", ".scala": "scala", ".m": "objective-c", ".mm": "objective-c",
	".ex": "elixir", ".exs": "elixir", ".dart": "dart", ".zig": "zig", ".nim": "nim",
	".erl": "erlang", ".hs": "haskell", ".clj": "clojure", ".fs": "fsharp", ".vb": "vb",
}

var manifestNames = map[string]bool{
	"go.mod": true, "package.json": true, "package-lock.json": true,
	"poetry.lock": true, "uv.lock": true, "pom.xml": true, "gradle.lockfile": true,
	"Cargo.lock": true,
}

// IsManifest reports whether a base name is a dependency manifest/lockfile.
func IsManifest(base string) bool {
	if manifestNames[base] {
		return true
	}
	if strings.HasSuffix(base, ".lockfile") { // gradle per-configuration lockfiles
		return true
	}
	return strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt")
}

// IsDockerfile reports Dockerfile / Containerfile names.
func IsDockerfile(base string) bool {
	b := strings.ToLower(base)
	return b == "dockerfile" || b == "containerfile" || strings.HasPrefix(b, "dockerfile.") || strings.HasSuffix(b, ".dockerfile")
}

// Walk enumerates root.
func Walk(root string, opts Options) (*Result, error) {
	if opts.MaxFileSize <= 0 {
		opts.MaxFileSize = 2 << 20
	}
	if opts.MaxFiles <= 0 {
		opts.MaxFiles = 200000
	}
	root, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return nil, errors.New("scan root is not a directory: " + root)
	}
	res := &Result{Skipped: map[string]int{}, Uncovered: map[string]int{}}
	ig := &ignorer{off: opts.NoGitignore}
	for _, g := range opts.Exclude {
		ig.add("", g)
	}
	ig.loadFile(root, "")

	errStop := errors.New("stop")
	walkErr := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			res.Skipped["unreadable"]++
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if rel == "." {
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			res.Skipped["symlink"]++
			return nil
		}
		if d.IsDir() {
			if skipDirs[d.Name()] || ig.ignored(rel, true) {
				return fs.SkipDir
			}
			ig.loadFile(p, rel)
			return nil
		}
		if !d.Type().IsRegular() {
			res.Skipped["special"]++
			return nil
		}
		res.Seen++
		if ig.ignored(rel, false) {
			res.Skipped["ignored"]++
			return nil
		}
		base := d.Name()
		var f File
		switch {
		case IsManifest(base):
			f = File{Kind: KindManifest}
		case IsDockerfile(base):
			f = File{Kind: KindDockerfile}
		case material.IsCandidate(base):
			f = File{Kind: KindMaterial}
		case strings.EqualFold(filepath.Ext(base), ".xml"):
			f = File{Kind: KindXML}
		default:
			ext := strings.ToLower(filepath.Ext(base))
			lang, ok := sourceExt[ext]
			if !ok {
				if ul, ok := uncoveredExt[ext]; ok {
					res.Uncovered[ul]++
				}
				return nil
			}
			if strings.HasSuffix(base, ".d.ts") {
				return nil
			}
			f = File{Kind: KindSource, Lang: lang}
		}
		info, ierr := d.Info()
		if ierr != nil {
			res.Skipped["unreadable"]++
			return nil
		}
		if info.Size() > opts.MaxFileSize {
			res.Skipped["too-large"]++
			return nil
		}
		f.Abs, f.Rel, f.Size = p, rel, info.Size()
		f.Context = ClassifyContext(rel)
		res.Files = append(res.Files, f)
		if len(res.Files) >= opts.MaxFiles {
			res.Truncated = true
			return errStop
		}
		return nil
	})
	if walkErr != nil && !errors.Is(walkErr, errStop) {
		return nil, walkErr
	}
	sort.Slice(res.Files, func(i, j int) bool { return res.Files[i].Rel < res.Files[j].Rel })
	return res, nil
}

var (
	vendorSeg = map[string]bool{"vendor": true, "third_party": true, "thirdparty": true, "third-party": true,
		"external": true, "extern": true, "node_modules": true, "bower_components": true, "deps": true}
	testSeg = map[string]bool{"test": true, "tests": true, "testing": true, "__tests__": true, "testdata": true,
		"fixtures": true, "fixture": true, "spec": true, "specs": true, "mocks": true, "__mocks__": true,
		"testutil": true, "testutils": true, "bench": true, "benchmark": true, "benchmarks": true,
		"e2e": true, "integration-tests": true, "test-data": true}
	docsSeg = map[string]bool{"docs": true, "doc": true, "documentation": true, "examples": true,
		"example": true, "samples": true, "sample": true, "demo": true, "demos": true,
		"tutorial": true, "tutorials": true, "_examples": true}
	genSeg  = map[string]bool{"dist": true, "generated": true, "gen-src": true}
	testRes = regexp.MustCompile(`(_test\.go|_test\.py|^test_.*\.py|^conftest\.py|\.(test|spec)\.(js|jsx|ts|tsx|mjs|cjs)|Tests?\.java|IT\.java|(?:^|[_-])(?:tests?|bench)(?:[_-]\w*)?\.(?:c|cc|cpp|cxx|h|hh|hpp))$`)
	genRes  = regexp.MustCompile(`(\.pb\.go|_pb2(_grpc)?\.py|\.pb\.(cc|h)|\.min\.js|\.bundle\.js|_generated\.go|\.gen\.go)$`)
)

// ClassifyContext tags a relative path by path rules. Content-based
// generated detection ("Code generated ... DO NOT EDIT") is done by the
// pipeline, which has the file contents.
func ClassifyContext(rel string) model.Context {
	segs := strings.Split(rel, "/")
	dirs, base := segs[:len(segs)-1], segs[len(segs)-1]
	// Maven/Gradle layout: directories under src/main/ are package names
	// (com/example/..., org/acme/external/...), not vendor, docs or tests.
	scope := dirs
	for i := 0; i+1 < len(dirs); i++ {
		if strings.EqualFold(dirs[i], "src") && strings.EqualFold(dirs[i+1], "main") {
			scope = dirs[:i]
			break
		}
	}
	for _, s := range scope {
		if vendorSeg[strings.ToLower(s)] {
			return model.CtxVendor
		}
	}
	if genRes.MatchString(base) {
		return model.CtxGenerated
	}
	for _, s := range scope {
		if genSeg[strings.ToLower(s)] {
			return model.CtxGenerated
		}
	}
	if testRes.MatchString(base) {
		return model.CtxTest
	}
	for _, s := range scope {
		if testSeg[strings.ToLower(s)] {
			return model.CtxTest
		}
	}
	for _, s := range scope {
		if docsSeg[strings.ToLower(s)] {
			return model.CtxDocs
		}
	}
	return model.CtxProd
}

// ---- .gitignore subset: globs, **, anchoring, trailing /, negation ----

type ignRule struct {
	re     *regexp.Regexp
	neg    bool
	dirOnl bool
}

type ignorer struct {
	rules []ignRule
	off   bool // NoGitignore
}

// Limits on .gitignore input from an untrusted tree: each rule is matched
// against every path, so rules x files must stay bounded.
const (
	maxGitignoreBytes = 256 << 10
	maxIgnoreRules    = 5000
)

func (ig *ignorer) loadFile(dirAbs, dirRel string) {
	if ig.off {
		return
	}
	b, err := fsutil.ReadRegular(filepath.Join(dirAbs, ".gitignore"), maxGitignoreBytes)
	if err != nil {
		return // missing, a symlink, a device or oversized: not honoured
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() && len(ig.rules) < maxIgnoreRules {
		ig.add(dirRel, sc.Text())
	}
}

func (ig *ignorer) add(base, line string) {
	line = strings.TrimRight(line, " \t\r")
	if line == "" || strings.HasPrefix(line, "#") {
		return
	}
	r := ignRule{}
	if strings.HasPrefix(line, "!") {
		r.neg, line = true, line[1:]
	}
	if strings.HasSuffix(line, "/") {
		r.dirOnl, line = true, strings.TrimSuffix(line, "/")
	}
	anchored := strings.Contains(line, "/")
	line = strings.TrimPrefix(line, "/")
	if line == "" {
		return
	}
	re := GlobToRegexp(line)
	prefix := ""
	if base != "" {
		prefix = regexp.QuoteMeta(base) + "/"
	}
	expr := "^" + prefix + "(?:.*/)?" + re + "$"
	if anchored {
		expr = "^" + prefix + re + "$"
	}
	c, err := regexp.Compile(expr)
	if err != nil {
		return // a malformed pattern in a scanned repo is skipped, never fatal
	}
	r.re = c
	ig.rules = append(ig.rules, r)
}

func (ig *ignorer) ignored(rel string, isDir bool) bool {
	out := false
	for _, r := range ig.rules {
		if r.dirOnl && !isDir {
			continue
		}
		if r.re.MatchString(rel) {
			out = !r.neg
		}
	}
	return out
}

// GlobToRegexp converts a gitignore-style glob (without anchors) to a
// regular expression body. ** matches across directories.
func GlobToRegexp(g string) string {
	var b strings.Builder
	for i := 0; i < len(g); i++ {
		c := g[i]
		switch c {
		case '*':
			if i+1 < len(g) && g[i+1] == '*' {
				i++
				if i+1 < len(g) && g[i+1] == '/' {
					i++
					b.WriteString("(?:.*/)?")
				} else {
					b.WriteString(".*")
				}
			} else {
				b.WriteString("[^/]*")
			}
		case '?':
			b.WriteString("[^/]")
		case '[':
			// A character class is passed through only when it is valid on
			// its own; anything else is a literal '[' (never a panic).
			j := strings.IndexByte(g[i:], ']')
			cls := ""
			if j > 1 {
				inner := g[i+1 : i+j]
				if strings.HasPrefix(inner, "!") {
					inner = "^" + inner[1:] // gitignore negation
				}
				if !strings.Contains(inner, "/") {
					if _, err := regexp.Compile("[" + inner + "]"); err == nil {
						cls = "[" + inner + "]"
					}
				}
			}
			if cls != "" {
				b.WriteString(cls)
				i += j
			} else {
				b.WriteString(`\[`)
			}
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	return b.String()
}

// MatchGlob reports whether rel matches a root-relative glob; a glob
// without a slash matches the base name at any depth, and a glob naming a
// directory matches everything below it.
func MatchGlob(glob, rel string) bool {
	glob = strings.TrimSuffix(glob, "/")
	anchored := strings.Contains(glob, "/")
	glob = strings.TrimPrefix(glob, "/")
	body := GlobToRegexp(glob)
	expr := "^(?:.*/)?" + body + "(?:/.*)?$"
	if anchored {
		expr = "^" + body + "(?:/.*)?$"
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return false
	}
	return re.MatchString(path.Clean(rel))
}
