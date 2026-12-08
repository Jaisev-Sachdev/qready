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
	gen := &genScripts{byDir: map[string][]string{}, read: map[string][]byte{}}
	dirNames := map[string]bool{} // lower-cased names of the directories walked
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
			dirNames[strings.ToLower(d.Name())] = true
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
		if isScript(base) {
			dir := path.Dir(rel)
			gen.byDir[dir] = append(gen.byDir[dir], p)
		}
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
	for i := range res.Files {
		f := &res.Files[i]
		if f.Context != model.CtxProd {
			continue
		}
		switch {
		case f.Kind == KindMaterial && gen.mints(path.Dir(f.Rel)):
			f.Context = model.CtxTest
		case isGoFile(path.Base(f.Rel)) && inGoHelperDir(f.Rel, dirNames):
			f.Context = model.CtxTest
		}
	}
	sort.Slice(res.Files, func(i, j int) bool { return res.Files[i].Rel < res.Files[j].Rel })
	return res, nil
}

// ---- generated test material ----

// certCmd is a command that makes certificates or certificate requests:
// openssl req, x509 and ca, keytool, cfssl, certtool and step. "openssl
// ca" must be followed by a space: "apt-get install openssl
// ca-certificates" makes nothing.
var certCmd = regexp.MustCompile(`(?:\bopenssl|\$\{?OPENSSL\}?)\s+(req|x509|ca)(?:\s|$)` +
	`|\b(keytool)\b` +
	`|\bcfssl\s+(gencert|selfsign|sign|genkey)\b` +
	`|\b(certtool)\b` +
	`|\bstep\s+certificate\s+(create)\b`)

// Options read in the rest of a command's line.
var (
	optX509     = regexp.MustCompile(`\s-x509\b`)
	optSignReq  = regexp.MustCompile(`\s-(?:req|signkey)\b`)
	optGencert  = regexp.MustCompile(`\s-gencert\b`)
	optCertreq  = regexp.MustCompile(`\s-certreq\b`)
	optInitCA   = regexp.MustCompile(`\s-initca\b`)
	optSelfSign = regexp.MustCompile(`\s--generate-self-signed\b`)
	optGenCert  = regexp.MustCompile(`\s--generate-certificate\b`)
	optGenReq   = regexp.MustCompile(`\s--generate-request\b`)
	optStepCSR  = regexp.MustCompile(`\s--csr\b`)
	optStepCA   = regexp.MustCompile(`\s--ca\b`)
)

// certOps is what a script does with certificates.
type certOps struct {
	issues   bool // self-signs one: openssl req -x509, cfssl selfsign
	signs    bool // signs one with a key of its own: openssl x509 -req, openssl ca, keytool -gencert
	requests bool // makes a request for a CA to sign: openssl req without -x509, keytool -certreq
}

// scriptCertOps classifies each certificate command of a script by its
// options on the same line (continuation lines joined).
func scriptCertOps(src []byte) certOps {
	var ops certOps
	for _, line := range bytes.Split(joinLines(src), []byte("\n")) {
		ms := certCmd.FindAllSubmatchIndex(line, -1)
		for k, m := range ms {
			end := len(line)
			if k+1 < len(ms) {
				end = ms[k+1][0]
			}
			seg := line[m[0]:end]
			group := func(i int) string {
				if m[2*i] < 0 {
					return ""
				}
				return string(line[m[2*i]:m[2*i+1]])
			}
			switch {
			case group(1) == "req" && optX509.Match(seg):
				ops.issues = true
			case group(1) == "req":
				ops.requests = true
			case group(1) == "x509" && optSignReq.Match(seg), group(1) == "ca":
				ops.signs = true
			case group(2) != "": // keytool: -genkeypair only writes a placeholder self-signed certificate
				ops.signs = ops.signs || optGencert.Match(seg)
				ops.requests = ops.requests || optCertreq.Match(seg)
			case group(3) == "selfsign", group(3) != "" && optInitCA.Match(seg):
				ops.issues = true
			case group(3) == "genkey":
				ops.requests = true
			case group(3) != "": // gencert, sign
				ops.signs = true
			case group(4) != "": // certtool
				ops.issues = ops.issues || optSelfSign.Match(seg)
				ops.signs = ops.signs || optGenCert.Match(seg)
				ops.requests = ops.requests || optGenReq.Match(seg)
			case group(5) != "" && optStepCSR.Match(seg):
				ops.requests = true
			case group(5) != "" && optStepCA.Match(seg):
				ops.signs = true
			case group(5) != "":
				ops.issues = true
			}
		}
	}
	return ops
}

// mints reports whether a script makes certificates itself. It does when
// it signs one with a key of its own, or self-signs one and makes no
// request for a CA. A script that makes keys and requests is how
// production keys are made, with the certificate issued by a CA outside
// the repository: openssl genrsa and req -new, or keytool -genkeypair
// (whose self-signed certificate is a placeholder) and -certreq.
func (o certOps) mints() bool {
	return o.signs || o.issues && !o.requests
}

// maxScriptBytes caps how much of a script is read; wolfSSL's
// certs/renewcerts.sh, among the largest, is about 40 KB.
const maxScriptBytes = 256 << 10

// isScript is a file that may be a shell, PowerShell, batch, Python, Perl
// or Ruby script, or a makefile. A file without an extension (rustls's
// bogo/regen-certs) counts only if it starts with "#!", which is checked
// before it is read; a key (id_rsa) or a Dockerfile never counts: a
// Dockerfile's commands make files inside an image, not the files of the
// repository.
func isScript(base string) bool {
	if material.IsCandidate(base) || IsDockerfile(base) {
		return false
	}
	switch strings.ToLower(path.Ext(base)) {
	case ".sh", ".bash", ".zsh", ".ksh", ".ps1", ".bat", ".cmd", ".py", ".pl", ".rb", ".mk", "":
		return true
	}
	return false
}

// needsShebang is an extensionless script candidate other than a makefile.
func needsShebang(base string) bool {
	if path.Ext(base) != "" {
		return false
	}
	switch strings.ToLower(base) {
	case "makefile", "gnumakefile":
		return false
	}
	return true
}

// genScripts finds the scripts that issue certificates. Scripts
// are read lazily, at most once, and only for directories that hold a
// key or certificate file still classed as production.
type genScripts struct {
	byDir map[string][]string // slash-separated dir relative to root ("." for root) -> script paths
	read  map[string][]byte   // script path -> its content if it issues certificates, else nil
}

func (g *genScripts) generators(dir string) [][]byte {
	var out [][]byte
	for _, p := range g.byDir[dir] {
		b, done := g.read[p]
		if !done {
			if !needsShebang(path.Base(filepath.ToSlash(p))) || hasShebang(p) {
				src, err := fsutil.ReadRegular(p, maxScriptBytes)
				if err == nil && bytes.IndexByte(src, 0) < 0 && scriptCertOps(src).mints() {
					b = src
				}
			}
			g.read[p] = b
		}
		if b != nil {
			out = append(out, b)
		}
	}
	return out
}

func hasShebang(p string) bool {
	head, err := fsutil.ReadHead(p, 2)
	return err == nil && string(head) == "#!"
}

// joinLines joins lines continued by a trailing backslash, so that an
// option on a line of its own (-x509 below "openssl req -nodes \") is part
// of its command.
func joinLines(src []byte) []byte {
	src = bytes.ReplaceAll(src, []byte("\\\r\n"), []byte(" "))
	return bytes.ReplaceAll(src, []byte("\\\n"), []byte(" "))
}

// mints reports whether the keys and certificates in dir were issued by a
// script of the repository: one in dir itself, or one in its parent that
// names dir as a relative path ("1024/" in wolfSSL's certs/renewcerts.sh,
// "keys/" in rustls's bogo/regen-certs). Production certificates are
// issued by a CA outside the repository; they are not issued next to
// their files by openssl req -x509.
func (g *genScripts) mints(dir string) bool {
	if len(g.generators(dir)) > 0 {
		return true
	}
	if dir == "." {
		return false
	}
	name := path.Base(dir)
	for _, b := range g.generators(path.Dir(dir)) {
		if namesRelDir(b, name) {
			return true
		}
	}
	return false
}

// namesRelDir reports whether script names dir+"/" as a path relative to
// the script's directory: at the start of a word ("1024/", "./1024/",
// "-out=keys/x"), not inside a longer path ("/etc/ssl/certs/",
// "certs/frodokem/", "../keys/").
func namesRelDir(script []byte, dir string) bool {
	needle := []byte(dir + "/")
	for off := 0; ; {
		i := bytes.Index(script[off:], needle)
		if i < 0 {
			return false
		}
		i += off
		if pathStart(script, i) || i >= 2 && script[i-1] == '/' && script[i-2] == '.' && pathStart(script, i-2) {
			return true
		}
		off = i + 1
	}
}

// pathStart reports whether a path can start at script[i]: at the start
// of the script or after a space, quote, '=' or '('.
func pathStart(script []byte, i int) bool {
	if i == 0 {
		return true
	}
	switch script[i-1] {
	case ' ', '\t', '\n', '\r', '"', '\'', '=', '(':
		return true
	}
	return false
}

var (
	vendorSeg = map[string]bool{"vendor": true, "third_party": true, "thirdparty": true, "third-party": true,
		"external": true, "extern": true, "node_modules": true, "bower_components": true, "deps": true}
	testSeg = map[string]bool{"test": true, "tests": true, "testing": true, "__tests__": true, "testdata": true,
		"fixtures": true, "fixture": true, "spec": true, "specs": true, "mocks": true, "__mocks__": true,
		"testutil": true, "testutils": true, "bench": true, "benchmark": true, "benchmarks": true,
		"e2e": true, "integration-tests": true, "test-data": true,
		// Test suites (Keycloak's testsuite/), regression and fuzz harnesses
		// (OpenSSH's regress/) and test vectors (pyca's vectors/): none of
		// it ships. ci/ is not here: release images and signing scripts
		// live there too.
		"testsuite": true, "testsuites": true, "regress": true, "fuzz": true, "fuzzing": true,
		"fuzzer": true, "fuzzers": true, "vectors": true}
	docsSeg = map[string]bool{"docs": true, "doc": true, "documentation": true, "examples": true,
		"example": true, "samples": true, "sample": true, "demo": true, "demos": true,
		"tutorial": true, "tutorials": true, "_examples": true}
	// A directory whose name is several words joined by '-', '_' or '.'
	// is test or docs by its first or last word: test-ca, test_certs,
	// unit-tests, oss-fuzz, cryptography_vectors; example_keys,
	// rust-examples. A test word in the middle (ab-test-service) does not
	// count.
	testFirstWord = map[string]bool{"test": true, "tests": true, "testing": true, "fuzz": true}
	testLastWord  = map[string]bool{"test": true, "tests": true, "fuzz": true, "vectors": true}
	// ab-test, a-b-test, split-test, speed-test: a product feature named
	// test, not a test.
	featureTestWord = map[string]bool{"ab": true, "split": true, "speed": true}
	docsFirstWord   = map[string]bool{"example": true, "examples": true, "sample": true, "samples": true}
	// demo-gateway may be a gateway; ssh-auth-none-demo is a demo.
	docsLastWord = map[string]bool{"example": true, "examples": true, "sample": true, "samples": true, "demo": true, "demos": true}
	// Words that end in "test" but do not name a Go test-helper package.
	notGoTestPkg = map[string]bool{"attest": true, "contest": true, "latest": true, "protest": true}
	// A key or certificate file named as a test one: test-file.crt,
	// cosign-test.pub, test-user@localhost.p12.
	materialTestWord = map[string]bool{"test": true, "tests": true, "testing": true}
	genSeg           = map[string]bool{"dist": true, "generated": true, "gen-src": true}
	testRes          = regexp.MustCompile(`(_test\.go|_test\.py|^test_.*\.py|-tests?\.py|^tests\.py|^tests?-[\w-]+\.py|^conftest\.py|\.(test|spec)\.(js|jsx|ts|tsx|mjs|cjs)|Tests?\.java|IT\.java|(?:^|[_-])(?:tests?|bench)(?:[_-]\w*)?\.(?:c|cc|cpp|cxx|h|hh|hpp))$`)
	genRes           = regexp.MustCompile(`(\.pb\.go|_pb2(_grpc)?\.py|\.pb\.(cc|h)|\.min\.js|\.bundle\.js|_generated\.go|\.gen\.go)$`)
)

// words splits a lower-cased name at every character that is not a letter
// or digit.
func words(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9')
	})
}

// joinedWords splits a directory name at '-', '_' and '.' only; nil when
// it is a single word.
func joinedWords(s string) []string {
	w := strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return r == '-' || r == '_' || r == '.' })
	if len(w) < 2 {
		return nil
	}
	return w
}

func isTestDir(s string) bool {
	if testSeg[strings.ToLower(s)] {
		return true
	}
	w := joinedWords(s)
	if w == nil {
		return false
	}
	if testFirstWord[w[0]] {
		return true
	}
	n := len(w)
	if !testLastWord[w[n-1]] {
		return false
	}
	ab := n >= 3 && w[n-3] == "a" && w[n-2] == "b" // a-b-test
	return !featureTestWord[w[n-2]] && !ab
}

func isDocsDir(s string) bool {
	if docsSeg[strings.ToLower(s)] {
		return true
	}
	w := joinedWords(s)
	return w != nil && (docsFirstWord[w[0]] || docsLastWord[w[len(w)-1]])
}

func isGoFile(base string) bool {
	return strings.HasSuffix(base, ".go") || base == "go.mod" || base == "go.sum" || base == "go.work"
}

// isGoIgnoredDir is a directory the go tool leaves out of the module's
// packages: a leading '_' (see `go help packages`).
func isGoIgnoredDir(s string) bool {
	return strings.HasPrefix(s, "_")
}

// inGoHelperDir reports whether rel is under a Go test-helper package:
// a directory named after another directory of the tree plus "test", the
// convention of net/http/httptest, age's tag/internal/tagtest and
// tailscale's tempfork/sshtest. A name ending in "test" with no such
// directory (selftest, speedtest, loadtest) says nothing.
func inGoHelperDir(rel string, dirNames map[string]bool) bool {
	segs := strings.Split(rel, "/")
	for _, s := range segs[:len(segs)-1] {
		l := strings.ToLower(s)
		x, ok := strings.CutSuffix(l, "test")
		if ok && x != "" && !notGoTestPkg[l] && dirNames[x] {
			return true
		}
	}
	return false
}

func hasWord(s string, set map[string]bool) bool {
	for _, w := range words(s) {
		if set[w] {
			return true
		}
	}
	return false
}

// ClassifyContext tags a relative path by path rules. Walk also marks key
// and certificate files that a script next to them issues, and Go files
// in test-helper packages, as test: both need the rest of the tree.
// Content-based detection (a "Code generated ... DO NOT EDIT" header, a
// certificate whose subject or issuer says test, a Dockerfile that says
// it is not for production) is done by the pipeline, which has the file
// contents.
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
		if isTestDir(s) {
			return model.CtxTest
		}
	}
	if isGoFile(base) {
		for _, s := range scope {
			if isGoIgnoredDir(s) {
				return model.CtxTest
			}
		}
	}
	if material.IsCandidate(base) && hasWord(base, materialTestWord) {
		return model.CtxTest
	}
	for _, s := range scope {
		if isDocsDir(s) {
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
