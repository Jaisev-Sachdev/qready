package posture

// Dockerfile posture: which OpenSSL / OpenSSH the runtime image ships, from
// the final stage's base image (data/images.yaml) or explicit package pins.
// Only the final stage (and the stages it is built FROM) is the runtime;
// build stages are ignored. Nothing is pulled or executed.

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/Jaisev-Sachdev/qready/data"
	"github.com/Jaisev-Sachdev/qready/internal/detect"
	"github.com/Jaisev-Sachdev/qready/internal/model"
	"gopkg.in/yaml.v3"
)

type dockerDistro struct {
	ID       string `yaml:"id"`
	Label    string `yaml:"label"`
	OpenSSL  string `yaml:"openssl"`
	OpenSSH  string `yaml:"openssh"`
	Source   string `yaml:"source"`
	Verified bool   `yaml:"verified"`
}

type dockerImageRule struct {
	Match  string `yaml:"match"`
	Distro string `yaml:"distro"`
}

// dockerRuntime is a language runtime or proxy whose TLS does not come from
// the distro's libssl (Node's bundled OpenSSL, Java's JSSE, Go's crypto/tls,
// Envoy's BoringSSL). For its images the runtime version decides the default
// key exchange, not the distro.
type dockerRuntime struct {
	ID    string `yaml:"id"`
	Label string `yaml:"label"`
	Stack string `yaml:"stack"`
	// Images are globs over the normalised reference. "{v}" in a pattern
	// captures the runtime version from the image name
	// (gcr.io/distroless/nodejs{v}-*); otherwise it is read from the tag.
	Images []string `yaml:"images"`
	// Since is the first version from which every release offers hybrid
	// ML-KEM by default. Lines lists older release lines that gained it
	// mid-line: line prefix ("22", "1.38") -> first version in that line.
	Since string            `yaml:"since"`
	Lines map[string]string `yaml:"lines"`
	// Override names the settings that disable or narrow the default.
	Override string `yaml:"override"`
	// Defer names another resolver that owns this runtime's posture ("go":
	// the go.mod resolver); the image then only stops the distro's OpenSSL
	// from being credited or blamed.
	Defer    string `yaml:"defer"`
	Source   string `yaml:"source"`
	Verified bool   `yaml:"verified"`
	pats     []*regexp.Regexp
}

type dockerImageDB struct {
	AsOf     string            `yaml:"as_of"`
	Sources  map[string]string `yaml:"sources"`
	Distros  []dockerDistro    `yaml:"distros"`
	Images   []dockerImageRule `yaml:"images"`
	Runtimes []dockerRuntime   `yaml:"runtimes"`
	byID     map[string]*dockerDistro
}

var (
	dockerDBOnce sync.Once
	dockerDB     *dockerImageDB
	dockerDBErr  error
)

func dockerLoadDB() (*dockerImageDB, error) {
	dockerDBOnce.Do(func() {
		b, err := data.FS.ReadFile("images.yaml")
		if err != nil {
			dockerDBErr = err
			return
		}
		dockerDB, dockerDBErr = dockerParseDB(b)
	})
	return dockerDB, dockerDBErr
}

func dockerParseDB(b []byte) (*dockerImageDB, error) {
	db := &dockerImageDB{}
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(db); err != nil {
		return nil, fmt.Errorf("images.yaml: %w", err)
	}
	db.byID = map[string]*dockerDistro{}
	for i := range db.Distros {
		db.byID[db.Distros[i].ID] = &db.Distros[i]
	}
	for _, r := range db.Images {
		if db.byID[r.Distro] == nil {
			return nil, fmt.Errorf("images.yaml: %s refers to unknown distro %q", r.Match, r.Distro)
		}
	}
	for i := range db.Runtimes {
		rt := &db.Runtimes[i]
		if rt.Defer == "" && rt.Since == "" && len(rt.Lines) == 0 {
			return nil, fmt.Errorf("images.yaml: runtime %s needs since, lines or defer", rt.ID)
		}
		if rt.Since != "" && runtimeVersion(rt.Since) == nil {
			return nil, fmt.Errorf("images.yaml: runtime %s: bad since %q", rt.ID, rt.Since)
		}
		for k, v := range rt.Lines {
			if runtimeVersion(k) == nil || runtimeVersion(v) == nil {
				return nil, fmt.Errorf("images.yaml: runtime %s: bad line %q: %q", rt.ID, k, v)
			}
		}
		for _, p := range rt.Images {
			rt.pats = append(rt.pats, dockerRuntimePattern(p))
		}
	}
	return db, nil
}

// dockerRuntimePattern compiles a runtime image glob; "{v}" captures a
// dotted version.
func dockerRuntimePattern(glob string) *regexp.Regexp {
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(glob); i++ {
		switch {
		case strings.HasPrefix(glob[i:], "{v}"):
			b.WriteString(`(\d+(?:\.\d+)*)`)
			i += 2
		case glob[i] == '*':
			b.WriteString(".*")
		case glob[i] == '?':
			b.WriteString(".")
		default:
			b.WriteString(regexp.QuoteMeta(glob[i : i+1]))
		}
	}
	b.WriteString("$")
	return regexp.MustCompile(b.String())
}

// dockerRuntimeFor returns the runtime whose images match the normalised
// ref, and its version from the image name or else the tag ("" if neither
// carries one: node:lts, node:latest).
func (db *dockerImageDB) dockerRuntimeFor(ref string) (*dockerRuntime, string) {
	for i := range db.Runtimes {
		for _, re := range db.Runtimes[i].pats {
			m := re.FindStringSubmatch(ref)
			if m == nil {
				continue
			}
			if len(m) > 1 && m[1] != "" {
				return &db.Runtimes[i], m[1]
			}
			return &db.Runtimes[i], tagVersion(ref)
		}
	}
	return nil, ""
}

var reTagVersion = regexp.MustCompile(`^v?(\d+(?:\.\d+){0,2})(?:[^.\d]|$)`)

// runtimeVersion parses "22", "22.20" or "v22.20.0-alpine" into its numeric
// parts, or nil.
func runtimeVersion(s string) []int {
	m := reTagVersion.FindStringSubmatch(s)
	if m == nil {
		return nil
	}
	var out []int
	for _, p := range strings.Split(m[1], ".") {
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil
		}
		out = append(out, n)
	}
	return out
}

// tagVersion is the version at the start of a normalised ref's tag
// ("node:22.20.0-bookworm" -> "22.20.0"), or "".
func tagVersion(ref string) string {
	tag := ref[strings.LastIndex(ref, ":")+1:]
	if m := reTagVersion.FindStringSubmatch(tag); m != nil {
		return m[1]
	}
	return ""
}

// cmpVersion compares a with b. ok is false when a is a less precise prefix
// of b, so the order can't be told (tag "22" against 22.20.0); missing parts
// count as zero otherwise ("22.20" == 22.20.0).
func cmpVersion(a, b []int) (c int, ok bool) {
	for i := range b {
		if i >= len(a) {
			for _, x := range b[i:] {
				if x != 0 {
					return 0, false
				}
			}
			return 0, true
		}
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1, true
			}
			return 1, true
		}
	}
	return 0, true
}

type rtVerdict int

const (
	rtUnknown rtVerdict = iota // no version, or too imprecise to tell
	rtNo                       // this version has no hybrid default
	rtYes                      // this version has a hybrid default
	rtMoving                   // a moving line tag ("node:22") whose current releases have it
)

// hybridDefault decides whether runtime version v (as written in the image
// reference) offers hybrid ML-KEM by default; threshold is the version that
// decided it, for the message ("22.20.0+").
func (rt *dockerRuntime) hybridDefault(v []int) (verdict rtVerdict, threshold string) {
	if len(v) == 0 {
		return rtUnknown, ""
	}
	sinceOK := true
	if rt.Since != "" {
		c, ok := cmpVersion(v, runtimeVersion(rt.Since))
		if ok && c >= 0 {
			return rtYes, rt.Since + "+"
		}
		sinceOK = ok
	}
	// the longest line prefix that v starts with
	bestKey, bestLen := "", 0
	for k := range rt.Lines {
		kp := runtimeVersion(k)
		if len(kp) <= bestLen || len(v) < len(kp) {
			continue
		}
		match := true
		for i := range kp {
			if v[i] != kp[i] {
				match = false
				break
			}
		}
		if match {
			bestKey, bestLen = k, len(kp)
		}
	}
	if bestKey != "" {
		first := rt.Lines[bestKey]
		c, ok := cmpVersion(v, runtimeVersion(first))
		switch {
		case !ok:
			return rtMoving, first + "+"
		case c >= 0:
			return rtYes, first + "+"
		default:
			return rtNo, first + "+"
		}
	}
	if !sinceOK {
		// a tag less precise than since (caddy:2 against 2.10): the line's
		// current releases are past since
		return rtMoving, rt.Since + "+"
	}
	return rtNo, rt.firstVersions()
}

// firstVersions lists every threshold, oldest first, naming the line of a
// mid-line one ("22.20.0+ in 22.x, 24.5.0+ in 24.x, 25+").
func (rt *dockerRuntime) firstVersions() string {
	keys := make([]string, 0, len(rt.Lines))
	for k := range rt.Lines {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		c, _ := cmpVersion(runtimeVersion(rt.Lines[keys[i]]), runtimeVersion(rt.Lines[keys[j]]))
		return c < 0
	})
	var parts []string
	for _, k := range keys {
		parts = append(parts, rt.Lines[k]+"+ in "+k+".x")
	}
	if rt.Since != "" {
		parts = append(parts, rt.Since+"+")
	}
	return strings.Join(parts, ", ")
}

// dockerLookup maps a normalised image reference to its distro.
func (db *dockerImageDB) dockerLookup(ref string) *dockerDistro {
	for _, r := range db.Images {
		if dockerGlob(r.Match, ref) {
			return db.byID[r.Distro]
		}
	}
	return nil
}

// dockerGlob: * matches any run of characters (including '/'), ? one char.
func dockerGlob(pat, s string) bool {
	p, i := 0, 0
	star, mark := -1, 0
	for i < len(s) {
		switch {
		case p < len(pat) && (pat[p] == '?' || pat[p] == s[i]):
			p++
			i++
		case p < len(pat) && pat[p] == '*':
			star, mark = p, i
			p++
		case star >= 0:
			p = star + 1
			mark++
			i = mark
		default:
			return false
		}
	}
	for p < len(pat) && pat[p] == '*' {
		p++
	}
	return p == len(pat)
}

// dockerNormRef lower-cases, strips the digest, docker.io/ and library/,
// and adds the implicit :latest tag. It returns "" for scratch.
func dockerNormRef(ref string) string {
	ref = strings.ToLower(strings.TrimSpace(ref))
	if i := strings.Index(ref, "@"); i >= 0 {
		ref = ref[:i]
	}
	for _, p := range []string{"docker.io/", "index.docker.io/", "registry-1.docker.io/", "mirror.gcr.io/"} {
		ref = strings.TrimPrefix(ref, p)
	}
	ref = strings.TrimPrefix(ref, "library/")
	if ref == "" || ref == "scratch" {
		return ""
	}
	last := ref[strings.LastIndex(ref, "/")+1:]
	if !strings.Contains(last, ":") {
		ref += ":latest"
	}
	return ref
}

// ---- Dockerfile parsing ----

type dockerPhys struct {
	line int
	text string
}

type dockerInstr struct {
	cmd   string // upper-case instruction
	args  string // joined logical line after the instruction keyword
	line  int    // first physical line
	lines []dockerPhys
}

var (
	reDockerEscape = regexp.MustCompile(`(?i)^#\s*escape\s*=\s*([\\` + "`" + `])\s*$`)
	// A heredoc marker is a whole word (BuildKit: ^(\d*)<<(-?)([^<]*)$ on
	// each shell word), so $((1<<n)) and <<<"here-string" are not heredocs.
	reDockerHeredoc = regexp.MustCompile(`^\d*<<-?([^<\s]+)$`)
)

// dockerHeredocs returns the heredoc terminators of a RUN, COPY or ADD
// instruction (the only ones BuildKit reads heredocs for), in order.
func dockerHeredocs(cmd, args string) []string {
	if cmd != "RUN" && cmd != "COPY" && cmd != "ADD" {
		return nil
	}
	var out []string
	for _, w := range dockerFields(args) { // quotes are removed: <<"EOF" -> <<EOF
		if m := reDockerHeredoc.FindStringSubmatch(w); m != nil {
			out = append(out, m[1])
		}
	}
	return out
}

func dockerParse(src []byte) []dockerInstr {
	raw := strings.Split(strings.ReplaceAll(string(src), "\r\n", "\n"), "\n")
	escape := byte('\\')
	var out []dockerInstr
	var cur *dockerInstr
	var buf strings.Builder
	directives := true
	for i := 0; i < len(raw); i++ {
		n := i + 1
		line := raw[i]
		trim := strings.TrimSpace(line)
		if directives {
			if m := reDockerEscape.FindStringSubmatch(trim); m != nil {
				escape = m[1][0]
				continue
			}
			if !strings.HasPrefix(trim, "#") || trim == "" {
				directives = false
			}
		}
		if cur == nil {
			if trim == "" || strings.HasPrefix(trim, "#") {
				continue
			}
			cur = &dockerInstr{line: n}
			buf.Reset()
		} else if trim == "" || strings.HasPrefix(trim, "#") {
			continue // blank and comment lines inside a continuation are skipped
		}
		cur.lines = append(cur.lines, dockerPhys{line: n, text: line})
		r := strings.TrimRight(line, " \t")
		if len(r) > 0 && r[len(r)-1] == escape {
			buf.WriteString(r[:len(r)-1])
			buf.WriteByte(' ')
			continue
		}
		buf.WriteString(line)
		cmd, args, _ := strings.Cut(strings.TrimSpace(buf.String()), " ")
		cmd = strings.ToUpper(cmd)
		// heredocs: RUN <<EOF ... EOF (several are read one after another)
		for _, word := range dockerHeredocs(cmd, args) {
			for i+1 < len(raw) {
				i++
				cur.lines = append(cur.lines, dockerPhys{line: i + 1, text: raw[i]})
				if strings.TrimSpace(raw[i]) == word {
					break
				}
				args += "\n" + raw[i]
			}
		}
		cur.cmd, cur.args = cmd, strings.TrimSpace(args)
		out = append(out, *cur)
		cur = nil
	}
	if cur != nil && buf.Len() > 0 {
		cmd, args, _ := strings.Cut(strings.TrimSpace(buf.String()), " ")
		cur.cmd, cur.args = strings.ToUpper(cmd), strings.TrimSpace(args)
		out = append(out, *cur)
	}
	return out
}

var reDockerVar = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(?::?([-+])([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)`)

// dockerSubst expands $VAR, ${VAR}, ${VAR:-default} and ${VAR:+alt}.
// Unknown variables expand to "" (ok=false is returned so callers can skip).
func dockerSubst(s string, vars map[string]string) (string, bool) {
	ok := true
	out := reDockerVar.ReplaceAllStringFunc(s, func(m string) string {
		sm := reDockerVar.FindStringSubmatch(m)
		name, op, word := sm[1], sm[2], sm[3]
		if name == "" {
			name = sm[4]
		}
		v, set := vars[name]
		switch op {
		case "-":
			if !set || v == "" {
				return word
			}
			return v
		case "+":
			if set && v != "" {
				return word
			}
			return ""
		}
		if !set {
			ok = false
		}
		return v
	})
	return out, ok
}

// dockerKV parses ARG/ENV arguments: `A=1 B="2"`, or legacy `ENV A 1`.
// It returns the keys it set.
func dockerKV(cmd, args string, vars map[string]string, onlyIfUnset bool) (set []string) {
	args = strings.TrimSpace(args)
	if args == "" {
		return nil
	}
	if cmd == "ENV" && !strings.Contains(strings.Fields(args)[0], "=") {
		k, v, _ := strings.Cut(args, " ")
		vars[k] = strings.Trim(strings.TrimSpace(v), `"'`)
		return []string{k}
	}
	for _, f := range dockerFields(args) {
		k, v, hasV := strings.Cut(f, "=")
		if k == "" {
			continue
		}
		if !hasV {
			continue // ARG without default: value (if any) comes from a global ARG
		}
		if onlyIfUnset {
			if _, ok := vars[k]; ok {
				continue
			}
		}
		v, _ = dockerSubst(strings.Trim(v, `"'`), vars)
		vars[k] = v
		set = append(set, k)
	}
	return set
}

// dockerFields splits on whitespace outside quotes.
func dockerFields(s string) []string {
	var out []string
	var b strings.Builder
	var q byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case q != 0:
			if c == q {
				q = 0
			} else {
				b.WriteByte(c)
			}
		case c == '"' || c == '\'':
			q = c
		case c == ' ' || c == '\t' || c == '\n':
			if b.Len() > 0 {
				out = append(out, b.String())
				b.Reset()
			}
		default:
			b.WriteByte(c)
		}
	}
	if b.Len() > 0 {
		out = append(out, b.String())
	}
	return out
}

type dockerStage struct {
	name     string // AS name (lower-case)
	ref      string // raw image reference after substitution
	parent   int    // index of the stage this one is FROM, or -1
	fromLine int
	instrs   []dockerInstr
	vars     map[string]string // ARG and ENV values visible in the stage
	env      map[string]string // ENV values, inherited by FROM <this stage>
}

func dockerStages(instrs []dockerInstr) []dockerStage {
	global := map[string]string{}
	var stages []dockerStage
	for _, in := range instrs {
		switch in.cmd {
		case "ARG":
			if len(stages) == 0 {
				dockerKV("ARG", in.args, global, false)
			} else {
				st := &stages[len(stages)-1]
				// An ARG redeclared in a stage without a default inherits
				// the global value.
				for _, f := range dockerFields(in.args) {
					k, _, hasV := strings.Cut(f, "=")
					if !hasV {
						if v, ok := global[k]; ok {
							st.vars[k] = v
						}
					}
				}
				dockerKV("ARG", in.args, st.vars, false)
			}
		case "FROM":
			fields := dockerFields(in.args)
			var ref, name string
			for i := 0; i < len(fields); i++ {
				f := fields[i]
				if strings.HasPrefix(f, "--") {
					continue // --platform=...
				}
				if ref == "" {
					ref = f
					continue
				}
				if strings.EqualFold(f, "as") && i+1 < len(fields) {
					name = strings.ToLower(fields[i+1])
					break
				}
			}
			ref, ok := dockerSubst(ref, global)
			if !ok {
				ref = "" // unresolved ARG without default
			}
			st := dockerStage{name: name, ref: ref, parent: -1, fromLine: in.line, vars: map[string]string{}, env: map[string]string{}}
			for i := range stages {
				if stages[i].name != "" && stages[i].name == strings.ToLower(ref) {
					st.parent = i
				}
			}
			if idx, err := strconv.Atoi(ref); err == nil && idx >= 0 && idx < len(stages) {
				st.parent = idx
			}
			if st.parent >= 0 { // ENV is part of the image; ARG ends with its stage
				for k, v := range stages[st.parent].env {
					st.vars[k], st.env[k] = v, v
				}
			}
			stages = append(stages, st)
		default:
			if len(stages) == 0 {
				continue
			}
			st := &stages[len(stages)-1]
			if in.cmd == "ENV" {
				for _, k := range dockerKV("ENV", in.args, st.vars, false) {
					st.env[k] = st.vars[k]
				}
			}
			st.instrs = append(st.instrs, in)
		}
	}
	return stages
}

var (
	// openssl / libssl pins: apt (pkg=ver), apk (pkg=ver, pkg~ver, pkg~=ver),
	// dnf/yum/microdnf (pkg-ver), and openssl-X.Y.Z source tarballs.
	reDockerSSLPin = regexp.MustCompile(`(?i)(?:^|[\s'"])(openssl-libs|libssl3t64|libssl3|libssl1\.1|libssl-dev|libcrypto3|openssl3|openssl)(?:=|~=|~|>=|-)((?:\d+:)?\d+\.\d+[\w.~+:-]*)`)
	reDockerSSHPin = regexp.MustCompile(`(?i)(?:^|[\s'"])(openssh-server|openssh-client|openssh-sftp-server|openssh)(?:=|~=|~|>=|-)((?:\d+:)?\d+\.\d+[\w.~+:-]*)`)
	reDockerSSHPkg = regexp.MustCompile(`(?i)(?:^|\s)(openssh-server|openssh)(?:\s|$|['"])`)
	reDockerInst   = regexp.MustCompile(`(?i)\b(apt-get|apt|apk|dnf|yum|microdnf|zypper)\b[^&;|]*\b(install|add)\b`)
	reDockerMajMin = regexp.MustCompile(`^(?:\d+:)?(\d+)\.(\d+)`)
)

type dockerHit struct {
	version string // major.minor
	full    string
	line    int
	pkg     string
}

func dockerMajMin(v string) (string, int, int, bool) {
	m := reDockerMajMin.FindStringSubmatch(v)
	if m == nil {
		return "", 0, 0, false
	}
	a, _ := strconv.Atoi(m[1])
	b, _ := strconv.Atoi(m[2])
	return m[1] + "." + m[2], a, b, true
}

// dockerFindLine returns the physical line of the instruction containing s.
func dockerFindLine(in dockerInstr, s string) int {
	for _, p := range in.lines {
		if strings.Contains(p.text, s) {
			return p.line
		}
	}
	return in.line
}

func dockerScanRun(in dockerInstr, vars map[string]string, ssl, ssh **dockerHit, sshInstall *int) {
	text, _ := dockerSubst(in.args, vars)
	for _, m := range reDockerSSLPin.FindAllStringSubmatch(text, -1) {
		mm, _, _, ok := dockerMajMin(m[2])
		if !ok {
			continue
		}
		*ssl = &dockerHit{version: mm, full: m[2], pkg: m[1], line: dockerFindLine(in, m[1])}
	}
	for _, m := range reDockerSSHPin.FindAllStringSubmatch(text, -1) {
		mm, _, _, ok := dockerMajMin(m[2])
		if !ok {
			continue
		}
		*ssh = &dockerHit{version: mm, full: m[2], pkg: m[1], line: dockerFindLine(in, m[1])}
	}
	if reDockerInst.MatchString(text) && reDockerSSHPkg.MatchString(text) {
		m := reDockerSSHPkg.FindStringSubmatch(text)
		*sshInstall = dockerFindLine(in, m[1])
	}
}

func dockerVerAtLeast(mm string, major, minor int) bool {
	_, a, b, ok := dockerMajMin(mm)
	if !ok {
		return false
	}
	return a > major || (a == major && b >= minor)
}

// reNotForProduction is a header comment saying the image is not for
// production: "Not suitable for production use" (Synapse's
// editable.Dockerfile), "not for production", "do not use in production".
var reNotForProduction = regexp.MustCompile(`(?i)\bnot\s+(?:\w+\s+){0,2}for\s+production\b|\bdo\s+not\s+use\s+(?:\w+\s+){0,2}in\s+production\b`)

// DockerfileNotForProduction reports whether the comment block at the top
// of a Dockerfile, before its first instruction, says the image is not
// for production. A comment further down describes one stage, not the
// image, and is not read.
func DockerfileNotForProduction(src []byte) bool {
	var head strings.Builder
	for _, line := range strings.Split(string(src), "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" {
			continue
		}
		if !strings.HasPrefix(trim, "#") {
			break
		}
		head.WriteString(strings.TrimLeft(trim, "# \t"))
		head.WriteByte(' ')
	}
	text := head.String()
	for _, m := range reNotForProduction.FindAllStringIndex(text, -1) {
		if !reConditional.MatchString(sentenceAfter(text, m[1])) {
			return true
		}
	}
	return false
}

// reConditional is a condition after a "not for production" warning: "Do
// not use in production without changing the default credentials" warns
// about a production image; it does not say there is none.
var reConditional = regexp.MustCompile(`(?i)\b(?:without|unless|until|before|if)\b`)

// sentenceAfter is the rest of the sentence that text[i] is in.
func sentenceAfter(text string, i int) string {
	rest := text[i:]
	if j := strings.IndexAny(rest, ".!?;"); j >= 0 {
		rest = rest[:j]
	}
	return rest
}

// Dockerfile reports the runtime image's OpenSSL and OpenSSH posture.
func Dockerfile(rel string, src []byte) []model.Finding {
	db, err := dockerLoadDB()
	if err != nil {
		return nil
	}
	stages := dockerStages(dockerParse(src))
	if len(stages) == 0 {
		return nil
	}
	// runtime chain: final stage back through FROM <stage> parents
	var chain []int
	seen := map[int]bool{}
	for i := len(stages) - 1; i >= 0 && !seen[i]; i = stages[i].parent {
		seen[i] = true
		chain = append([]int{i}, chain...)
		if stages[i].parent < 0 {
			break
		}
	}
	root := stages[chain[0]]

	var ssl, ssh *dockerHit
	sshInstall := 0
	for _, idx := range chain {
		st := stages[idx]
		for _, in := range st.instrs {
			if in.cmd == "RUN" {
				dockerScanRun(in, st.vars, &ssl, &ssh, &sshInstall)
			}
		}
	}

	ref := dockerNormRef(root.ref)
	var distro *dockerDistro
	if ref != "" {
		distro = db.dockerLookup(ref)
	}
	conf := model.ConfMedium
	if distro != nil && !distro.Verified {
		conf = model.ConfLow
	}
	baseDesc := root.ref
	if distro != nil {
		baseDesc = fmt.Sprintf("%s, %s", root.ref, distro.Label)
	}

	var out []model.Finding
	mk := func(rule, alg, params, symbol, msg string, line int, c model.Confidence) {
		f := model.Finding{
			RuleID: rule, Algorithm: alg, Params: params, Symbol: symbol, Message: msg,
			Tier: model.TierPosture, Confidence: c,
			Loc: model.Location{File: rel, StartLine: line, StartCol: 1, EndLine: line, Snippet: detect.Snippet(src, line)},
		}
		out = append(out, f)
	}

	// ---- runtime with its own TLS ----
	// Node, Java, Go, Envoy, ... do not use the distro's libssl, so neither
	// the base image's OpenSSL nor an OpenSSL package pin says anything about
	// the application's key exchange; the runtime's version does.
	var rt *dockerRuntime
	rtVer := ""
	if ref != "" {
		rt, rtVer = db.dockerRuntimeFor(ref)
	}
	if rt != nil && rt.Defer == "" {
		rtConf := model.ConfMedium
		if !rt.Verified {
			rtConf = model.ConfLow
		}
		verdict, th := rt.hybridDefault(runtimeVersion(rtVer))
		if verdict == rtMoving && strings.Contains(root.ref, "@") {
			// a digest pins some unknown release of the line
			verdict = rtUnknown
		}
		name := strings.TrimSpace(rt.Label + " " + rtVer)
		params := name + " (" + rt.Stack + ")"
		sym := "FROM " + root.ref
		narrow := ""
		if rt.Override != "" {
			narrow = "; can be turned off by " + rt.Override
		}
		switch verdict {
		case rtYes:
			mk("QR507", "X25519MLKEM768", params, sym,
				fmt.Sprintf("runtime image %s: %s (%s) offers hybrid X25519MLKEM768 by default (default since %s)%s",
					root.ref, name, rt.Stack, strings.TrimSuffix(th, "+"), narrow),
				root.fromLine, rtConf)
		case rtMoving:
			mk("QR507", "X25519MLKEM768", params, sym,
				fmt.Sprintf("runtime image %s is a moving %s tag: current releases (%s) offer hybrid X25519MLKEM768 by default, an older cached or mirrored release of the line does not; pin %s or later to be sure%s",
					root.ref, name, th, strings.TrimSuffix(th, "+"), narrow),
				root.fromLine, model.ConfLow)
		case rtNo:
			mk("QR508", "TLS-groups", params, sym,
				fmt.Sprintf("runtime image %s: %s (%s) does not offer hybrid ML-KEM by default (versions with the default: %s); the base image's OpenSSL is not what it uses",
					root.ref, name, rt.Stack, th),
				root.fromLine, rtConf)
		}
	}

	// ---- OpenSSL ----
	switch {
	case rt != nil:
		// the runtime decides (above, or the go.mod resolver for Go)
	case ssl != nil:
		params := "OpenSSL " + ssl.version + " (pinned " + ssl.pkg + " " + ssl.full + ")"
		if dockerVerAtLeast(ssl.version, 3, 5) {
			mk("QR502", "X25519MLKEM768", params, "pin:"+ssl.pkg,
				fmt.Sprintf("runtime image pins %s %s: OpenSSL >= 3.5 offers X25519MLKEM768 by default", ssl.pkg, ssl.full),
				ssl.line, model.ConfMedium)
		} else {
			mk("QR503", "TLS-groups", params, "pin:"+ssl.pkg,
				fmt.Sprintf("runtime image pins %s %s: OpenSSL %s does not offer hybrid ML-KEM by default (3.5+ does)", ssl.pkg, ssl.full, ssl.version),
				ssl.line, model.ConfMedium)
		}
	case distro != nil && distro.OpenSSL != "" && distro.OpenSSL != "none":
		params := "OpenSSL " + distro.OpenSSL + " (" + baseDesc + ")"
		sym := "FROM " + root.ref
		if dockerVerAtLeast(distro.OpenSSL, 3, 5) {
			mk("QR502", "X25519MLKEM768", params, sym,
				fmt.Sprintf("runtime base image %s ships OpenSSL %s: hybrid X25519MLKEM768 is the default TLS key share", baseDesc, distro.OpenSSL),
				root.fromLine, conf)
		} else {
			mk("QR503", "TLS-groups", params, sym,
				fmt.Sprintf("runtime base image %s ships OpenSSL %s: no hybrid ML-KEM by default; a base with OpenSSL >= 3.5 (e.g. Debian 13, Ubuntu 25.10+, Alpine 3.22+) gets it for free", baseDesc, distro.OpenSSL),
				root.fromLine, conf)
		}
	}

	// ---- OpenSSH ----
	sshVer, sshLine, sshSym, sshConf, sshFrom := "", 0, "", model.ConfMedium, ""
	switch {
	case ssh != nil:
		sshVer, sshLine, sshSym, sshFrom = ssh.version, ssh.line, "pin:"+ssh.pkg, "pinned "+ssh.pkg+" "+ssh.full
	case sshInstall > 0 && distro != nil && distro.OpenSSH != "":
		sshVer, sshLine, sshSym, sshFrom = distro.OpenSSH, sshInstall, "install:openssh", distro.Label+" package"
		sshConf = conf
	}
	if sshVer != "" {
		params := "OpenSSH " + sshVer + " (" + sshFrom + ")"
		switch {
		case dockerVerAtLeast(sshVer, 10, 0):
			mk("QR504", "mlkem768x25519-sha256", params, sshSym,
				fmt.Sprintf("runtime image installs OpenSSH %s (%s): mlkem768x25519-sha256 is the default key exchange", sshVer, sshFrom),
				sshLine, sshConf)
		case dockerVerAtLeast(sshVer, 9, 0):
			mk("QR504", "sntrup761x25519-sha512", params, sshSym,
				fmt.Sprintf("runtime image installs OpenSSH %s (%s): sntrup761x25519-sha512 is the default key exchange; 10.0+ defaults to mlkem768x25519-sha256", sshVer, sshFrom),
				sshLine, sshConf)
		default:
			mk("QR505", "SSH-kex", params, sshSym,
				fmt.Sprintf("runtime image installs OpenSSH %s (%s): no post-quantum key exchange by default (9.0+ sntrup761x25519, 10.0+ mlkem768x25519)", sshVer, sshFrom),
				sshLine, sshConf)
		}
	}
	return out
}
