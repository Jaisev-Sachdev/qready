package posture

// Dockerfile posture: which OpenSSL / OpenSSH the runtime image ships, from
// the final stage's base image (data/images.yaml) or explicit package pins.
// Only the final stage (and the stages it is built FROM) is the runtime;
// build stages are ignored. Nothing is pulled or executed.

import (
	"fmt"
	"regexp"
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

type dockerImageDB struct {
	AsOf    string            `yaml:"as_of"`
	Sources map[string]string `yaml:"sources"`
	Distros []dockerDistro    `yaml:"distros"`
	Images  []dockerImageRule `yaml:"images"`
	byID    map[string]*dockerDistro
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
	return db, nil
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

	// ---- OpenSSL ----
	switch {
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
