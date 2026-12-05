// Package posture resolves effective defaults: what a program's TLS/SSH
// will actually negotiate given its toolchain and library versions, rather
// than which algorithm names appear in the code.
package posture

import (
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/mod/modfile"

	"github.com/Jaisev-Sachdev/qready/internal/model"
)

// GoModule is one parsed go.mod.
type GoModule struct {
	Rel         string // path of go.mod
	Dir         string // module directory ("" = scan root)
	Context     model.Context
	GoVersion   string
	GoLine      int
	Toolchain   string
	Godebug     map[string]string
	GodebugLine map[string]int
}

// GoFile carries the per-file facts the resolver needs.
type GoFile struct {
	Rel         string
	Context     model.Context
	Imports     []string
	GoDebug     map[string]string
	GoDebugLine map[string]int
}

// ParseGoMod parses a go.mod leniently.
func ParseGoMod(rel string, src []byte) (*GoModule, error) {
	mf, err := modfile.ParseLax(rel, src, nil)
	if err != nil {
		return nil, err
	}
	m := &GoModule{Rel: rel, Dir: path.Dir(rel), Godebug: map[string]string{}, GodebugLine: map[string]int{}}
	if m.Dir == "." {
		m.Dir = ""
	}
	if mf.Go != nil {
		m.GoVersion = mf.Go.Version
		if mf.Go.Syntax != nil {
			m.GoLine = mf.Go.Syntax.Start.Line
		}
	}
	// ParseLax drops toolchain and godebug (main-module-only directives), so
	// read them from the raw syntax tree.
	directive := func(verb string, l *modfile.Line, args []string) {
		switch verb {
		case "toolchain":
			if len(args) == 1 {
				m.Toolchain = args[0]
			}
		case "godebug":
			if len(args) == 1 {
				if k, v, ok := strings.Cut(args[0], "="); ok {
					m.Godebug[k] = v
					m.GodebugLine[k] = l.Start.Line
				}
			}
		}
	}
	if mf.Syntax != nil {
		for _, st := range mf.Syntax.Stmt {
			switch x := st.(type) {
			case *modfile.Line:
				if len(x.Token) > 0 {
					directive(x.Token[0], x, x.Token[1:])
				}
			case *modfile.LineBlock:
				if len(x.Token) > 0 {
					for _, l := range x.Line {
						directive(x.Token[0], l, l.Token)
					}
				}
			}
		}
	}
	return m, nil
}

// GoMinor returns the minor version of a Go version string ("1.24.1" → 24),
// or -1 when unparseable.
func GoMinor(v string) int {
	v = strings.TrimPrefix(v, "go")
	parts := strings.SplitN(v, ".", 3)
	if len(parts) < 2 || parts[0] != "1" {
		return -1
	}
	mi := parts[1]
	for i, c := range mi {
		if c < '0' || c > '9' {
			mi = mi[:i]
			break
		}
	}
	n, err := strconv.Atoi(mi)
	if err != nil {
		return -1
	}
	return n
}

// hasMLKEMDirective reports //go:debug settings that can change tlsmlkem.
func hasMLKEMDirective(goDebug map[string]string) bool {
	_, tls := goDebug["tlsmlkem"]
	_, def := goDebug["default"]
	return tls || def
}

// mlkemOffBy resolves tlsmlkem the way cmd/go builds a program's default
// GODEBUG: the main module's godebug lines, overridden key by key by the
// main package's //go:debug directives (file may be nil); an explicit
// tlsmlkem wins, otherwise default=go1.N sets the baseline, and tlsmlkem
// defaults to 0 before Go 1.24. It returns the setting that turns hybrid
// ML-KEM off ("tlsmlkem=0" or "default=go1.23"), or "", and whether that
// setting came from the file.
func mlkemOffBy(mod, file map[string]string) (string, bool) {
	get := func(k string) (string, bool, bool) {
		if v, ok := file[k]; ok {
			return v, true, true
		}
		v, ok := mod[k]
		return v, ok, false
	}
	if v, ok, inFile := get("tlsmlkem"); ok {
		if v == "0" {
			return "tlsmlkem=0", inFile
		}
		return "", false
	}
	if v, ok, inFile := get("default"); ok {
		if n := GoMinor(v); n >= 0 && n < 24 {
			return "default=" + v, inFile
		}
	}
	return "", false
}

// mlkemCause is a GODEBUG setting that turns hybrid ML-KEM off.
type mlkemCause struct {
	file, why, snippet, symbol string
	line                       int
	context                    model.Context
}

// finding reports the cause as QR302 against module m.
func (c mlkemCause) finding(m *GoModule, via string, conf model.Confidence) model.Finding {
	f := model.Finding{
		RuleID:     "QR302",
		Algorithm:  "TLS-groups",
		Params:     c.why,
		Symbol:     c.symbol,
		Title:      "Hybrid ML-KEM disabled by GODEBUG " + c.why,
		Message:    fmt.Sprintf("%s turns off the hybrid ML-KEM key exchange that go %s would offer by default (TLS via %s)", c.snippet, m.GoVersion, via),
		Tier:       model.TierPosture,
		Confidence: conf,
		Language:   "go",
		Context:    c.context,
		Loc:        model.Location{File: c.file, StartLine: c.line, EndLine: c.line, Snippet: c.snippet},
	}
	if strings.HasPrefix(c.why, "default=") {
		f.Fix.Target = "Raise default= to go1.24 or later, or set tlsmlkem=1 explicitly."
	}
	return f
}

// Packages that terminate or originate TLS through crypto/tls.
var indirectTLS = []string{
	"net/http", "net/smtp", "google.golang.org/grpc/credentials", "github.com/quic-go/quic-go",
	"github.com/gorilla/websocket", "nhooyr.io/websocket", "github.com/coder/websocket",
	"golang.org/x/net/http2", "github.com/valyala/fasthttp",
}

// owner returns the module whose directory is the deepest prefix of rel.
func owner(mods []*GoModule, rel string) *GoModule {
	var best *GoModule
	for _, m := range mods {
		if m.Dir == "" || rel == m.Dir || strings.HasPrefix(rel, m.Dir+"/") {
			if best == nil || len(m.Dir) > len(best.Dir) {
				best = m
			}
		}
	}
	return best
}

// Go resolves the effective crypto/tls key-exchange default per module.
// findings are the detector findings (used to see QR301/QR302/QR304).
func Go(mods []*GoModule, files []GoFile, findings []model.Finding) []model.Finding {
	type state struct {
		direct, indirect bool
		directVia        string
		disabledAt       []string
		overriddenAt     []string
		causes           []mlkemCause // //go:debug default=go1.N (N<24) in this module
	}
	st := map[*GoModule]*state{}
	get := func(m *GoModule) *state {
		if st[m] == nil {
			st[m] = &state{}
		}
		return st[m]
	}
	for _, f := range files {
		if f.Context != model.CtxProd {
			continue
		}
		m := owner(mods, f.Rel)
		if m == nil {
			continue
		}
		s := get(m)
		for _, imp := range f.Imports {
			if imp == "crypto/tls" {
				s.direct = true
			}
			for _, it := range indirectTLS {
				if imp == it || strings.HasPrefix(imp, it+"/") {
					s.indirect = true
					if s.directVia == "" {
						s.directVia = imp
					}
				}
			}
		}
		if hasMLKEMDirective(f.GoDebug) {
			// A cause that comes from go.mod is reported once, below.
			if why, inFile := mlkemOffBy(m.Godebug, f.GoDebug); inFile {
				s.disabledAt = append(s.disabledAt, f.Rel+" (//go:debug "+why+")")
				// The detector reports //go:debug tlsmlkem=0 itself; a
				// default=go1.N needs go.mod to resolve, so it is reported here.
				if strings.HasPrefix(why, "default=") {
					s.causes = append(s.causes, mlkemCause{file: f.Rel, line: f.GoDebugLine["default"],
						why: why, snippet: "//go:debug " + why, symbol: "//go:debug", context: f.Context})
				}
			}
		}
	}
	for _, f := range findings {
		if f.Context != model.CtxProd || f.Suppressed {
			continue
		}
		// Only Go code can change the Go TLS default; a pin in a TypeScript or
		// C file in the same tree is a different stack.
		if !strings.HasSuffix(f.Loc.File, ".go") && path.Base(f.Loc.File) != "go.mod" {
			continue
		}
		m := owner(mods, f.Loc.File)
		if m == nil {
			continue
		}
		loc := fmt.Sprintf("%s:%d", f.Loc.File, f.Loc.StartLine)
		switch f.RuleID {
		case "QR302":
			get(m).disabledAt = append(get(m).disabledAt, loc)
		case "QR301", "QR304":
			if !f.ScopedPin { // a pin next to a default config in the same function is local
				get(m).overriddenAt = append(get(m).overriddenAt, loc)
			}
		}
	}

	var out []model.Finding
	for _, m := range mods {
		s := st[m]
		if s == nil || (!s.direct && !s.indirect) || m.GoVersion == "" {
			continue
		}
		conf := model.ConfHigh
		via := "crypto/tls"
		if !s.direct {
			conf = model.ConfMedium
			via = s.directVia
		}
		minor := GoMinor(m.GoVersion)
		if minor < 0 {
			continue
		}
		f := model.Finding{
			Symbol:     "go directive",
			Tier:       model.TierPosture,
			Confidence: conf,
			Language:   "go",
			Context:    m.Context,
			Params:     "go " + m.GoVersion,
			Loc:        model.Location{File: m.Rel, StartLine: m.GoLine, EndLine: m.GoLine, Snippet: "go " + m.GoVersion},
		}
		causes := s.causes
		if why, _ := mlkemOffBy(m.Godebug, nil); why != "" {
			key, _, _ := strings.Cut(why, "=")
			s.disabledAt = append(s.disabledAt, fmt.Sprintf("%s:%d (godebug %s)", m.Rel, m.GodebugLine[key], why))
			causes = append(causes, mlkemCause{file: m.Rel, line: m.GodebugLine[key],
				why: why, snippet: "godebug " + why, symbol: "godebug", context: m.Context})
		}
		switch {
		case minor >= 24:
			f.RuleID = "QR500"
			f.Algorithm = "X25519MLKEM768"
			groups := "X25519MLKEM768"
			if minor >= 26 {
				groups += ", SecP256r1MLKEM768 and SecP384r1MLKEM1024"
			}
			f.Message = fmt.Sprintf("go %s → TLS (via %s) offers %s by default where CurvePreferences is nil", m.GoVersion, via, groups)
			// The causes (QR301/QR302/QR304) carry the penalty; this finding
			// records the effect and loses its credit.
			if len(s.disabledAt) > 0 {
				sort.Strings(s.disabledAt)
				f.Overridden = true
				f.Message += "; hybrid ML-KEM disabled at " + strings.Join(s.disabledAt, ", ")
			}
			// A cause in Go source other than default=go1.N is a detector
			// finding (QR302) that carries the penalty; these carry it for
			// go.mod and default=go1.N, which only resolve here.
			for _, c := range causes {
				out = append(out, c.finding(m, via, conf))
			}
			if len(s.overriddenAt) > 0 {
				sort.Strings(s.overriddenAt)
				f.Overridden = true
				f.Message += "; default overridden at " + strings.Join(s.overriddenAt, ", ")
			}
		default:
			f.RuleID = "QR501"
			f.Algorithm = "TLS-groups"
			f.Message = fmt.Sprintf("go %s directive → TLS (via %s) does not offer hybrid ML-KEM by default; bumping to go 1.24+ enables X25519MLKEM768 (free upgrade)", m.GoVersion, via)
		}
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Loc.File < out[j].Loc.File })
	return out
}
