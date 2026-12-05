package posture

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Jaisev-Sachdev/qready/internal/model"
)

// godebug default=go1.N with N < 24 turns tlsmlkem off (its pre-1.24
// default is 0) unless tlsmlkem is set explicitly; //go:debug directives in
// the main package override go.mod godebug lines key by key.
func TestGodebugDefault(t *testing.T) {
	cases := []struct {
		name, gomod string
		goDebug     map[string]string
		overridden  bool
		why         string
		cause       string // file:line of the QR302 that carries the penalty
	}{
		{"go.mod default=go1.23", "module x\n\ngo 1.24\n\ngodebug default=go1.23\n", nil, true, "go.mod:5 (godebug default=go1.23)", "go.mod:5"},
		{"go.mod default=go1.24", "module x\ngo 1.25\ngodebug default=go1.24\n", nil, false, "", ""},
		{"go.mod default + explicit tlsmlkem=1", "module x\ngo 1.24\ngodebug (\n\tdefault=go1.21\n\ttlsmlkem=1\n)\n", nil, false, "", ""},
		{"go.mod tlsmlkem=0", "module x\ngo 1.24\ngodebug tlsmlkem=0\n", nil, true, "go.mod:3 (godebug tlsmlkem=0)", "go.mod:3"},
		{"//go:debug default=go1.23", "module x\ngo 1.24\n", map[string]string{"default": "go1.23"}, true, "srv/main.go (//go:debug default=go1.23)", "srv/main.go:1"},
		{"//go:debug default does not beat go.mod tlsmlkem=1", "module x\ngo 1.24\ngodebug tlsmlkem=1\n", map[string]string{"default": "go1.23"}, false, "", ""},
		{"//go:debug tlsmlkem=1 beats default=go1.23", "module x\ngo 1.24\n", map[string]string{"default": "go1.23", "tlsmlkem": "1"}, false, "", ""},
		// other main packages of the module still get go.mod's default
		{"//go:debug default=go1.24 under go.mod default=go1.23", "module x\ngo 1.24\ngodebug default=go1.23\n", map[string]string{"default": "go1.24"}, true, "go.mod:3", "go.mod:3"},
		{"unrelated //go:debug", "module x\ngo 1.24\n", map[string]string{"http2client": "0"}, false, "", ""},
	}
	for _, c := range cases {
		file := GoFile{Rel: "srv/main.go", Context: model.CtxProd, Imports: []string{"crypto/tls"}, GoDebug: c.goDebug, GoDebugLine: map[string]int{"default": 1}}
		got := rules(Go([]*GoModule{mod(t, c.gomod)}, []GoFile{file}, nil))
		f, ok := got["QR500"]
		if !ok {
			t.Errorf("%s: no QR500", c.name)
			continue
		}
		if f.Overridden != c.overridden || !strings.Contains(f.Message, c.why) {
			t.Errorf("%s: overridden=%v %q, want overridden=%v mentioning %q", c.name, f.Overridden, f.Message, c.overridden, c.why)
		}
		if strings.Contains(f.Message, "(tlsmlkem=0) at") {
			t.Errorf("%s: message names tlsmlkem=0 regardless of the cause: %q", c.name, f.Message)
		}
		q, ok := got["QR302"]
		switch {
		case c.cause == "" && ok:
			t.Errorf("%s: unexpected QR302 %+v", c.name, q)
		case c.cause != "" && (!ok || fmt.Sprintf("%s:%d", q.Loc.File, q.Loc.StartLine) != c.cause || q.Tier != model.TierPosture):
			t.Errorf("%s: QR302 = %+v (present %v), want one at %s", c.name, q, ok, c.cause)
		}
	}
	// Go before 1.24 has the hybrid default off anyway (QR501): no QR302.
	if got := rules(Go([]*GoModule{mod(t, "module x\ngo 1.22\ngodebug tlsmlkem=0\n")}, []GoFile{tlsFile}, nil)); got["QR302"].RuleID != "" {
		t.Errorf("go 1.22: unexpected QR302 %+v", got["QR302"])
	}
	// The cause is go.mod's tlsmlkem=0, not the file's default=go1.23.
	file := GoFile{Rel: "srv/main.go", Context: model.CtxProd, Imports: []string{"crypto/tls"}, GoDebug: map[string]string{"default": "go1.23"}}
	f := rules(Go([]*GoModule{mod(t, "module x\ngo 1.24\ngodebug tlsmlkem=0\n")}, []GoFile{file}, nil))["QR500"]
	if !f.Overridden || !strings.Contains(f.Message, "go.mod:3 (godebug tlsmlkem=0)") || strings.Contains(f.Message, "srv/main.go") {
		t.Errorf("cause attribution: %q", f.Message)
	}
}

func mod(t *testing.T, src string) *GoModule {
	t.Helper()
	m, err := ParseGoMod("go.mod", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestGoMinor(t *testing.T) {
	for v, want := range map[string]int{"1.24": 24, "1.24.3": 24, "1.26rc1": 26, "1.21.0": 21, "": -1, "2.0": -1, "junk": -1} {
		if got := GoMinor(v); got != want {
			t.Errorf("GoMinor(%q) = %d, want %d", v, got, want)
		}
	}
}

func TestParseGoModGodebug(t *testing.T) {
	m := mod(t, "module x\n\ngo 1.25.1\n\ngodebug tlsmlkem=0\n")
	if m.GoVersion != "1.25.1" || m.GoLine != 3 || m.Godebug["tlsmlkem"] != "0" {
		t.Fatalf("%+v", m)
	}
}

func rules(fs []model.Finding) map[string]model.Finding {
	out := map[string]model.Finding{}
	for _, f := range fs {
		out[f.RuleID] = f
	}
	return out
}

var tlsFile = GoFile{Rel: "srv/main.go", Context: model.CtxProd, Imports: []string{"crypto/tls"}}
var httpFile = GoFile{Rel: "srv/main.go", Context: model.CtxProd, Imports: []string{"net/http"}}

func TestHybridDefault(t *testing.T) {
	got := rules(Go([]*GoModule{mod(t, "module x\ngo 1.24\n")}, []GoFile{tlsFile}, nil))
	f, ok := got["QR500"]
	if !ok || f.Overridden || f.Confidence != model.ConfHigh || f.Loc.File != "go.mod" || f.Loc.StartLine != 2 {
		t.Fatalf("QR500 = %+v", got)
	}
	got = rules(Go([]*GoModule{mod(t, "module x\ngo 1.26\n")}, []GoFile{httpFile}, nil))
	if f := got["QR500"]; f.Confidence != model.ConfMedium {
		t.Errorf("indirect TLS use should be MEDIUM, got %+v", f)
	}
}

func TestOldGo(t *testing.T) {
	got := rules(Go([]*GoModule{mod(t, "module x\ngo 1.22\n")}, []GoFile{tlsFile}, nil))
	if _, ok := got["QR501"]; !ok {
		t.Fatalf("go 1.22 should be QR501: %+v", got)
	}
	if _, ok := got["QR500"]; ok {
		t.Fatal("no hybrid default before 1.24")
	}
}

func TestNoTLSNoPosture(t *testing.T) {
	plain := GoFile{Rel: "main.go", Context: model.CtxProd, Imports: []string{"fmt"}}
	if got := Go([]*GoModule{mod(t, "module x\ngo 1.24\n")}, []GoFile{plain}, nil); len(got) != 0 {
		t.Fatalf("no TLS use, expected nothing: %+v", got)
	}
}

func TestOverrides(t *testing.T) {
	m := mod(t, "module x\ngo 1.24\ngodebug tlsmlkem=0\n")
	if f := rules(Go([]*GoModule{m}, []GoFile{tlsFile}, nil))["QR500"]; !f.Overridden {
		t.Errorf("godebug tlsmlkem=0 should override: %+v", f)
	}
	pin := model.Finding{RuleID: "QR301", Loc: model.Location{File: "srv/tls.go"}, Context: model.CtxProd}
	if f := rules(Go([]*GoModule{mod(t, "module x\ngo 1.24\n")}, []GoFile{tlsFile}, []model.Finding{pin}))["QR500"]; !f.Overridden {
		t.Errorf("CurvePreferences pin should override: %+v", f)
	}
	testPin := pin
	testPin.Context = model.CtxTest
	if f := rules(Go([]*GoModule{mod(t, "module x\ngo 1.24\n")}, []GoFile{tlsFile}, []model.Finding{testPin}))["QR500"]; f.Overridden {
		t.Errorf("a pin in test code must not override prod posture: %+v", f)
	}
}

func TestNestedModules(t *testing.T) {
	root := mod(t, "module x\ngo 1.22\n")
	sub, _ := ParseGoMod("tools/go.mod", []byte("module x/tools\ngo 1.25\n"))
	sub.Dir = "tools"
	files := []GoFile{{Rel: "tools/srv.go", Context: model.CtxProd, Imports: []string{"crypto/tls"}}}
	got := rules(Go([]*GoModule{root, sub}, files, nil))
	if f, ok := got["QR500"]; !ok || f.Loc.File != "tools/go.mod" {
		t.Fatalf("file belongs to tools/go.mod: %+v", got)
	}
	if _, ok := got["QR501"]; ok {
		t.Fatal("root module has no TLS-using files")
	}
}

func TestParseGoModGodebugBlock(t *testing.T) {
	m := mod(t, "module x\n\ngo 1.24\ntoolchain go1.26.2\n\ngodebug (\n\ttlsrsakex=1\n\ttlsmlkem=0\n)\n")
	if m.Toolchain != "go1.26.2" || m.Godebug["tlsmlkem"] != "0" || m.GodebugLine["tlsmlkem"] != 8 {
		t.Fatalf("%+v", m)
	}
}

func TestOnlyGoPinsOverride(t *testing.T) {
	tsPin := model.Finding{RuleID: "QR301", Loc: model.Location{File: "web/src/server.ts", StartLine: 7}, Context: model.CtxProd}
	cPin := model.Finding{RuleID: "QR304", Loc: model.Location{File: "native/tls.c", StartLine: 3}, Context: model.CtxProd}
	got := rules(Go([]*GoModule{mod(t, "module x\ngo 1.24\n")}, []GoFile{tlsFile}, []model.Finding{tsPin, cPin}))
	if f := got["QR500"]; f.Overridden {
		t.Fatalf("a TypeScript or C pin must not override the Go default: %+v", f)
	}
}
