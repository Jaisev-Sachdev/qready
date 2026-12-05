// Package golang is the Go AST detector (tier: ast, confidence HIGH).
//
// It parses each file with go/parser (no type checking in v0.1) and resolves
// package selectors through the file's import table, so `rsa.GenerateKey`
// only matches when `rsa` is an import of "crypto/rsa" and not a local
// variable. Comments, strings and identifiers never produce findings on
// their own.
package golang

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/Jaisev-Sachdev/qready/internal/detect"
	"github.com/Jaisev-Sachdev/qready/internal/model"
)

type astExpr = ast.Expr

// Detector implements detect.Detector for Go.
type Detector struct{}

type fileCtx struct {
	in      detect.Input
	fset    *token.FileSet
	imports map[string]string // local name -> import path
	// reassigned holds variables written after their declaration; their
	// initial value is not propagated.
	// ast.Object is deprecated in favour of go/types, which needs every import
	// resolved. This tier is per-file and has no type information, so it
	// uses the parser's syntactic scope resolution, kept by the Go 1 promise.
	//lint:ignore SA1019 per-file resolution without type information
	reassigned map[*ast.Object]bool
	// scoped holds tls.Config literals whose classical pins sit next to a
	// default-groups tls.Config in the same function.
	scoped map[*ast.CompositeLit]bool
	out    []model.Finding
	hasTLS bool
	hasSSH bool
}

var vMajor = regexp.MustCompile(`^v[0-9]+$`)

// DefaultName guesses the package name of an import path.
func DefaultName(p string) string {
	if n, ok := knownPkgNames[p]; ok {
		return n
	}
	elems := strings.Split(p, "/")
	last := elems[len(elems)-1]
	if vMajor.MatchString(last) && len(elems) > 1 {
		last = elems[len(elems)-2]
	}
	if strings.HasPrefix(p, "gopkg.in/") {
		if i := strings.Index(last, ".v"); i > 0 {
			last = last[:i]
		}
	}
	last = strings.TrimPrefix(last, "go-")
	last = strings.TrimSuffix(last, "-go")
	last = strings.ReplaceAll(last, "-", "")
	last = strings.ReplaceAll(last, ".", "")
	return last
}

// Detect analyses one Go file.
func (Detector) Detect(in detect.Input) (detect.Output, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, in.Rel, in.Src, parser.ParseComments)
	if file == nil {
		return detect.Output{}, err
	}
	// A partial AST is still useful; parse errors are not fatal.
	//lint:ignore SA1019 see fileCtx.reassigned
	fc := &fileCtx{in: in, fset: fset, imports: map[string]string{}, reassigned: map[*ast.Object]bool{}, scoped: map[*ast.CompositeLit]bool{}}
	out := detect.Output{Facts: detect.Facts{Package: file.Name.Name, GoDebug: map[string]string{}, GoDebugLine: map[string]int{}}}
	out.Facts.Generated = ast.IsGenerated(file)

	for _, imp := range file.Imports {
		p, uerr := strconv.Unquote(imp.Path.Value)
		if uerr != nil {
			continue
		}
		out.Facts.Imports = append(out.Facts.Imports, p)
		name := DefaultName(p)
		if imp.Name != nil {
			name = imp.Name.Name
		}
		if name == "_" || name == "." {
			continue
		}
		fc.imports[name] = p
		switch p {
		case "crypto/tls":
			fc.hasTLS = true
		case "golang.org/x/crypto/ssh":
			fc.hasSSH = true
		}
	}
	sort.Strings(out.Facts.Imports)

	// //go:debug directives (must precede the package clause, but we accept
	// any position) and their tlsmlkem effect.
	for _, cg := range file.Comments {
		for _, c := range cg.List {
			if !strings.HasPrefix(c.Text, "//go:debug ") {
				continue
			}
			for _, kv := range strings.Split(strings.TrimSpace(strings.TrimPrefix(c.Text, "//go:debug ")), ",") {
				k, v, ok := strings.Cut(strings.TrimSpace(kv), "=")
				if !ok {
					continue
				}
				out.Facts.GoDebug[k] = v
				out.Facts.GoDebugLine[k] = fc.position(c.Pos()).Line
				// default=go1.N needs go.mod to resolve (an explicit
				// tlsmlkem there wins): the posture resolver reports it.
				if k == "tlsmlkem" && v == "0" {
					fc.emitAt(c.Pos(), spec{rule: "QR302", alg: "TLS-groups", params: "tlsmlkem=0"}, "//go:debug tlsmlkem=0")
				}
			}
		}
	}

	fc.collectWrites(file)
	fc.findScopedPins(file)

	ast.Inspect(file, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			fc.call(x)
		case *ast.SelectorExpr:
			fc.selector(x)
		case *ast.CompositeLit:
			fc.composite(x)
		case *ast.AssignStmt:
			fc.assign(x)
		}
		return true
	})
	out.Findings = fc.out
	return out, nil
}

// pkgPath resolves `x` in `x.Sel` to an import path; local objects shadow.
func (fc *fileCtx) pkgPath(e ast.Expr) (string, bool) {
	id, ok := e.(*ast.Ident)
	if !ok || id.Obj != nil {
		return "", false
	}
	p, ok := fc.imports[id.Name]
	return p, ok
}

func (fc *fileCtx) emitAt(pos token.Pos, s spec, symbol string) {
	fc.emitRange(pos, pos, s, symbol, s.params)
}

// position reports the physical location of pos. //line directives are
// ignored: findings must point at the file that was scanned.
func (fc *fileCtx) position(pos token.Pos) token.Position {
	return fc.fset.PositionFor(pos, false)
}

func (fc *fileCtx) emitRange(pos, end token.Pos, s spec, symbol, params string) {
	p := fc.position(pos)
	f := detect.New(fc.in, s.rule, s.alg, params, symbol, p.Line, p.Column, model.TierAST, model.ConfHigh)
	if e := fc.position(end); e.Line > p.Line {
		f.Loc.EndLine = e.Line
	}
	if s.status != "" {
		f.Status = s.status
	}
	if s.role != "" {
		f.Role = s.role
	}
	fc.out = append(fc.out, f)
}

func (fc *fileCtx) call(x *ast.CallExpr) {
	sel, ok := x.Fun.(*ast.SelectorExpr)
	if !ok {
		return
	}
	p, ok := fc.pkgPath(sel.X)
	if !ok {
		// Deprecated crypto/elliptic Curve methods used for raw ECDH:
		// elliptic.P256().ScalarMult(...), curve.ScalarBaseMult(...).
		if n := sel.Sel.Name; n == "ScalarMult" || n == "ScalarBaseMult" {
			if c := fc.ellipticCurve(sel.X); c != "" {
				fc.emitRange(x.Pos(), x.End(), spec{rule: "QR101", alg: "ECDH"}, "elliptic.Curve."+n, c)
			}
		}
		return
	}
	name := sel.Sel.Name
	if p == "os" && name == "Setenv" && len(x.Args) == 2 {
		if k, ok := fc.stringValue(x.Args[0]); ok && k == "GODEBUG" {
			if v, ok := fc.stringValue(x.Args[1]); ok && hasKV(v, "tlsmlkem", "0") {
				fc.emitRange(x.Pos(), x.End(), spec{rule: "QR302", alg: "TLS-groups"}, "os.Setenv(GODEBUG)", "tlsmlkem=0")
			}
		}
		return
	}
	s, ok := calls[p][name]
	if !ok {
		return
	}
	params := s.params
	if s.pfn != nil {
		if v := s.pfn(fc, x.Args); v != "" {
			params = v
		}
	}
	fc.emitRange(x.Pos(), x.End(), s, path.Base(DefaultName(p))+"."+name, params)
}

func (fc *fileCtx) selector(x *ast.SelectorExpr) {
	p, ok := fc.pkgPath(x.X)
	if !ok {
		return
	}
	name := x.Sel.Name
	if _, isCall := calls[p][name]; isCall {
		return
	}
	if s, ok := idents[p][name]; ok {
		fc.emitRange(x.Pos(), x.End(), s, DefaultName(p)+"."+name, s.params)
		return
	}
	for _, pq := range pqPrefixes {
		if p == pq.prefix || strings.HasPrefix(p, pq.prefix) {
			params := pq.s.params
			if params == "" {
				params = pqParamsFromPath(p, pq.s.alg)
			}
			fc.emitRange(x.Pos(), x.End(), pq.s, path.Base(p)+"."+name, params)
			return
		}
	}
	if p == "github.com/open-quantum-safe/liboqs-go/oqs" {
		switch name {
		case "KeyEncapsulation":
			fc.emitRange(x.Pos(), x.End(), spec{rule: "QR600", alg: "ML-KEM"}, "oqs.KeyEncapsulation", "liboqs")
		case "Signature":
			fc.emitRange(x.Pos(), x.End(), spec{rule: "QR601", alg: "ML-DSA"}, "oqs.Signature", "liboqs")
		}
	}
}

var pqNum = regexp.MustCompile(`(mlkem|kyber|mldsa|dilithium)(\d+)`)

func pqParamsFromPath(p, alg string) string {
	m := pqNum.FindStringSubmatch(strings.ToLower(path.Base(p)))
	if m == nil {
		return ""
	}
	switch m[1] {
	case "mlkem":
		return "ML-KEM-" + m[2]
	case "mldsa":
		return "ML-DSA-" + m[2]
	case "kyber":
		return "Kyber" + m[2]
	case "dilithium":
		return "Dilithium" + m[2]
	}
	return alg
}

// composite inspects tls.Config / ssh.Config literals.
func (fc *fileCtx) composite(x *ast.CompositeLit) {
	sel, ok := x.Type.(*ast.SelectorExpr)
	if !ok {
		return
	}
	p, ok := fc.pkgPath(sel.X)
	if !ok {
		return
	}
	switch {
	case p == "crypto/tls" && sel.Sel.Name == "Config":
		first := len(fc.out)
		for _, el := range x.Elts {
			kv, ok := el.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			if k, ok := kv.Key.(*ast.Ident); ok {
				fc.tlsField(k.Name, kv.Value, kv.Pos())
			}
		}
		if fc.scoped[x] {
			for i := first; i < len(fc.out); i++ {
				markScoped(&fc.out[i])
			}
		}
	case p == "golang.org/x/crypto/ssh" && sel.Sel.Name == "Config":
		for _, el := range x.Elts {
			if kv, ok := el.(*ast.KeyValueExpr); ok {
				if k, ok := kv.Key.(*ast.Ident); ok && k.Name == "KeyExchanges" {
					fc.sshKex(kv.Value, kv.Pos())
				}
			}
		}
	}
}

// assign handles cfg.CurvePreferences = ..., cfg.MaxVersion = ...,
// cfg.KeyExchanges = ... when the file imports the relevant package.
func (fc *fileCtx) assign(x *ast.AssignStmt) {
	if len(x.Lhs) != len(x.Rhs) {
		return
	}
	for i, l := range x.Lhs {
		sel, ok := l.(*ast.SelectorExpr)
		if !ok {
			continue
		}
		switch sel.Sel.Name {
		case "CurvePreferences", "MaxVersion":
			if fc.hasTLS && fc.maybeTLSConfig(sel.X) {
				fc.tlsField(sel.Sel.Name, x.Rhs[i], x.Pos())
			}
		case "KeyExchanges":
			if fc.hasSSH {
				fc.sshKex(x.Rhs[i], x.Pos())
			}
		}
	}
}

func (fc *fileCtx) tlsField(name string, v ast.Expr, pos token.Pos) {
	switch name {
	case "CurvePreferences":
		cl, ok := fc.curvePrefs(v)
		if !ok {
			return // empty list (= Go default) or not a list literal
		}
		// A tls.X25519MLKEM768 selector inside the list is reported by
		// selector(); a numeric code point (tls.CurveID(0x11ec)) is not.
		for _, g := range cl.numeric {
			switch {
			case g.name == "MLKEM1024":
				fc.emitRange(g.pos, g.end, spec{rule: "QR600", alg: "ML-KEM"}, "tls.CurveID", "ML-KEM-1024")
			case detect.IsPQGroupName(g.name):
				fc.emitRange(g.pos, g.end, spec{rule: "QR600", alg: g.name, status: model.StatusHybrid}, "tls.CurveID", g.name)
			case detect.IsKyberDraftName(g.name):
				fc.emitRange(g.pos, g.end, spec{rule: "QR303", alg: "Kyber"}, "tls.CurveID", g.name)
			}
		}
		if cl.classicalOnly() {
			fc.emitRange(pos, cl.lit.End(), spec{rule: "QR301", alg: "TLS-groups"}, "tls.Config.CurvePreferences", strings.Join(cl.names, ", "))
		}
	case "MaxVersion":
		if n, ok := fc.maxVersionPin(v); ok {
			fc.emitRange(pos, v.End(), spec{rule: "QR304", alg: "TLS1.2"}, "tls.Config.MaxVersion", n)
		}
	}
}

// curveList is a resolved tls.Config.CurvePreferences list.
type curveList struct {
	lit        *ast.CompositeLit
	names      []string
	pq, kyber  bool
	unresolved bool // an element could not be resolved to a known group
	numeric    []numericGroup
}

// numericGroup is a tls.CurveID(0x11ec)-style element naming a known group.
type numericGroup struct {
	pos, end token.Pos
	name     string
}

// classicalOnly reports a list that certainly offers no PQ group. An
// unresolved element may be a PQ group, so it never claims classical-only.
func (cl curveList) classicalOnly() bool {
	return len(cl.names) > 0 && !cl.pq && !cl.kyber && !cl.unresolved
}

// curvePrefs resolves a CurvePreferences value. ok is false for an empty
// list (= the library default) or a value that is not a list literal.
func (fc *fileCtx) curvePrefs(v ast.Expr) (curveList, bool) {
	lit, ok := fc.resolve(v).(*ast.CompositeLit)
	if !ok || len(lit.Elts) == 0 {
		return curveList{}, false
	}
	cl := curveList{lit: lit}
	for _, e := range lit.Elts {
		n, numeric := fc.curveName(e)
		if n == "" {
			cl.unresolved = true
			continue
		}
		cl.names = append(cl.names, n)
		if detect.IsPQGroupName(n) {
			cl.pq = true
		}
		if detect.IsKyberDraftName(n) {
			cl.kyber = true
		}
		if numeric {
			cl.numeric = append(cl.numeric, numericGroup{pos: e.Pos(), end: e.End(), name: n})
		}
	}
	return cl, true
}

// curveIDs maps TLS NamedGroup code points to crypto/tls constant names.
var curveIDs = map[uint64]string{
	0x0017: "CurveP256", 0x0018: "CurveP384", 0x0019: "CurveP521", 0x001d: "X25519",
	0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024",
	0x11eb: "SecP256r1MLKEM768", 0x11ec: "X25519MLKEM768", 0x11ed: "SecP384r1MLKEM1024",
	0x6399: "X25519Kyber768Draft00",
}

// curveName resolves one CurvePreferences element to a group name; numeric
// is true when it came from a code point rather than a tls constant. It
// returns "" when the element cannot be resolved.
func (fc *fileCtx) curveName(e ast.Expr) (name string, numeric bool) {
	switch t := fc.resolve(e).(type) {
	case *ast.SelectorExpr:
		if p, ok := fc.pkgPath(t.X); ok && p == "crypto/tls" {
			return t.Sel.Name, false
		}
	case *ast.CallExpr: // tls.CurveID(0x11ec)
		if s, ok := t.Fun.(*ast.SelectorExpr); ok && s.Sel.Name == "CurveID" && len(t.Args) == 1 {
			if p, ok := fc.pkgPath(s.X); ok && p == "crypto/tls" {
				return fc.curveName(t.Args[0])
			}
		}
	case *ast.BasicLit:
		if t.Kind == token.INT {
			if v, err := strconv.ParseUint(t.Value, 0, 16); err == nil {
				return curveIDs[v], true
			}
		}
	}
	return "", false
}

var tlsVersions = map[uint64]string{0x0300: "VersionSSL30", 0x0301: "VersionTLS10", 0x0302: "VersionTLS11", 0x0303: "VersionTLS12"}

// maxVersionPin reports a MaxVersion value that caps TLS at 1.2 or lower.
func (fc *fileCtx) maxVersionPin(v ast.Expr) (string, bool) {
	switch t := fc.resolve(v).(type) {
	case *ast.SelectorExpr:
		if p, ok := fc.pkgPath(t.X); ok && p == "crypto/tls" {
			switch t.Sel.Name {
			case "VersionTLS12", "VersionTLS11", "VersionTLS10", "VersionSSL30":
				return t.Sel.Name, true
			}
		}
	case *ast.BasicLit:
		if t.Kind == token.INT {
			if n, err := strconv.ParseUint(t.Value, 0, 16); err == nil {
				name, ok := tlsVersions[n]
				return name, ok
			}
		}
	}
	return "", false
}

func (fc *fileCtx) isTLS13(v ast.Expr) bool {
	switch t := fc.resolve(v).(type) {
	case *ast.SelectorExpr:
		p, ok := fc.pkgPath(t.X)
		return ok && p == "crypto/tls" && t.Sel.Name == "VersionTLS13"
	case *ast.BasicLit:
		n, err := strconv.ParseUint(t.Value, 0, 16)
		return t.Kind == token.INT && err == nil && n == 0x0304
	}
	return false
}

func (fc *fileCtx) isTLSConfigType(t ast.Expr) bool {
	if st, ok := t.(*ast.StarExpr); ok {
		t = st.X
	}
	sel, ok := t.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Config" {
		return false
	}
	p, ok := fc.pkgPath(sel.X)
	return ok && p == "crypto/tls"
}

// maybeTLSConfig reports whether x (the receiver of x.MaxVersion = ...)
// can be a tls.Config. It is false only when x is declared in this file
// with a type or composite value that is something else.
func (fc *fileCtx) maybeTLSConfig(x ast.Expr) bool {
	id, ok := ast.Unparen(x).(*ast.Ident)
	if !ok || id.Obj == nil {
		return true
	}
	var typ, val ast.Expr
	switch d := id.Obj.Decl.(type) {
	case *ast.Field:
		typ = d.Type
	case *ast.ValueSpec:
		typ = d.Type
		if typ == nil && len(d.Values) == len(d.Names) {
			for i, n := range d.Names {
				if n.Obj == id.Obj {
					val = d.Values[i]
				}
			}
		}
	case *ast.AssignStmt:
		if d.Tok == token.DEFINE && len(d.Lhs) == len(d.Rhs) {
			for i, l := range d.Lhs {
				if li, ok := l.(*ast.Ident); ok && li.Obj == id.Obj {
					val = d.Rhs[i]
				}
			}
		}
	}
	if typ != nil {
		return fc.isTLSConfigType(typ)
	}
	if u, ok := ast.Unparen(val).(*ast.UnaryExpr); ok && u.Op == token.AND {
		val = u.X
	}
	if lit, ok := ast.Unparen(val).(*ast.CompositeLit); ok && lit.Type != nil {
		return fc.isTLSConfigType(lit.Type)
	}
	return true
}

// findScopedPins marks tls.Config literals with a classical-only
// CurvePreferences or a TLS <= 1.2 MaxVersion that share a function with a
// non-empty tls.Config literal carrying neither pin. That shape is a
// comparison (e.g. measuring ClientHello sizes with and without the default
// groups) or a deliberately scoped client, not a program-wide override of
// the hybrid default.
func (fc *fileCtx) findScopedPins(file *ast.File) {
	if !fc.hasTLS {
		return
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncDecl:
			if x.Body != nil {
				fc.scopePinsIn(x.Body)
			}
			return false
		case *ast.FuncLit: // function literal outside any FuncDecl
			fc.scopePinsIn(x.Body)
			return false
		}
		return true
	})
}

func (fc *fileCtx) scopePinsIn(body ast.Node) {
	var pinned []*ast.CompositeLit
	hasDefault := false
	ast.Inspect(body, func(n ast.Node) bool {
		lit, ok := n.(*ast.CompositeLit)
		if !ok || lit.Type == nil || !fc.isTLSConfigType(lit.Type) {
			return true
		}
		switch pin, known := fc.tlsPins(lit); {
		case pin:
			pinned = append(pinned, lit)
		case known && len(lit.Elts) > 0: // &tls.Config{} is not a default config
			hasDefault = true
		}
		return true
	})
	if hasDefault {
		for _, lit := range pinned {
			fc.scoped[lit] = true
		}
	}
}

// tlsPins reports whether a tls.Config literal pins classical-only groups or
// TLS <= 1.2 (pin), and whether its groups and maximum version are known
// (known is false when either is set to something unresolved).
func (fc *fileCtx) tlsPins(lit *ast.CompositeLit) (pin, known bool) {
	known = true
	for _, el := range lit.Elts {
		kv, ok := el.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		k, ok := kv.Key.(*ast.Ident)
		if !ok {
			continue
		}
		switch k.Name {
		case "CurvePreferences":
			cl, ok := fc.curvePrefs(kv.Value)
			switch {
			case !ok:
				// An empty list or nil is the default; anything else is unknown.
				switch r := fc.resolve(kv.Value).(type) {
				case *ast.CompositeLit:
				case *ast.Ident:
					if r.Name != "nil" || r.Obj != nil {
						known = false
					}
				default:
					known = false
				}
			case cl.classicalOnly():
				pin = true
			case !cl.pq:
				known = false
			}
		case "MaxVersion":
			if _, ok := fc.maxVersionPin(kv.Value); ok {
				pin = true
			} else if !fc.isTLS13(kv.Value) {
				known = false
			}
		}
	}
	return pin, known
}

// markScoped turns a classical TLS pin into a scoped one: still reported,
// at MEDIUM confidence, but not an override of the module's posture.
func markScoped(f *model.Finding) {
	switch f.RuleID {
	case "QR301":
		f.Message = "TLS key-exchange groups pinned to classical-only, next to a tls.Config with default groups in the same function (comparison or scoped client); not counted as overriding the hybrid default"
	case "QR304":
		f.Message = "TLS maximum version pinned to 1.2, next to a tls.Config with default settings in the same function (comparison or scoped client); not counted as overriding the hybrid default"
	default:
		return
	}
	f.Confidence = model.ConfMedium
	f.ScopedPin = true
}

func (fc *fileCtx) sshKex(v ast.Expr, pos token.Pos) {
	lit, ok := v.(*ast.CompositeLit)
	if !ok || len(lit.Elts) == 0 {
		return
	}
	var names []string
	pq := ""
	for _, e := range lit.Elts {
		var n string
		switch t := e.(type) {
		case *ast.BasicLit:
			n, _ = strconv.Unquote(t.Value)
		case *ast.SelectorExpr:
			n = t.Sel.Name
		case *ast.Ident:
			if s, ok := fc.stringValue(t); ok {
				n = s
			} else {
				n = t.Name
			}
		}
		if n == "" {
			continue
		}
		names = append(names, n)
		// Label with the first ML-KEM entry, else sntrup761.
		if alg := sshPQAlg(n); alg != "" && (pq == "" || pq == sntrupKEX && alg != sntrupKEX) {
			pq = alg
		}
	}
	if len(names) == 0 {
		return
	}
	if pq != "" {
		fc.emitRange(pos, lit.End(), spec{rule: "QR600", alg: pq, status: model.StatusHybrid}, "ssh.Config.KeyExchanges", strings.Join(names, ", "))
		return
	}
	fc.emitRange(pos, lit.End(), spec{rule: "QR305", alg: "SSH-kex"}, "ssh.Config.KeyExchanges", strings.Join(names, ", "))
}

const sntrupKEX = "sntrup761x25519-sha512"

// sshPQAlg names the hybrid KEX of a post-quantum SSH algorithm name or
// golang.org/x/crypto/ssh constant, or returns "".
func sshPQAlg(n string) string {
	l := strings.ToLower(n)
	switch {
	case strings.Contains(l, "mlkem768x25519"):
		return "mlkem768x25519-sha256"
	case strings.Contains(l, "sntrup761"):
		return sntrupKEX
	case detect.IsPQGroupName(n):
		return "ML-KEM"
	}
	return ""
}

// ---- constant resolution and parameter helpers ----

// collectWrites records variables that are assigned after their declaration
// (or whose address is taken); propagating their initial value would guess.
func (fc *fileCtx) collectWrites(file *ast.File) {
	mark := func(e ast.Expr) {
		if id, ok := ast.Unparen(e).(*ast.Ident); ok && id.Obj != nil {
			fc.reassigned[id.Obj] = true
		}
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			for _, l := range x.Lhs {
				// groups[0] = ... changes the slice or array groups names.
				if ix, ok := ast.Unparen(l).(*ast.IndexExpr); ok {
					mark(ix.X)
					continue
				}
				id, ok := ast.Unparen(l).(*ast.Ident)
				if !ok || id.Obj == nil {
					continue
				}
				// `:=` declares new variables; one that redeclares an existing
				// variable (a, err := ...) assigns to it.
				if x.Tok != token.DEFINE || id.Obj.Decl != x {
					fc.reassigned[id.Obj] = true
				}
			}
		case *ast.IncDecStmt:
			mark(x.X)
		case *ast.UnaryExpr:
			if x.Op == token.AND {
				mark(x.X)
			}
		case *ast.RangeStmt:
			if x.Tok == token.ASSIGN {
				mark(x.Key)
				if x.Value != nil {
					mark(x.Value)
				}
			}
		}
		return true
	})
}

// resolve follows identifiers to the value they were declared with, using
// the parser's scope resolution (id.Obj): a local in one function never
// resolves to a same-named local in another, and a variable written after
// its declaration is not resolved. Identifiers declared in other files of
// the package are returned unchanged.
func (fc *fileCtx) resolve(e ast.Expr) ast.Expr {
	for i := 0; i < 4; i++ {
		e = ast.Unparen(e)
		id, ok := e.(*ast.Ident)
		if !ok || id.Obj == nil {
			return e
		}
		v := fc.valueOf(id.Obj)
		if v == nil {
			return e
		}
		e = v
	}
	return e
}

//lint:ignore SA1019 see fileCtx.reassigned
func (fc *fileCtx) valueOf(obj *ast.Object) ast.Expr {
	switch obj.Kind {
	case ast.Con:
	case ast.Var:
		if fc.reassigned[obj] {
			return nil
		}
	default:
		return nil
	}
	switch d := obj.Decl.(type) {
	case *ast.ValueSpec:
		if len(d.Values) != len(d.Names) {
			return nil // iota repetition or a multi-value call
		}
		for i, n := range d.Names {
			if n.Obj == obj {
				return d.Values[i]
			}
		}
	case *ast.AssignStmt:
		if d.Tok != token.DEFINE || len(d.Lhs) != len(d.Rhs) {
			return nil
		}
		for i, l := range d.Lhs {
			if id, ok := l.(*ast.Ident); ok && id.Obj == obj {
				return d.Rhs[i]
			}
		}
	}
	return nil
}

// ellipticCurve resolves e to a crypto/elliptic curve constructor call
// (elliptic.P256()) and returns the curve name, or "".
func (fc *fileCtx) ellipticCurve(e ast.Expr) string {
	c, ok := fc.resolve(e).(*ast.CallExpr)
	if !ok || len(c.Args) != 0 {
		return ""
	}
	s, ok := c.Fun.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	if p, ok := fc.pkgPath(s.X); !ok || p != "crypto/elliptic" {
		return ""
	}
	return curveNames[s.Sel.Name]
}

func (fc *fileCtx) stringValue(e ast.Expr) (string, bool) {
	if bl, ok := fc.resolve(e).(*ast.BasicLit); ok && bl.Kind == token.STRING {
		s, err := strconv.Unquote(bl.Value)
		return s, err == nil
	}
	return "", false
}

func intArg(i int) paramFn {
	return func(fc *fileCtx, args []astExpr) string {
		if i >= len(args) {
			return ""
		}
		if bl, ok := fc.resolve(args[i]).(*ast.BasicLit); ok && bl.Kind == token.INT {
			return bl.Value
		}
		return ""
	}
}

var curveNames = map[string]string{"P224": "P-224", "P256": "P-256", "P384": "P-384", "P521": "P-521"}

func curveArg(i int) paramFn {
	return func(fc *fileCtx, args []astExpr) string {
		if i >= len(args) {
			return ""
		}
		if c, ok := fc.resolve(args[i]).(*ast.CallExpr); ok {
			if s, ok := c.Fun.(*ast.SelectorExpr); ok {
				if n, ok := curveNames[s.Sel.Name]; ok {
					return n
				}
				if s.Sel.Name == "S256" { // go-ethereum / btcec secp256k1 curve
					return "secp256k1"
				}
			}
		}
		return ""
	}
}

func mldsaArg(i int) paramFn {
	return func(fc *fileCtx, args []astExpr) string {
		if i >= len(args) {
			return ""
		}
		if c, ok := fc.resolve(args[i]).(*ast.CallExpr); ok {
			if s, ok := c.Fun.(*ast.SelectorExpr); ok && strings.HasPrefix(s.Sel.Name, "MLDSA") {
				return "ML-DSA-" + strings.TrimPrefix(s.Sel.Name, "MLDSA")
			}
		}
		return ""
	}
}

func hasKV(godebug, key, val string) bool {
	for _, kv := range strings.Split(godebug, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(kv), "=")
		if ok && k == key && v == val {
			return true
		}
	}
	return false
}
