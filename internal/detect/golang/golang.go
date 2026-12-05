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
	consts  map[string]ast.Expr
	out     []model.Finding
	hasTLS  bool
	hasSSH  bool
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
	fc := &fileCtx{in: in, fset: fset, imports: map[string]string{}, consts: map[string]ast.Expr{}}
	out := detect.Output{Facts: detect.Facts{Package: file.Name.Name, GoDebug: map[string]string{}}}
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
				if k == "tlsmlkem" && v == "0" {
					fc.emitAt(c.Pos(), spec{rule: "QR302", alg: "TLS-groups", params: "tlsmlkem=0"}, "//go:debug tlsmlkem=0")
				}
			}
		}
	}

	collectConsts(file, fc.consts)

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

func (fc *fileCtx) emitRange(pos, end token.Pos, s spec, symbol, params string) {
	p := fc.fset.Position(pos)
	f := detect.New(fc.in, s.rule, s.alg, params, symbol, p.Line, p.Column, model.TierAST, model.ConfHigh)
	if e := fc.fset.Position(end); e.Line > p.Line {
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
		for _, el := range x.Elts {
			kv, ok := el.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			if k, ok := kv.Key.(*ast.Ident); ok {
				fc.tlsField(k.Name, kv.Value, kv.Pos())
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
			if fc.hasTLS {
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
		lit, ok := v.(*ast.CompositeLit)
		if !ok || len(lit.Elts) == 0 {
			return // variable (unresolved) or empty list (= Go default)
		}
		var names []string
		for _, e := range lit.Elts {
			switch t := e.(type) {
			case *ast.SelectorExpr:
				if p, ok := fc.pkgPath(t.X); ok && p == "crypto/tls" {
					names = append(names, t.Sel.Name)
				}
			case *ast.Ident:
				names = append(names, t.Name)
			}
		}
		if len(names) == 0 {
			return
		}
		list := strings.Join(names, ", ")
		hasPQ, hasKyber := false, false
		for _, n := range names {
			if detect.IsPQGroupName(n) {
				hasPQ = true
			}
			if detect.IsKyberDraftName(n) {
				hasKyber = true
			}
		}
		switch {
		case hasPQ:
			// The tls.X25519MLKEM768 selector inside the list is reported by
			// selector(); nothing more to add here.
		case hasKyber:
			// reported by selector() as QR303
		default:
			fc.emitRange(pos, lit.End(), spec{rule: "QR301", alg: "TLS-groups"}, "tls.Config.CurvePreferences", list)
		}
	case "MaxVersion":
		if s, ok := v.(*ast.SelectorExpr); ok {
			if p, ok := fc.pkgPath(s.X); ok && p == "crypto/tls" {
				switch s.Sel.Name {
				case "VersionTLS12", "VersionTLS11", "VersionTLS10", "VersionSSL30":
					fc.emitRange(pos, v.End(), spec{rule: "QR304", alg: "TLS1.2"}, "tls.Config.MaxVersion", s.Sel.Name)
				}
			}
		}
	}
}

func (fc *fileCtx) sshKex(v ast.Expr, pos token.Pos) {
	lit, ok := v.(*ast.CompositeLit)
	if !ok || len(lit.Elts) == 0 {
		return
	}
	var names []string
	pq := false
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
		if detect.IsPQGroupName(n) {
			pq = true
		}
	}
	if len(names) == 0 {
		return
	}
	if pq {
		fc.emitRange(pos, lit.End(), spec{rule: "QR600", alg: "mlkem768x25519-sha256", status: model.StatusHybrid}, "ssh.Config.KeyExchanges", strings.Join(names, ", "))
		return
	}
	fc.emitRange(pos, lit.End(), spec{rule: "QR305", alg: "SSH-kex"}, "ssh.Config.KeyExchanges", strings.Join(names, ", "))
}

// ---- constant resolution and parameter helpers ----

func collectConsts(file *ast.File, m map[string]ast.Expr) {
	ast.Inspect(file, func(n ast.Node) bool {
		gd, ok := n.(*ast.GenDecl)
		if !ok || (gd.Tok != token.CONST && gd.Tok != token.VAR) {
			return true
		}
		for _, sp := range gd.Specs {
			vs, ok := sp.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, name := range vs.Names {
				if i < len(vs.Values) {
					m[name.Name] = vs.Values[i]
				}
			}
		}
		return true
	})
}

func (fc *fileCtx) resolve(e ast.Expr) ast.Expr {
	for i := 0; i < 4; i++ {
		id, ok := e.(*ast.Ident)
		if !ok {
			return e
		}
		v, ok := fc.consts[id.Name]
		if !ok {
			return e
		}
		e = v
	}
	return e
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
