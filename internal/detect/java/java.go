//go:build cgo

// Package java is the Java AST detector (tree-sitter; tier ast, confidence
// HIGH). JCA getInstance calls are resolved with single-file constant
// propagation; Bouncy Castle ML-KEM/ML-DSA classes are always classified as
// post-quantum, never classical (the 258 → 38 false-positive lesson).
package java

import (
	"sort"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"
	tsjava "github.com/tree-sitter/tree-sitter-java/bindings/go"

	"github.com/Jaisev-Sachdev/qready/internal/detect"
	"github.com/Jaisev-Sachdev/qready/internal/detect/tsutil"
	"github.com/Jaisev-Sachdev/qready/internal/model"
)

// Available reports whether the AST tier is compiled in (CGO builds).
func Available() bool { return true }

// New returns the Java AST detector.
func New() detect.Detector { return Detector{} }

// Detector implements detect.Detector.
type Detector struct{}

var lang = sitter.NewLanguage(tsjava.Language())

type ctx struct {
	in        detect.Input
	src       []byte
	explicit  map[string]string // simple class name -> FQN
	wildcards []string          // imported packages (import a.b.*)
	decls     map[declKey][]*decl
	hasSSL    bool
	out       []model.Finding
}

// Detect parses and analyses one Java file.
func (Detector) Detect(in detect.Input) (detect.Output, error) {
	p := sitter.NewParser()
	defer p.Close()
	if err := p.SetLanguage(lang); err != nil {
		return detect.Output{}, err
	}
	tree := p.Parse(in.Src, nil)
	if tree == nil {
		return detect.Output{}, nil
	}
	defer tree.Close()
	root := tree.RootNode()
	c := &ctx{in: in, src: in.Src, explicit: map[string]string{}, decls: map[declKey][]*decl{}}

	var imports []string
	tsutil.Walk(root, func(n *sitter.Node) {
		switch n.Kind() {
		case "import_declaration":
			t := strings.TrimSpace(c.text(n))
			t = strings.TrimSuffix(strings.TrimPrefix(t, "import"), ";")
			t = strings.TrimSpace(t)
			if strings.HasPrefix(t, "static ") {
				return
			}
			t = strings.Join(strings.Fields(t), "")
			imports = append(imports, t)
			if strings.HasSuffix(t, ".*") {
				c.wildcards = append(c.wildcards, strings.TrimSuffix(t, ".*"))
			} else if i := strings.LastIndexByte(t, '.'); i > 0 {
				c.explicit[t[i+1:]] = t
			}
			if strings.HasPrefix(t, "javax.net.ssl") {
				c.hasSSL = true
			}
		default:
			c.collectDecl(n)
		}
	})
	tsutil.Walk(root, c.collectWrite)

	tsutil.Walk(root, func(n *sitter.Node) {
		switch n.Kind() {
		case "method_invocation":
			c.invocation(n)
		case "object_creation_expression":
			c.creation(n)
		case "field_access":
			c.fieldAccess(n)
		}
	})
	sort.Strings(imports)
	return detect.Output{Findings: c.out, Facts: detect.Facts{Imports: imports}}, nil
}

func (c *ctx) text(n *sitter.Node) string { return n.Utf8Text(c.src) }

// fqn resolves a simple or qualified class name to a fully qualified name.
func (c *ctx) fqn(name string) string {
	name = strings.Join(strings.Fields(name), "")
	if i := strings.IndexByte(name, '<'); i >= 0 {
		name = name[:i]
	}
	if strings.Contains(name, ".") {
		// Either already qualified (java.security.Signature) or Outer.Inner.
		first := strings.SplitN(name, ".", 2)
		if f, ok := c.explicit[first[0]]; ok {
			return f + "." + first[1]
		}
		return name
	}
	if f, ok := c.explicit[name]; ok {
		return f
	}
	if pkg, ok := jcaClasses[name]; ok {
		for _, w := range c.wildcards {
			if w == pkg {
				return pkg + "." + name
			}
		}
	}
	for _, w := range c.wildcards {
		for _, lib := range []string{"org.bouncycastle", "com.nimbusds", "io.jsonwebtoken", "com.auth0.jwt"} {
			if strings.HasPrefix(w, lib) {
				return w + "." + name
			}
		}
	}
	return ""
}

func simple(fqn string) string {
	if i := strings.LastIndexByte(fqn, '.'); i >= 0 {
		return fqn[i+1:]
	}
	return fqn
}

func (c *ctx) args(n *sitter.Node) []*sitter.Node {
	al := n.ChildByFieldName("arguments")
	if al == nil {
		return nil
	}
	var out []*sitter.Node
	for i := uint(0); i < al.NamedChildCount(); i++ {
		a := al.NamedChild(i)
		if k := a.Kind(); k == "line_comment" || k == "block_comment" {
			continue
		}
		out = append(out, a)
	}
	return out
}

// deref follows an identifier to its initialiser when that is certain (see
// valueOf): scope-aware, so a local in one method never resolves to a
// same-named local in another.
func (c *ctx) deref(n *sitter.Node) *sitter.Node {
	for i := 0; n != nil && i < 4 && n.Kind() == "identifier"; i++ {
		v := c.valueOf(n)
		if v == nil {
			break
		}
		n = v
	}
	return n
}

func (c *ctx) str(n *sitter.Node) (string, bool) {
	n = c.deref(n)
	if n == nil || n.Kind() != "string_literal" {
		return "", false
	}
	return tsutil.Unquote(c.text(n))
}

func (c *ctx) strList(n *sitter.Node) []string {
	n = c.deref(n)
	if n == nil {
		return nil
	}
	if s, ok := c.str(n); ok {
		return []string{s}
	}
	if n.Kind() == "array_creation_expression" {
		n = n.ChildByFieldName("value")
		if n == nil {
			return nil
		}
	}
	if n.Kind() != "array_initializer" {
		return nil
	}
	var out []string
	for i := uint(0); i < n.NamedChildCount(); i++ {
		if s, ok := c.str(n.NamedChild(i)); ok {
			out = append(out, s)
		}
	}
	return out
}

func (c *ctx) emit(n *sitter.Node, s spec, symbol, params string) {
	line, col := tsutil.Line(n)
	f := detect.New(c.in, s.rule, s.alg, params, symbol, line, col, model.TierAST, model.ConfHigh)
	if el := tsutil.EndLine(n); el > line {
		f.Loc.EndLine = el
	}
	if s.status != "" {
		f.Status = s.status
	}
	if s.role != "" {
		f.Role = s.role
	}
	c.out = append(c.out, f)
}

func (c *ctx) invocation(n *sitter.Node) {
	name := n.ChildByFieldName("name")
	if name == nil {
		return
	}
	method := c.text(name)
	obj := n.ChildByFieldName("object")
	args := c.args(n)
	objFQN := ""
	if obj != nil {
		switch obj.Kind() {
		case "identifier", "scoped_identifier", "field_access":
			objFQN = c.fqn(c.text(obj))
		}
	}

	switch method {
	case "getInstance":
		if len(args) == 0 {
			return
		}
		cls := simple(objFQN)
		if pkg, ok := jcaClasses[cls]; ok && objFQN == pkg+"."+cls {
			alg, ok := c.str(args[0])
			if !ok {
				return
			}
			if s, ok := jcaSpec(cls, alg); ok {
				params := s.params
				if params == "" {
					params = alg
				}
				c.emit(n, s, cls+".getInstance", params)
			}
			return
		}
		if objFQN == "javax.net.ssl.SSLContext" {
			if v, ok := c.str(args[0]); ok && (v == "TLSv1.2" || v == "TLSv1.1" || v == "TLSv1") {
				c.emit(n, spec{rule: "QR304", alg: "TLS1.2"}, "SSLContext.getInstance", v)
			}
		}
	case "setNamedGroups":
		if !c.hasSSL || len(args) == 0 {
			return
		}
		c.groups(n, c.strList(args[0]), "SSLParameters.setNamedGroups")
	case "setProperty":
		if len(args) == 2 && (objFQN == "System" || objFQN == "java.lang.System" || (obj != nil && c.text(obj) == "System")) {
			if k, ok := c.str(args[0]); ok && k == "jdk.tls.namedGroups" {
				if v, ok := c.str(args[1]); ok {
					c.groups(n, strings.Split(v, ","), "jdk.tls.namedGroups")
				}
			}
		}
	case "setEnabledProtocols", "setProtocols":
		if !c.hasSSL || len(args) == 0 {
			return
		}
		ps := c.strList(args[0])
		if len(ps) == 0 {
			return
		}
		has13 := false
		for _, p := range ps {
			if p == "TLSv1.3" {
				has13 = true
			}
		}
		if !has13 {
			c.emit(n, spec{rule: "QR304", alg: "TLS1.2"}, method, strings.Join(ps, ","))
		}
	default:
		// auth0 java-jwt: Algorithm.RSA256(...), Algorithm.ECDSA256(...)
		if objFQN == "com.auth0.jwt.algorithms.Algorithm" {
			if m := auth0Alg.FindStringSubmatch(method); m != nil {
				alg := "RSA"
				if m[1] == "ECDSA" {
					alg = "ECDSA"
				}
				c.emit(n, spec{rule: "QR200", alg: alg}, "Algorithm."+method, method)
			}
		}
	}
}

func (c *ctx) groups(n *sitter.Node, groups []string, symbol string) {
	if len(groups) == 0 {
		return
	}
	for i := range groups {
		groups[i] = strings.TrimSpace(groups[i])
	}
	list := strings.Join(groups, ",")
	for _, g := range groups {
		if detect.IsPQGroupName(g) {
			c.emit(n, spec{rule: "QR600", alg: "X25519MLKEM768", status: model.StatusHybrid}, symbol, list)
			return
		}
	}
	c.emit(n, spec{rule: "QR301", alg: "TLS-groups"}, symbol, list)
}

func (c *ctx) creation(n *sitter.Node) {
	t := n.ChildByFieldName("type")
	if t == nil {
		return
	}
	fq := c.fqn(c.text(t))
	if fq == "" {
		return
	}
	cls := simple(fq)
	switch {
	case strings.HasPrefix(fq, "org.bouncycastle."):
		if s, ok := pqSpec(cls); ok {
			c.emit(n, s, "new "+cls, "")
			return
		}
		if s, ok := bcClasses[cls]; ok {
			c.emit(n, s, "new "+cls, s.params)
		}
	case strings.HasPrefix(fq, "com.nimbusds."):
		if s, ok := pqSpec(cls); ok {
			c.emit(n, s, "new "+cls, "")
			return
		}
		if s, ok := nimbusClasses[cls]; ok {
			c.emit(n, s, "new "+cls, s.params)
		}
	}
}

func (c *ctx) fieldAccess(n *sitter.Node) {
	obj, field := n.ChildByFieldName("object"), n.ChildByFieldName("field")
	if obj == nil || field == nil {
		return
	}
	// Skip the inner node of Jwts.SIG.RS256 (handled at the outer level).
	if p := n.Parent(); p != nil && p.Kind() == "field_access" {
		if po := p.ChildByFieldName("object"); po != nil && po.StartByte() == n.StartByte() && po.EndByte() == n.EndByte() {
			return
		}
	}
	fq := c.fqn(c.text(obj))
	switch fq {
	case "io.jsonwebtoken.SignatureAlgorithm", "io.jsonwebtoken.Jwts.SIG", "io.jsonwebtoken.Jwts.KEY",
		"com.nimbusds.jose.JWSAlgorithm", "com.nimbusds.jose.JWEAlgorithm":
		name := c.text(field)
		if s, ok := joseField(name); ok {
			sym := simple(fq) + "." + name
			if strings.HasSuffix(fq, "Jwts.SIG") || strings.HasSuffix(fq, "Jwts.KEY") {
				sym = "Jwts." + simple(fq) + "." + name
			}
			c.emit(n, s, sym, name)
		}
	}
}
