//go:build cgo

// Package python is the Python AST detector (tree-sitter; tier ast,
// confidence HIGH). Callees are resolved to fully qualified names through
// the file's import table, so `rsa.generate_private_key(...)` only matches
// when `rsa` was imported from cryptography's asymmetric package.
package python

import (
	"regexp"
	"sort"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"
	tspython "github.com/tree-sitter/tree-sitter-python/bindings/go"

	"github.com/Jaisev-Sachdev/qready/internal/detect"
	"github.com/Jaisev-Sachdev/qready/internal/detect/tsutil"
	"github.com/Jaisev-Sachdev/qready/internal/model"
)

// Available reports whether the AST tier is compiled in (CGO builds).
func Available() bool { return true }

// New returns the Python AST detector.
func New() detect.Detector { return Detector{} }

// Detector implements detect.Detector.
type Detector struct{}

var lang = sitter.NewLanguage(tspython.Language())

type ctx struct {
	in     detect.Input
	src    []byte
	bind   map[string]string // local name -> qualified name
	scopes map[uintptr]*scope
	hasSSL bool
	out    []model.Finding
}

// Detect parses and analyses one Python file.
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
	c := &ctx{in: in, src: in.Src, bind: map[string]string{}, scopes: map[uintptr]*scope{}}

	var imports []string
	tsutil.Walk(root, func(n *sitter.Node) {
		switch n.Kind() {
		case "import_statement":
			for i := uint(0); i < n.NamedChildCount(); i++ {
				ch := n.NamedChild(i)
				switch ch.Kind() {
				case "dotted_name":
					full := c.text(ch)
					first := strings.SplitN(full, ".", 2)[0]
					c.bind[first] = first
					c.addBinding(ch, first, binding{imported: true})
					imports = append(imports, full)
				case "aliased_import":
					name, alias := ch.ChildByFieldName("name"), ch.ChildByFieldName("alias")
					if name != nil && alias != nil {
						c.bind[c.text(alias)] = norm(c.text(name))
						c.addBinding(alias, c.text(alias), binding{imported: true})
						imports = append(imports, c.text(name))
					}
				}
			}
		case "import_from_statement":
			mod := n.ChildByFieldName("module_name")
			if mod == nil || mod.Kind() != "dotted_name" {
				return // relative imports are first-party
			}
			m := norm(c.text(mod))
			imports = append(imports, m)
			for i := uint(0); i < n.NamedChildCount(); i++ {
				ch := n.NamedChild(i)
				if ch.StartByte() == mod.StartByte() {
					continue // the module_name node itself
				}
				switch ch.Kind() {
				case "dotted_name":
					c.bind[c.text(ch)] = m + "." + c.text(ch)
					c.addBinding(ch, c.text(ch), binding{imported: true})
				case "aliased_import":
					name, alias := ch.ChildByFieldName("name"), ch.ChildByFieldName("alias")
					if name != nil && alias != nil {
						c.bind[c.text(alias)] = m + "." + c.text(name)
						c.addBinding(alias, c.text(alias), binding{imported: true})
					}
				}
			}
		default:
			c.collectBindings(n)
		}
	})
	for _, q := range c.bind {
		if q == "ssl" || strings.HasPrefix(q, "ssl.") {
			c.hasSSL = true
		}
	}

	tsutil.Walk(root, func(n *sitter.Node) {
		switch n.Kind() {
		case "call":
			c.call(n)
		case "assignment":
			c.assignment(n)
		}
	})
	sort.Strings(imports)
	return detect.Output{Findings: c.out, Facts: detect.Facts{Imports: dedupe(imports)}}, nil
}

func norm(q string) string {
	if strings.HasPrefix(q, "Cryptodome.") || q == "Cryptodome" {
		return "Crypto" + strings.TrimPrefix(q, "Cryptodome")
	}
	return q
}

func (c *ctx) text(n *sitter.Node) string { return n.Utf8Text(c.src) }

// qualify resolves a callee expression to a dotted name via imports. A name
// bound locally (a parameter or assignment in an enclosing function) shadows
// the import. Calls are not looked through: in a.b().c() only a.b is a
// module-qualified name, c is a method of whatever a.b() returned.
func (c *ctx) qualify(n *sitter.Node) (string, bool) {
	if n == nil {
		return "", false
	}
	switch n.Kind() {
	case "identifier":
		q, ok := c.bind[c.text(n)]
		if ok && c.shadowed(n) {
			return "", false
		}
		return q, ok
	case "attribute":
		q, ok := c.qualify(n.ChildByFieldName("object"))
		if !ok {
			return "", false
		}
		a := n.ChildByFieldName("attribute")
		if a == nil {
			return "", false
		}
		return q + "." + c.text(a), true
	}
	return "", false
}

func (c *ctx) lookup(q string) (spec, bool) {
	if s, ok := exact[q]; ok {
		return s, true
	}
	for _, p := range prefixes {
		if strings.HasPrefix(q, p.prefix) {
			return p.s, true
		}
	}
	return spec{}, false
}

func (c *ctx) args(call *sitter.Node) ([]*sitter.Node, map[string]*sitter.Node) {
	al := call.ChildByFieldName("arguments")
	kw := map[string]*sitter.Node{}
	var pos []*sitter.Node
	if al == nil || al.Kind() != "argument_list" {
		return pos, kw
	}
	for i := uint(0); i < al.NamedChildCount(); i++ {
		a := al.NamedChild(i)
		switch a.Kind() {
		case "comment", "list_splat", "dictionary_splat":
		case "keyword_argument":
			if k, v := a.ChildByFieldName("name"), a.ChildByFieldName("value"); k != nil && v != nil {
				kw[c.text(k)] = v
			}
		default:
			pos = append(pos, a)
		}
	}
	return pos, kw
}

// deref follows an identifier to the value it was assigned, when that is
// certain: exactly one binding in the scope that owns the name at this use
// (Python scoping: function, lambda, comprehension, class body, module), and
// that binding a plain `name = value`. Otherwise the identifier is returned.
func (c *ctx) deref(n *sitter.Node) *sitter.Node {
	for i := 0; n != nil && i < 4 && n.Kind() == "identifier"; i++ {
		bs := c.bindingsFor(n)
		if len(bs) != 1 || bs[0].value == nil {
			break
		}
		n = bs[0].value
	}
	return n
}

func (c *ctx) str(n *sitter.Node) (string, bool) {
	n = c.deref(n)
	if n == nil || n.Kind() != "string" {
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
	if n.Kind() != "list" && n.Kind() != "tuple" {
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

// lastName returns the final identifier of a call/attribute/identifier.
func (c *ctx) lastName(n *sitter.Node) string {
	n = c.deref(n)
	if n == nil {
		return ""
	}
	if n.Kind() == "call" {
		n = n.ChildByFieldName("function")
		if n == nil {
			return ""
		}
	}
	t := c.text(n)
	if i := strings.LastIndexByte(t, '.'); i >= 0 {
		t = t[i+1:]
	}
	return t
}

func pick(pos []*sitter.Node, kw map[string]*sitter.Node, i int, names ...string) *sitter.Node {
	for _, n := range names {
		if v, ok := kw[n]; ok {
			return v
		}
	}
	if i >= 0 && i < len(pos) {
		return pos[i]
	}
	return nil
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

func shortSym(q string) string {
	parts := strings.Split(q, ".")
	if len(parts) > 2 {
		parts = parts[len(parts)-2:]
	}
	return strings.Join(parts, ".")
}

var ssl12 = map[string]bool{
	"ssl.PROTOCOL_TLSv1_2": true, "ssl.PROTOCOL_TLSv1_1": true, "ssl.PROTOCOL_TLSv1": true,
	"ssl.TLSVersion.TLSv1_2": true, "ssl.TLSVersion.TLSv1_1": true, "ssl.TLSVersion.TLSv1": true,
}

func (c *ctx) call(n *sitter.Node) {
	fn := n.ChildByFieldName("function")
	if fn == nil {
		return
	}
	pos, kw := c.args(n)

	// ssl context group pinning: ctx.set_ecdh_curve("prime256v1")
	if c.hasSSL && fn.Kind() == "attribute" {
		if a := fn.ChildByFieldName("attribute"); a != nil && c.text(a) == "set_ecdh_curve" {
			if v, ok := c.str(pick(pos, kw, 0, "curve_name")); ok {
				if detect.IsPQGroupName(v) {
					c.emit(n, spec{rule: "QR600", alg: "X25519MLKEM768", status: model.StatusHybrid}, "SSLContext.set_ecdh_curve", v)
				} else {
					c.emit(n, spec{rule: "QR301", alg: "TLS-groups"}, "SSLContext.set_ecdh_curve", v)
				}
			}
			return
		}
	}

	q, ok := c.qualify(fn)
	if !ok {
		return
	}
	q = norm(q)
	if q == "ssl.SSLContext" || q == "ssl.wrap_socket" {
		if a := pick(pos, kw, 0, "protocol", "ssl_version"); a != nil {
			if aq, ok := c.qualify(c.deref(a)); ok && ssl12[aq] {
				c.emit(n, spec{rule: "QR304", alg: "TLS1.2"}, q, strings.TrimPrefix(aq, "ssl."))
			}
		}
		return
	}
	s, ok := c.lookup(q)
	if !ok {
		return
	}
	params := s.params
	sym := shortSym(q)
	switch s.pfn {
	case "keysize":
		if v := c.deref(pick(pos, kw, 1, "key_size")); v != nil && v.Kind() == "integer" {
			params = c.text(v)
		}
	case "bits0":
		if v := c.deref(pick(pos, kw, 0, "bits", "nbits")); v != nil && v.Kind() == "integer" {
			params = c.text(v)
		}
	case "curve", "curve1":
		idx := 0
		if s.pfn == "curve1" {
			idx = 1
		}
		if v := pick(pos, kw, idx, "curve"); v != nil {
			if cn, ok := curveByClass[c.lastName(v)]; ok {
				params = cn
			}
		}
	case "ecdsacurve":
		if v := pick(pos, kw, -1, "curve"); v != nil {
			if cn, ok := curveByClass[c.lastName(v)]; ok {
				params = cn
			}
		}
	case "eccurve":
		if v, ok := c.str(pick(pos, kw, -1, "curve")); ok {
			lv := strings.ToLower(v)
			switch {
			case strings.Contains(lv, "ed25519"):
				s = spec{rule: "QR201", alg: "Ed25519"}
			case strings.Contains(lv, "ed448"):
				s = spec{rule: "QR201", alg: "Ed448"}
			case strings.Contains(lv, "curve25519"):
				s = spec{rule: "QR101", alg: "X25519"}
			}
			params = v
		}
	case "jwtalg":
		var algs []string
		algs = append(algs, c.strList(pick(pos, kw, -1, "algorithm", "algorithms"))...)
		if len(algs) == 0 && len(pos) > 0 && c.deref(pos[0]).Kind() == "dictionary" {
			algs = c.dictAlg(c.deref(pos[0]))
		}
		for _, a := range algs {
			if js, ok := jwsAlg(a); ok {
				c.emit(n, js, sym, a)
			}
		}
		return
	case "jwk":
		kty, _ := c.str(kw["kty"])
		crv, _ := c.str(kw["crv"])
		switch strings.ToUpper(kty) {
		case "RSA":
			s = spec{rule: "QR110", alg: "RSA"}
			params = ""
		case "EC":
			s = spec{rule: "QR110", alg: "EC"}
			params = crv
		case "OKP":
			switch strings.ToLower(crv) {
			case "ed25519":
				s = spec{rule: "QR201", alg: "Ed25519"}
			case "ed448":
				s = spec{rule: "QR201", alg: "Ed448"}
			case "x25519":
				s = spec{rule: "QR101", alg: "X25519"}
			case "x448":
				s = spec{rule: "QR101", alg: "X448"}
			default:
				return
			}
		default:
			return
		}
	case "oqs":
		v, ok := c.str(pick(pos, kw, 0, "alg_name"))
		if !ok {
			break
		}
		params = v
		s = pqByName(v, s)
	case "pqcrypto":
		parts := strings.Split(q, ".")
		if len(parts) >= 3 {
			params = parts[2]
			s = pqByName(parts[2], s)
		}
	case "pkcs1v15":
		switch c.receivingMethod(n) {
		case "encrypt", "decrypt":
			s = spec{rule: "QR100", alg: "RSA"}
		case "sign", "verify", "recover_data_from_signature":
			s = spec{rule: "QR201", alg: "RSA"}
		}
	}
	c.emit(n, s, sym, params)
}

// receivingMethod returns the method name of the call that n is passed to
// as an argument (pub.encrypt(data, n) -> "encrypt"), or "".
func (c *ctx) receivingMethod(n *sitter.Node) string {
	p := n.Parent()
	if p != nil && p.Kind() == "keyword_argument" {
		p = p.Parent()
	}
	if p == nil || p.Kind() != "argument_list" {
		return ""
	}
	call := p.Parent()
	if call == nil || call.Kind() != "call" {
		return ""
	}
	fn := call.ChildByFieldName("function")
	if fn == nil || fn.Kind() != "attribute" {
		return ""
	}
	if a := fn.ChildByFieldName("attribute"); a != nil {
		return c.text(a)
	}
	return ""
}

func (c *ctx) dictAlg(d *sitter.Node) []string {
	var out []string
	for i := uint(0); i < d.NamedChildCount(); i++ {
		p := d.NamedChild(i)
		if p.Kind() != "pair" {
			continue
		}
		if k, ok := c.str(p.ChildByFieldName("key")); ok && k == "alg" {
			if v, ok := c.str(p.ChildByFieldName("value")); ok {
				out = append(out, v)
			}
		}
	}
	return out
}

var jwsRe = regexp.MustCompile(`^(RS|PS|ES)(256|384|512|256K)$`)

// jwsAlg maps a JOSE alg to a spec; HMAC and "none" are not public-key.
func jwsAlg(a string) (spec, bool) {
	switch {
	case jwsRe.MatchString(a):
		switch a[:2] {
		case "ES":
			if strings.HasSuffix(a, "K") {
				return spec{rule: "QR200", alg: "secp256k1"}, true
			}
			return spec{rule: "QR200", alg: "ECDSA"}, true
		default:
			return spec{rule: "QR200", alg: "RSA"}, true
		}
	case a == "EdDSA" || a == "Ed25519":
		return spec{rule: "QR200", alg: "Ed25519"}, true
	case strings.HasPrefix(a, "ML-DSA"):
		return spec{rule: "QR601", alg: "ML-DSA"}, true
	case strings.HasPrefix(a, "RSA-OAEP") || a == "RSA1_5":
		return spec{rule: "QR100", alg: "RSA"}, true
	case strings.HasPrefix(a, "ECDH-ES"):
		return spec{rule: "QR101", alg: "ECDH"}, true
	}
	return spec{}, false
}

// pqByName classifies a liboqs / pqcrypto algorithm name.
func pqByName(v string, def spec) spec {
	l := strings.ToLower(strings.ReplaceAll(v, "_", "-"))
	switch {
	case strings.Contains(l, "ml-kem"):
		return spec{rule: "QR600", alg: "ML-KEM"}
	case strings.Contains(l, "kyber"):
		return spec{rule: "QR303", alg: "Kyber"}
	case strings.Contains(l, "ml-dsa"):
		return spec{rule: "QR601", alg: "ML-DSA"}
	case strings.Contains(l, "dilithium"):
		return spec{rule: "QR303", alg: "Dilithium", role: model.RoleSIG}
	case strings.Contains(l, "slh-dsa") || strings.Contains(l, "sphincs"):
		return spec{rule: "QR601", alg: "SLH-DSA"}
	case strings.Contains(l, "frodo"):
		return spec{rule: "QR600", alg: "FrodoKEM"}
	case strings.Contains(l, "hqc"):
		return spec{rule: "QR600", alg: "HQC"}
	case strings.Contains(l, "mceliece"):
		return spec{rule: "QR600", alg: "Classic-McEliece"}
	case strings.Contains(l, "falcon") || strings.Contains(l, "fn-dsa"):
		return spec{rule: "QR601", alg: "Falcon"}
	}
	return def
}

func (c *ctx) assignment(n *sitter.Node) {
	l, r := n.ChildByFieldName("left"), n.ChildByFieldName("right")
	if l == nil || r == nil || l.Kind() != "attribute" || !c.hasSSL {
		return
	}
	a := l.ChildByFieldName("attribute")
	if a == nil || c.text(a) != "maximum_version" {
		return
	}
	if q, ok := c.qualify(r); ok && ssl12[q] {
		c.emit(n, spec{rule: "QR304", alg: "TLS1.2"}, "SSLContext.maximum_version", strings.TrimPrefix(q, "ssl."))
	}
}

func dedupe(s []string) []string {
	out := s[:0]
	for i, v := range s {
		if i == 0 || v != s[i-1] {
			out = append(out, v)
		}
	}
	return out
}
