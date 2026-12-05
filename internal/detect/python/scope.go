//go:build cgo

package python

import sitter "github.com/tree-sitter/go-tree-sitter"

// binding is one binding of a name in a scope.
type binding struct {
	value    *sitter.Node // the expression of a plain `name = value`; nil otherwise
	imported bool         // bound by an import statement
}

// scope holds the bindings of one Python scope (module, function, lambda,
// class body or comprehension).
type scope struct {
	names map[string][]binding
	// outer holds names declared `global` (true) or `nonlocal` (false).
	outer map[string]bool
}

// valueKinds are the expressions deref follows a binding to.
var valueKinds = map[string]bool{
	"string": true, "integer": true, "list": true, "tuple": true,
	"identifier": true, "attribute": true, "call": true,
}

func isComprehension(kind string) bool {
	switch kind {
	case "list_comprehension", "set_comprehension", "dictionary_comprehension", "generator_expression":
		return true
	}
	return false
}

// scopeChain lists the scope nodes enclosing n, innermost first. Default
// values, decorators, annotations and base classes are evaluated in the
// enclosing scope, so a function, lambda or class only counts when n lies in
// its body. Parameters are bound by bindParams.
func scopeChain(n *sitter.Node) []*sitter.Node {
	var chain []*sitter.Node
	child := n
	for p := n.Parent(); p != nil; child, p = p, p.Parent() {
		switch k := p.Kind(); {
		case k == "function_definition" || k == "lambda" || k == "class_definition":
			if b := p.ChildByFieldName("body"); b != nil && b.Id() == child.Id() {
				chain = append(chain, p)
			}
		case k == "module" || isComprehension(k):
			chain = append(chain, p)
		}
	}
	return chain
}

func (c *ctx) scopeAt(s *sitter.Node) *scope {
	sc := c.scopes[s.Id()]
	if sc == nil {
		sc = &scope{names: map[string][]binding{}, outer: map[string]bool{}}
		c.scopes[s.Id()] = sc
	}
	return sc
}

// addBinding records a binding of name made at node at.
func (c *ctx) addBinding(at *sitter.Node, name string, b binding) {
	if chain := scopeChain(at); len(chain) > 0 {
		c.bindIn(chain, 0, name, b)
	}
}

func (c *ctx) bindIn(chain []*sitter.Node, i int, name string, b binding) {
	sc := c.scopeAt(chain[i])
	global, declared := sc.outer[name]
	if !declared {
		sc.names[name] = append(sc.names[name], b)
		return
	}
	// `global x` / `nonlocal x`: the outer variable is written from an inner
	// scope, so its value there is no longer certain.
	b.value = nil
	if global {
		c.bindIn(chain, len(chain)-1, name, b)
		return
	}
	for j := i + 1; j < len(chain)-1; j++ {
		if k := chain[j].Kind(); k == "function_definition" || k == "lambda" {
			c.bindIn(chain, j, name, b)
			return
		}
	}
}

// collectBindings records the name bindings a node makes (imports are
// recorded by Detect).
func (c *ctx) collectBindings(n *sitter.Node) {
	switch n.Kind() {
	case "assignment":
		l, r := n.ChildByFieldName("left"), n.ChildByFieldName("right")
		if l == nil || r == nil {
			return // a bare annotation binds nothing
		}
		if l.Kind() == "identifier" {
			b := binding{}
			if valueKinds[r.Kind()] {
				b.value = r
			}
			c.addBinding(l, c.text(l), b)
			return
		}
		c.bindTargets(l)
	case "augmented_assignment", "for_statement", "for_in_clause":
		if l := n.ChildByFieldName("left"); l != nil {
			c.bindTargets(l)
		}
	case "as_pattern": // with ... as x, except E as x, case ... as x
		if a := n.ChildByFieldName("alias"); a != nil {
			c.bindTargets(a)
		}
	case "named_expression": // binds in the nearest non-comprehension scope
		name, v := n.ChildByFieldName("name"), n.ChildByFieldName("value")
		if name == nil {
			return
		}
		chain := scopeChain(name)
		for i, s := range chain {
			if !isComprehension(s.Kind()) {
				b := binding{}
				if v != nil && valueKinds[v.Kind()] {
					b.value = v
				}
				c.bindIn(chain, i, c.text(name), b)
				return
			}
		}
	case "function_definition", "class_definition":
		if name := n.ChildByFieldName("name"); name != nil {
			c.addBinding(name, c.text(name), binding{})
		}
		if p := n.ChildByFieldName("parameters"); p != nil {
			c.bindParams(n, p)
		}
	case "lambda":
		if p := n.ChildByFieldName("parameters"); p != nil {
			c.bindParams(n, p)
		}
	case "global_statement", "nonlocal_statement":
		chain := scopeChain(n)
		if len(chain) == 0 {
			return
		}
		sc := c.scopeAt(chain[0])
		for i := uint(0); i < n.NamedChildCount(); i++ {
			if id := n.NamedChild(i); id.Kind() == "identifier" {
				sc.outer[c.text(id)] = n.Kind() == "global_statement"
			}
		}
	}
}

// bindTargets binds every name in an assignment target pattern.
func (c *ctx) bindTargets(t *sitter.Node) {
	switch t.Kind() {
	case "identifier":
		c.addBinding(t, c.text(t), binding{})
	case "attribute", "subscript": // x.a = ..., x[i] = ... bind nothing
	default:
		for i := uint(0); i < t.NamedChildCount(); i++ {
			c.bindTargets(t.NamedChild(i))
		}
	}
}

// bindParams binds the parameter names of a function or lambda in its own
// scope.
func (c *ctx) bindParams(fn, params *sitter.Node) {
	sc := c.scopeAt(fn)
	var add func(p *sitter.Node)
	add = func(p *sitter.Node) {
		switch p.Kind() {
		case "identifier":
			sc.names[c.text(p)] = append(sc.names[c.text(p)], binding{})
		case "default_parameter", "typed_default_parameter":
			if name := p.ChildByFieldName("name"); name != nil {
				add(name)
			}
		case "typed_parameter", "list_splat_pattern", "dictionary_splat_pattern":
			for i := uint(0); i < p.NamedChildCount(); i++ {
				switch ch := p.NamedChild(i); ch.Kind() {
				case "identifier", "list_splat_pattern", "dictionary_splat_pattern":
					add(ch)
				}
			}
		}
	}
	for i := uint(0); i < params.NamedChildCount(); i++ {
		add(params.NamedChild(i))
	}
}

// bindingsFor returns the bindings of the scope that owns the name used at
// id: the innermost enclosing scope binding it, skipping class bodies other
// than the innermost (class names are not visible in nested functions).
func (c *ctx) bindingsFor(id *sitter.Node) []binding {
	name := c.text(id)
	chain := scopeChain(id)
	for i := 0; i < len(chain); i++ {
		if i > 0 && chain[i].Kind() == "class_definition" {
			continue
		}
		sc := c.scopes[chain[i].Id()]
		if sc == nil {
			continue
		}
		if global, ok := sc.outer[name]; ok {
			if global && i < len(chain)-1 {
				i = len(chain) - 2 // continue at the module scope
			}
			continue
		}
		if bs := sc.names[name]; len(bs) > 0 {
			return bs
		}
	}
	return nil
}

// shadowed reports whether the name used at id is bound in an enclosing
// function, lambda, comprehension or class scope by something other than an
// import, so it does not refer to a module-level import of the same name.
func (c *ctx) shadowed(id *sitter.Node) bool {
	name := c.text(id)
	for i, s := range scopeChain(id) {
		if s.Kind() == "module" {
			return false
		}
		if i > 0 && s.Kind() == "class_definition" {
			continue
		}
		sc := c.scopes[s.Id()]
		if sc == nil {
			continue
		}
		if _, ok := sc.outer[name]; ok {
			return false
		}
		bs := sc.names[name]
		if len(bs) == 0 {
			continue
		}
		for _, b := range bs {
			if !b.imported {
				return true
			}
		}
		return false
	}
	return false
}
