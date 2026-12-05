//go:build cgo

package java

import sitter "github.com/tree-sitter/go-tree-sitter"

// javaScopes are the nodes that open a scope for the names declared
// directly inside them.
var javaScopes = map[string]bool{
	"program": true, "class_body": true, "interface_body": true, "enum_body": true,
	"annotation_type_body": true, "block": true, "constructor_body": true,
	"method_declaration": true, "constructor_declaration": true,
	"compact_constructor_declaration": true, "lambda_expression": true,
	"for_statement": true, "enhanced_for_statement": true, "catch_clause": true,
	"try_with_resources_statement": true, "switch_block": true, "record_declaration": true,
}

// memberScopes hold fields (and record components): their names are visible
// throughout the type, also before the declaration.
var memberScopes = map[string]bool{
	"class_body": true, "interface_body": true, "enum_body": true, "annotation_type_body": true,
	"record_declaration": true, "program": true,
}

// decl is one declaration of a variable, field or parameter.
type decl struct {
	value   *sitter.Node // initialiser; nil for parameters and uninitialised variables
	start   uint         // byte offset of the declaration
	written bool         // assigned after its declaration
}

type declKey struct {
	scope uintptr
	name  string
}

// nearestScope returns the innermost scope node strictly enclosing n.
func nearestScope(n *sitter.Node) *sitter.Node {
	for p := n.Parent(); p != nil; p = p.Parent() {
		if javaScopes[p.Kind()] {
			return p
		}
	}
	return nil
}

func (c *ctx) declare(nameNode, value *sitter.Node) {
	s := nearestScope(nameNode)
	if s == nil {
		return
	}
	k := declKey{s.Id(), c.text(nameNode)}
	c.decls[k] = append(c.decls[k], &decl{value: value, start: nameNode.StartByte()})
}

// collectDecl records the declarations a node makes.
func (c *ctx) collectDecl(n *sitter.Node) {
	switch n.Kind() {
	case "variable_declarator", "resource":
		if name := n.ChildByFieldName("name"); name != nil {
			c.declare(name, n.ChildByFieldName("value"))
		}
	case "formal_parameter", "catch_formal_parameter", "enhanced_for_statement":
		// (a spread parameter's name is a variable_declarator, handled above)
		if name := n.ChildByFieldName("name"); name != nil {
			if n.Kind() == "enhanced_for_statement" {
				// the loop variable is scoped to the statement itself
				k := declKey{n.Id(), c.text(name)}
				c.decls[k] = append(c.decls[k], &decl{start: name.StartByte()})
				return
			}
			c.declare(name, nil)
		}
	case "lambda_expression":
		switch p := n.ChildByFieldName("parameters"); {
		case p == nil:
		case p.Kind() == "identifier":
			c.declareIn(n, p)
		case p.Kind() == "inferred_parameters":
			for i := uint(0); i < p.NamedChildCount(); i++ {
				if id := p.NamedChild(i); id.Kind() == "identifier" {
					c.declareIn(n, id)
				}
			}
		}
	}
}

func (c *ctx) declareIn(scope, nameNode *sitter.Node) {
	k := declKey{scope.Id(), c.text(nameNode)}
	c.decls[k] = append(c.decls[k], &decl{start: nameNode.StartByte()})
}

// collectWrite marks the declaration an assignment or ++/-- writes to.
func (c *ctx) collectWrite(n *sitter.Node) {
	var target *sitter.Node
	switch n.Kind() {
	case "assignment_expression":
		target = n.ChildByFieldName("left")
	case "update_expression":
		for i := uint(0); i < n.NamedChildCount(); i++ {
			target = n.NamedChild(i)
		}
	default:
		return
	}
	if target == nil {
		return
	}
	switch target.Kind() {
	case "identifier":
		if ds := c.declsFor(target); len(ds) > 0 {
			for _, d := range ds {
				d.written = true
			}
		}
	case "field_access": // this.alg = ...
		obj, field := target.ChildByFieldName("object"), target.ChildByFieldName("field")
		if obj == nil || field == nil || obj.Kind() != "this" {
			return
		}
		for p := target.Parent(); p != nil; p = p.Parent() {
			if memberScopes[p.Kind()] && p.Kind() != "program" && p.Kind() != "record_declaration" {
				for _, d := range c.decls[declKey{p.Id(), c.text(field)}] {
					d.written = true
				}
				return
			}
		}
	}
}

// declsFor returns the declarations the identifier at n refers to: those of
// the innermost enclosing scope declaring the name (locals only once
// declared, fields anywhere in their class).
func (c *ctx) declsFor(n *sitter.Node) []*decl {
	name := c.text(n)
	for p := n.Parent(); p != nil; p = p.Parent() {
		if !javaScopes[p.Kind()] {
			continue
		}
		var ds []*decl
		for _, d := range c.decls[declKey{p.Id(), name}] {
			if memberScopes[p.Kind()] || d.start <= n.StartByte() {
				ds = append(ds, d)
			}
		}
		if len(ds) > 0 {
			return ds
		}
	}
	return nil
}

// valueOf returns the initialiser of the variable the identifier refers to,
// when that is certain: a single declaration with an initialiser that is
// never assigned again.
func (c *ctx) valueOf(n *sitter.Node) *sitter.Node {
	ds := c.declsFor(n)
	if len(ds) != 1 || ds[0].value == nil || ds[0].written {
		return nil
	}
	return ds[0].value
}
