//go:build cgo

// Package tsutil holds small helpers shared by the tree-sitter detectors.
package tsutil

import (
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"
)

// Walk visits every node depth-first (pre-order) without recursion.
func Walk(root *sitter.Node, fn func(n *sitter.Node)) {
	if root == nil {
		return
	}
	stack := []*sitter.Node{root}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		fn(n)
		for i := int(n.ChildCount()) - 1; i >= 0; i-- {
			if c := n.Child(uint(i)); c != nil {
				stack = append(stack, c)
			}
		}
	}
}

// Line returns the 1-based line and column of a node.
func Line(n *sitter.Node) (int, int) {
	p := n.StartPosition()
	return int(p.Row) + 1, int(p.Column) + 1
}

// EndLine returns the 1-based end line of a node.
func EndLine(n *sitter.Node) int {
	return int(n.EndPosition().Row) + 1
}

// Unquote strips a Python/Java/JS string literal's prefix and quotes. It
// returns false for f-strings, text blocks with interpolation and anything
// that is not a plain literal.
func Unquote(s string) (string, bool) {
	s = strings.TrimSpace(s)
	i := 0
	for i < len(s) && strings.ContainsRune("rRbBuU", rune(s[i])) {
		i++
	}
	if i < len(s) && (s[i] == 'f' || s[i] == 'F') {
		return "", false
	}
	s = s[i:]
	for _, q := range []string{`"""`, `'''`, `"`, `'`} {
		if len(s) >= 2*len(q) && strings.HasPrefix(s, q) && strings.HasSuffix(s, q) {
			return s[len(q) : len(s)-len(q)], true
		}
	}
	return "", false
}
