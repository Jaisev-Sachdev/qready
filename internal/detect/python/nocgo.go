//go:build !cgo

package python

import "github.com/Jaisev-Sachdev/qready/internal/detect"

// Available reports whether the AST tier is compiled in. Without CGO the
// tree-sitter parser cannot be built; the scan pipeline then falls back to
// the lexical tier for Python (confidence MEDIUM).
func Available() bool { return false }

// New returns nil when the AST tier is unavailable.
func New() detect.Detector { return nil }
