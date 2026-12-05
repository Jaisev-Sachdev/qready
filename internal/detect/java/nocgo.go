//go:build !cgo

package java

import "github.com/Jaisev-Sachdev/qready/internal/detect"

// Available reports whether the AST tier is compiled in. Without CGO the
// pipeline falls back to the lexical tier for Java (confidence MEDIUM).
func Available() bool { return false }

// New returns nil when the AST tier is unavailable.
func New() detect.Detector { return nil }
