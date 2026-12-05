// Package detect holds the types shared by the per-language detectors.
package detect

import (
	"bytes"
	"strings"
	"unicode/utf8"

	"github.com/Jaisev-Sachdev/qready/internal/model"
)

// Input is one file handed to a detector.
type Input struct {
	Rel     string // slash path relative to scan root
	Lang    string
	Src     []byte
	Context model.Context
}

// Facts are per-file observations used by the posture resolver.
type Facts struct {
	Imports   []string          // import paths / module names
	GoDebug   map[string]string // //go:debug key=value directives
	Package   string            // Go package name
	Generated bool              // file declares itself generated
}

// Output of a detector for one file.
type Output struct {
	Findings []model.Finding
	Facts    Facts
}

// Detector analyses one file.
type Detector interface {
	Detect(in Input) (Output, error)
}

// MaxSnippet is the snippet cap from the spec (<= 200 chars).
const MaxSnippet = 200

// Snippet returns the trimmed text of 1-based line n, capped at MaxSnippet.
func Snippet(src []byte, n int) string {
	if n <= 0 {
		return ""
	}
	start := 0
	for i := 1; i < n; i++ {
		j := bytes.IndexByte(src[start:], '\n')
		if j < 0 {
			return ""
		}
		start += j + 1
	}
	end := bytes.IndexByte(src[start:], '\n')
	var line []byte
	if end < 0 {
		line = src[start:]
	} else {
		line = src[start : start+end]
	}
	s := strings.TrimSpace(string(line))
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "?")
	}
	if len(s) > MaxSnippet {
		cut := MaxSnippet
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut] + "…"
	}
	return s
}

// LineCol converts a byte offset to a 1-based line and column.
func LineCol(src []byte, off int) (int, int) {
	if off > len(src) {
		off = len(src)
	}
	line := 1 + bytes.Count(src[:off], []byte{'\n'})
	col := off - bytes.LastIndexByte(src[:off], '\n')
	return line, col
}

// New builds a finding with the common fields set.
func New(in Input, rule, alg, params, symbol string, line, col int, tier model.Tier, conf model.Confidence) model.Finding {
	return model.Finding{
		RuleID:     rule,
		Algorithm:  alg,
		Params:     params,
		Symbol:     symbol,
		Tier:       tier,
		Confidence: conf,
		Language:   in.Lang,
		Context:    in.Context,
		Loc: model.Location{
			File:      in.Rel,
			StartLine: line,
			StartCol:  col,
			EndLine:   line,
			Snippet:   Snippet(in.Src, line),
		},
	}
}

// IsPQGroupName reports whether a TLS/SSH group or KEX name is post-quantum
// or hybrid (ML-KEM, Kyber drafts excluded).
func IsPQGroupName(s string) bool {
	l := strings.ToLower(s)
	return strings.Contains(l, "mlkem") || strings.Contains(l, "ml-kem") || strings.Contains(l, "ml_kem") ||
		strings.Contains(l, "sntrup")
}

// IsKyberDraftName reports pre-standard Kyber group names.
func IsKyberDraftName(s string) bool {
	return strings.Contains(strings.ToLower(s), "kyber")
}
