// Package detect holds the types shared by the per-language detectors.
package detect

import (
	"bytes"
	"strings"
	"unicode/utf8"

	"github.com/Jaisev-Sachdev/qready/internal/lineindex"
	"github.com/Jaisev-Sachdev/qready/internal/model"
)

// Input is one file handed to a detector.
type Input struct {
	Rel     string // slash path relative to scan root
	Lang    string
	Src     []byte
	Context model.Context
	// Lines indexes Src (optional; the scanner sets it so per-finding line
	// lookups are not quadratic in the file size).
	Lines *lineindex.Index
	// Inherited holds include lines (C/C++) that the file reaches through
	// project headers. Lexical gates match them; patterns never do.
	Inherited []byte
}

func (in Input) lines() *lineindex.Index {
	if in.Lines != nil {
		return in.Lines
	}
	return lineindex.New(in.Src)
}

// LineCol converts a byte offset in in.Src to a 1-based line and column.
func (in Input) LineCol(off int) (int, int) { return in.lines().LineCol(off) }

// Facts are per-file observations used by the posture resolver.
type Facts struct {
	Imports     []string          // import paths / module names
	GoDebug     map[string]string // //go:debug key=value directives
	GoDebugLine map[string]int    // line of the directive that set each GoDebug key
	Package     string            // Go package name
	Generated   bool              // file declares itself generated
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
	if end < 0 {
		return snippetOf(src[start:])
	}
	return snippetOf(src[start : start+end])
}

// snippetOf trims a line and caps it at MaxSnippet bytes on a rune boundary.
// The line is cut before it is copied: a minified line can be hundreds of
// kilobytes and carry thousands of findings.
func snippetOf(line []byte) string {
	line = bytes.TrimSpace(line)
	long := len(line) > MaxSnippet
	if long {
		line = line[:min(len(line), MaxSnippet+utf8.UTFMax)]
	}
	s := string(line)
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "?")
	}
	if len(s) <= MaxSnippet && long {
		return s + "…"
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
			Snippet:   snippetOf(in.lines().Line(line)),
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
