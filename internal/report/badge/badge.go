// Package badge renders a shields-style SVG badge locally (no badge
// service): left segment "quantum", right segment e.g. "KEX ✓ SIG ✗ 71",
// coloured by the worst of the key-exchange and signature verdicts.
package badge

import (
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"

	"github.com/Jaisev-Sachdev/qready/internal/model"
)

// Colours (shields.io palette).
const (
	colGood    = "#4c1"
	colWarn    = "#dfb317"
	colBad     = "#e05d44"
	colNeutral = "#9f9f9f"
	colLabel   = "#555"
)

func rank(level string) int {
	switch level {
	case "bad":
		return 3
	case "warn":
		return 2
	case "good":
		return 1
	}
	return 0
}

func mark(level string) string {
	switch level {
	case "good":
		return "✓"
	case "bad":
		return "✗"
	case "warn":
		return "~"
	}
	return "–"
}

// Colour returns the badge colour for the worst KEX/SIG verdict.
func Colour(s model.ScoreResult) string {
	worst := s.KEX.Level
	if rank(s.SIG.Level) > rank(worst) {
		worst = s.SIG.Level
	}
	switch worst {
	case "bad":
		return colBad
	case "warn":
		return colWarn
	case "good":
		return colGood
	}
	return colNeutral
}

// Text returns the right-hand segment text, e.g. "KEX ✓ SIG ✗ 71".
func Text(s model.ScoreResult) string {
	return fmt.Sprintf("KEX %s SIG %s %d", mark(s.KEX.Level), mark(s.SIG.Level), s.Score)
}

// SVG renders the badge.
func SVG(s model.ScoreResult) []byte {
	const label = "quantum"
	right := Text(s)
	version := s.Version
	if version == "" {
		version = "v1"
	}
	lw := segWidth(label)
	rw := segWidth(right)
	w := lw + rw
	col := Colour(s)

	aria := label + ": " + right
	title := fmt.Sprintf("qready scoring %s: %s/100 — key exchange: %s; signatures: %s",
		version, strconv.Itoa(s.Score), verdictText(s.KEX), verdictText(s.SIG))
	if s.Visibility.State != "" {
		title += "; visibility: " + verdictText(s.Visibility)
	}

	lx := float64(lw) / 2
	rx := float64(lw) + float64(rw)/2
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="20" role="img" aria-label="%s">`, w, esc(aria))
	fmt.Fprintf(&b, `<title>%s</title>`, esc(title))
	b.WriteString(`<linearGradient id="s" x2="0" y2="100%"><stop offset="0" stop-color="#bbb" stop-opacity=".1"/><stop offset="1" stop-opacity=".1"/></linearGradient>`)
	fmt.Fprintf(&b, `<clipPath id="r"><rect width="%d" height="20" rx="3" fill="#fff"/></clipPath>`, w)
	fmt.Fprintf(&b, `<g clip-path="url(#r)"><rect width="%d" height="20" fill="%s"/><rect x="%d" width="%d" height="20" fill="%s"/><rect width="%d" height="20" fill="url(#s)"/></g>`,
		lw, colLabel, lw, rw, col, w)
	b.WriteString(`<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" text-rendering="geometricPrecision" font-size="11">`)
	for _, t := range []struct {
		x   float64
		txt string
	}{{lx, label}, {rx, right}} {
		fmt.Fprintf(&b, `<text aria-hidden="true" x="%s" y="15" fill="#010101" fill-opacity=".3">%s</text>`, num(t.x), esc(t.txt))
		fmt.Fprintf(&b, `<text x="%s" y="14">%s</text>`, num(t.x), esc(t.txt))
	}
	b.WriteString(`</g></svg>`)
	b.WriteString("\n")
	return []byte(b.String())
}

// Write renders the badge to path.
func Write(path string, s model.ScoreResult) error {
	return os.WriteFile(path, SVG(s), 0o644)
}

func verdictText(v model.Verdict) string {
	if v.State == "" {
		return "n/a"
	}
	if v.Reason == "" {
		return v.State
	}
	return v.State + " (" + v.Reason + ")"
}

func num(f float64) string {
	return strconv.FormatFloat(math.Round(f*10)/10, 'f', -1, 64)
}

// segWidth is the segment width: text width plus 5px padding each side.
func segWidth(s string) int {
	return int(math.Ceil(TextWidth(s))) + 10
}

// Approximate advance widths of Verdana at 11px (from published Verdana
// metrics, 2048 units/em scaled to 11px). Characters not listed use the
// average lowercase width; the check/cross marks are not in Verdana and use
// a fallback-font estimate.
var widths = map[rune]float64{
	' ': 3.87, '~': 9.16, '-': 4.99, '–': 6.99, '✓': 8.0, '✗': 8.0, '.': 3.87, ':': 4.62, '/': 4.94,
	'%': 11.87, '(': 4.99, ')': 4.99,
	'a': 6.66, 'b': 6.82, 'c': 5.72, 'd': 6.82, 'e': 6.47, 'f': 3.78, 'g': 6.82, 'h': 6.97, 'i': 3.01,
	'j': 3.78, 'k': 6.44, 'l': 3.01, 'm': 10.65, 'n': 6.97, 'o': 6.66, 'p': 6.82, 'q': 6.82, 'r': 4.69,
	's': 5.72, 't': 4.33, 'u': 6.97, 'v': 6.44, 'w': 8.97, 'x': 6.44, 'y': 6.44, 'z': 5.71,
	'A': 7.52, 'B': 7.54, 'C': 7.68, 'D': 8.48, 'E': 6.95, 'F': 6.32, 'G': 8.53, 'H': 8.27, 'I': 4.63,
	'J': 5.0, 'K': 7.62, 'L': 6.12, 'M': 9.27, 'N': 8.23, 'O': 8.66, 'P': 6.63, 'Q': 8.66, 'R': 7.6,
	'S': 7.52, 'T': 6.78, 'U': 8.05, 'V': 7.52, 'W': 10.88, 'X': 7.54, 'Y': 6.77, 'Z': 7.54,
}

// TextWidth estimates the rendered width of s in Verdana 11px.
func TextWidth(s string) float64 {
	w := 0.0
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
			w += 6.99
		default:
			if v, ok := widths[r]; ok {
				w += v
			} else {
				w += 6.5
			}
		}
	}
	return w
}

func esc(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;")
	return r.Replace(s)
}
