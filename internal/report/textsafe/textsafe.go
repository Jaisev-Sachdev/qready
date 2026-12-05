// Package textsafe neutralises text that came from a scanned repository
// (paths, snippets, manifest names, parse errors, certificate names) before
// it reaches a terminal, a CI log or rendered Markdown. A pull request
// controls all of that text.
package textsafe

import "strings"

const replacement = '\ufffd'

// Line makes s safe to print on one terminal or CI-log line: tabs and line
// breaks become spaces (so nothing can start a new line, e.g. a GitHub
// `::error` workflow command), and control characters (ANSI escapes, OSC 8
// links, carriage-return overwrites) and bidirectional overrides (Trojan
// Source) become U+FFFD. Invalid UTF-8 becomes U+FFFD too.
func Line(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\t' || r == '\n' || r == '\r' || r == '\u0085' || r == '\u2028' || r == '\u2029':
			return ' '
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
			return replacement
		case isBidiControl(r):
			return replacement
		}
		return r
	}, s)
}

// isBidiControl reports the invisible marks, embeddings, overrides and
// isolates that can make text display in a different order than it reads.
func isBidiControl(r rune) bool {
	return r == '\u061c' || r == '\u200e' || r == '\u200f' ||
		(r >= '\u202a' && r <= '\u202e') || (r >= '\u2066' && r <= '\u2069')
}

// mdEscaper backslash-escapes the Markdown punctuation that can start
// emphasis, links, images, raw HTML, entities, tables, strikethrough,
// issue references or @-mentions, and breaks GitHub's bare-URL autolinks
// ("www." and "scheme://"). CommonMark allows a backslash before any ASCII
// punctuation, so the rendered text is unchanged.
var mdEscaper = func() *strings.Replacer {
	pairs := []string{"://", `:\/\/`, "www.", `www\.`}
	for _, c := range `\*_[]<>|~&!#@` + "`" {
		pairs = append(pairs, string(c), `\`+string(c))
	}
	return strings.NewReplacer(pairs...)
}()

// Markdown makes s safe as inline Markdown text or a table cell.
func Markdown(s string) string { return mdEscaper.Replace(Line(s)) }

// Code makes s safe inside a single-backtick code span in a table cell:
// backslash escapes do not work there, so a backtick (which would end the
// span) is replaced, and `|` is escaped as GFM tables require.
func Code(s string) string {
	return strings.NewReplacer("`", "'", "|", `\|`).Replace(Line(s))
}
