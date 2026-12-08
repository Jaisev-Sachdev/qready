// Package protocol refines key-agreement findings whose meaning the
// protocol around the call decides. A detector sees one call. The file it
// sits in can show that the call is the classical half of a hybrid key
// exchange the project implements itself, or the format a third party's API
// dictates. Both are still reported; neither is a site to migrate.
package protocol

import (
	"bytes"
	"regexp"
	"strings"

	"github.com/Jaisev-Sachdev/qready/internal/model"
)

// RuleHybridHalf is the classical half of an in-code hybrid key exchange.
const RuleHybridHalf = "QR604"

// classicalKEX is the rule both refinements start from.
const classicalKEX = "QR101"

// Refine rewrites findings in place, before rule metadata is applied: a
// field it sets is kept, the rest come from the rule. src is the file the
// findings were detected in.
func Refine(src []byte, fs []model.Finding) {
	hybridHalves(src, fs)
	githubSecrets(src, fs)
}

// hybrid is a family of hybrid key exchanges that pair ML-KEM with one
// classical curve.
type hybrid struct {
	// names are the method, group and KEM names of the family (SSH, TLS,
	// HPKE, X-Wing).
	names *regexp.Regexp
	// classicOnly names a classical-only method or TLS group on the same
	// curve, in a form hybrid code does not use for its own half. A file
	// that names one can run it next to the hybrid, so its calls on that
	// curve stay classical unless a case label shows the call is in the
	// hybrid's arm. A match inside a hybrid name does not count.
	classicOnly *regexp.Regexp
	// groupName is the curve's own name ("x25519", secp256r1). It names the
	// standalone TLS group, but Java and Python also build the hybrid's
	// classical half from it (KeyAgreement.getInstance("X25519"),
	// ec.SECP256R1()). So it counts as classicOnly does only where no line
	// enclosing it names the hybrid.
	groupName *regexp.Regexp
	// half reports a QR101 finding on the family's classical curve.
	half func(f *model.Finding) bool
}

// caseX25519 is Go's crypto/tls CurveID X25519 written unqualified, as
// package tls itself does, as a case value. Anywhere else a bare X25519 is
// as likely the function (ecdh.X25519(), curve25519.X25519) or prose. The
// name is the only capturing group in classicOnly.
const caseX25519 = `(?m:^[ \t]*case[ \t]+(?:[^\n]*[,\s])?(X25519)[ \t]*[,:])`

var hybrids = []hybrid{
	{
		names: regexp.MustCompile(`(?i)mlkem768[-_]?x25519(?:-sha256)?|x25519[-_]?mlkem768|\bx-?wing\b`),
		// SSH's curve25519-sha256; Go's tls.X25519.
		classicOnly: regexp.MustCompile(`(?i:\bcurve25519-sha256\b)|\btls\.X25519\b|` + caseX25519),
		// The IANA group name as a string literal ("x25519").
		groupName: regexp.MustCompile("(?i:[\"'`]x25519[\"'`])"),
		half:      func(f *model.Finding) bool { return f.Algorithm == "X25519" },
	},
	{
		names: regexp.MustCompile(`(?i)mlkem768[-_]?nistp256(?:-sha256)?|secp256r1[-_]?mlkem768|mlkem768[-_]?p-?256|p-?256[-_]?mlkem768`),
		// SSH's ecdh-sha2-nistp256; Go's tls.CurveP256.
		classicOnly: regexp.MustCompile(`(?i:\becdh-sha2-nistp256\b)|\bCurveP256\b`),
		// IANA's secp256r1, also Python's ec.SECP256R1.
		groupName: regexp.MustCompile(`(?i:\bsecp256r1\b)`),
		half:      curve("P-256"),
	},
	{
		names: regexp.MustCompile(`(?i)mlkem1024[-_]?nistp384(?:-sha384)?|secp384r1[-_]?mlkem1024|mlkem1024[-_]?p-?384|p-?384[-_]?mlkem1024`),
		// SSH's ecdh-sha2-nistp384; Go's tls.CurveP384.
		classicOnly: regexp.MustCompile(`(?i:\becdh-sha2-nistp384\b)|\bCurveP384\b`),
		// IANA's secp384r1, also Python's ec.SECP384R1.
		groupName: regexp.MustCompile(`(?i:\bsecp384r1\b)`),
		half:      curve("P-384"),
	},
}

func curve(name string) func(f *model.Finding) bool {
	return func(f *model.Finding) bool {
		return f.Algorithm == "ECDH" && strings.Contains(f.Params, name)
	}
}

// outside returns the spans of re's matches in text that are not part of
// one of the family's hybrid names (secp256r1-mlkem768). A match with a
// capturing group is its group.
func (h hybrid) outside(re *regexp.Regexp, text []byte) [][]int {
	hy := h.names.FindAllIndex(text, -1)
	var out [][]int
next:
	for _, m := range re.FindAllSubmatchIndex(text, -1) {
		if len(m) > 2 && m[2] >= 0 {
			m = m[2:4] // the name, not the case label around it
		}
		for _, n := range hy {
			if m[0] < n[1] && n[0] < m[1] {
				continue next
			}
		}
		out = append(out, m[:2])
	}
	return out
}

// namesClassical reports a classical-only name of the family in a case
// label.
func (h hybrid) namesClassical(text []byte) bool {
	return len(h.outside(h.classicOnly, text)) > 0 || len(h.outside(h.groupName, text)) > 0
}

// fileNamesClassical reports a classical-only name of the family anywhere
// in src. The curve's group name counts only where no line enclosing it
// names the hybrid: inside class X25519MLKEM768, "X25519" builds the half.
func (h hybrid) fileNamesClassical(src []byte, lines [][]byte) bool {
	if len(h.outside(h.classicOnly, src)) > 0 {
		return true
	}
	for _, m := range h.outside(h.groupName, src) {
		if !h.inHybrid(lines, bytes.Count(src[:m[0]], []byte("\n"))+1) {
			return true
		}
	}
	return false
}

// inHybrid reports a line enclosing line n that names the hybrid.
func (h hybrid) inHybrid(lines [][]byte, n int) bool {
	for _, i := range enclosing(lines, n, maxEnclosing) {
		if h.names.Match(lines[i]) {
			return true
		}
	}
	return false
}

// hybridHalves turns the classical key agreement of a hybrid the file
// implements into RuleHybridHalf. It needs three things in the file: the
// raw ML-KEM primitive, a name that pairs ML-KEM with the finding's curve,
// and no classical-only method or group on that curve. A library that
// negotiates or computes the hybrid (a TLS group constant, crypto/hpke)
// does not count: any classical call next to it is a separate key
// agreement.
//
// A file that names both the hybrid and a classical-only method or group
// on its curve (Go's crypto/tls dispatches X25519 and X25519MLKEM768 in one
// switch) keeps its calls on that curve as QR101, except a call in a case
// arm whose label names the hybrid and no classical-only name. The curve's
// group name ("X25519", secp256r1) inside a class or function that names
// the hybrid builds the half, so it does not make the file name both.
func hybridHalves(src []byte, fs []model.Finding) {
	if !computesMLKEM(fs) {
		return
	}
	var lines [][]byte
	for _, h := range hybrids {
		name := h.names.Find(src)
		if name == nil {
			continue
		}
		if lines == nil {
			lines = bytes.Split(src, []byte("\n"))
		}
		both := h.fileNamesClassical(src, lines)
		for i := range fs {
			f := &fs[i]
			if f.RuleID != classicalKEX || !h.half(f) {
				continue
			}
			hy := name
			if both {
				label := caseLabel(lines, f.Loc.StartLine)
				if hy = h.names.Find(label); hy == nil || h.namesClassical(label) {
					continue
				}
			}
			f.RuleID = RuleHybridHalf
			f.Message = f.Algorithm + " here is the classical half of the hybrid " + string(hy) +
				" this file implements; the hybrid as a whole is post-quantum, so this is not a site to migrate"
		}
	}
}

var (
	caseLine = regexp.MustCompile(`^\s*(?:case|default)\b`)
	// labelEnd ends a case label: a colon that is not part of "::", or an
	// arrow.
	labelEnd = regexp.MustCompile(`(?:^|[^:]):(?:[^:]|$)|->|=>`)
	// skipLine says nothing about nesting: a blank line, a comment, a
	// preprocessor directive, or brackets alone.
	skipLine = regexp.MustCompile(`^\s*(?:$|//|/\*|\*|#|[{}()\[\];,]+\s*$)`)
)

// maxEnclosing is how far above a line enclosing reads for a class or
// function around it.
const maxEnclosing = 400

// caseLabel returns the case or default label whose arm holds line n
// (1-based), or nil. It reads the first 3 lines that enclose line n within
// 40 lines, and stops at the first label. A label split over lines
// (case A,\n B:) is joined. Indentation stands in for nesting: a label on
// the call's own line, or in a file indented against its nesting, is not
// seen, and the call keeps the file's verdict.
func caseLabel(lines [][]byte, n int) []byte {
	for k, i := range enclosing(lines, n, 40) {
		if k == 3 {
			break
		}
		if !caseLine.Match(lines[i]) {
			continue
		}
		l := lines[i]
		for j := i + 1; j < n-1 && !labelEnd.Match(l); j++ {
			l = bytes.Join([][]byte{l, bytes.TrimSpace(lines[j])}, []byte(" "))
		}
		return l
	}
	return nil
}

// enclosing returns the indexes of the lines that enclose line n
// (1-based), innermost first: each less indented than the last, at most
// limit lines above it. Blank, comment, preprocessor and bracket-only lines
// are skipped.
func enclosing(lines [][]byte, n, limit int) []int {
	if n < 1 || n > len(lines) {
		return nil
	}
	var out []int
	cur := indent(lines[n-1])
	for i := n - 2; i >= 0 && i >= n-1-limit && cur > 0; i-- {
		l := lines[i]
		if skipLine.Match(l) {
			continue
		}
		if in := indent(l); in < cur {
			out = append(out, i)
			cur = in
		}
	}
	return out
}

// indent is the width of a line's leading whitespace, with tab stops of 8.
func indent(l []byte) int {
	w := 0
	for _, c := range l {
		switch c {
		case ' ':
			w++
		case '\t':
			w = w/8*8 + 8
		default:
			return w
		}
	}
	return w
}

// computesMLKEM reports an ML-KEM primitive call (not a negotiated TLS
// group) among the file's findings.
func computesMLKEM(fs []model.Finding) bool {
	for _, f := range fs {
		if f.RuleID == "QR600" && f.Algorithm == "ML-KEM" && f.Symbol != "tls.CurveID" {
			return true
		}
	}
	return false
}

// githubSecretsAPI marks a file that talks to GitHub's secrets API: the
// public-key endpoint every secrets family shares (Actions, Dependabot,
// Codespaces), or go-github's and Octokit's calls and types for it.
var githubSecretsAPI = regexp.MustCompile(`/secrets/public-key\b|\b[Gg]et(?:Repo|Org|Env|Environment)PublicKey\b|\bgithub\.EncryptedSecret\b`)

// githubSecrets marks a sealed box in a file that uses GitHub's secrets API
// as protocol-mandated. GitHub accepts secrets only as a libsodium sealed
// box (X25519) to its public key, so the project cannot move until GitHub
// offers another format. The finding stays visible, with no fix to apply.
func githubSecrets(src []byte, fs []model.Finding) {
	var boxes []int
	for i := range fs {
		if f := &fs[i]; f.RuleID == classicalKEX && f.Algorithm == "X25519" && sealedBox(f) {
			boxes = append(boxes, i)
		}
	}
	// Most files have no sealed box; only those are searched.
	if len(boxes) == 0 || !githubSecretsAPI.Match(src) {
		return
	}
	for _, i := range boxes {
		f := &fs[i]
		f.Message = "Sealed box (X25519) that GitHub's secrets API requires: protocol-mandated"
		f.Fix.Availability = model.AvailNoneYet
		f.Fix.Target = "None in this code: GitHub accepts secrets only as a libsodium sealed box to its X25519 public key. Move when GitHub offers a post-quantum format."
	}
}

// sealedBox reports an anonymous sealed box: Go's box.SealAnonymous,
// PyNaCl's SealedBox, libsodium's crypto_box_seal.
func sealedBox(f *model.Finding) bool {
	return strings.HasSuffix(f.Symbol, "SealAnonymous") || strings.HasSuffix(f.Symbol, "SealedBox") ||
		(strings.Contains(f.Loc.Snippet, "crypto_box_seal") && !strings.Contains(f.Loc.Snippet, "crypto_box_seal_open"))
}
