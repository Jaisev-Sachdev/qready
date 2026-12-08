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
	// classicOnly names a classical-only method or group on the same curve,
	// in a form hybrid code does not use for its own half. A file that
	// names one can run it next to the hybrid, so its calls on that curve
	// stay classical unless a scope around the call shows it is the
	// hybrid's. A match inside a hybrid name does not count.
	classicOnly *regexp.Regexp
	// groupName is the curve's own name ("x25519", secp256r1). It names the
	// standalone TLS group, but Java and Python also build the hybrid's
	// classical half from it (KeyAgreement.getInstance("X25519"),
	// ec.SECP256R1()). So it counts as classicOnly does only where the
	// scopes around it do not name the hybrid.
	groupName *regexp.Regexp
	// curveName is the bare curve inside an identifier (X25519MakeKey,
	// _x25519_exchange, generateP256Key).
	curveName *regexp.Regexp
	// half reports a QR101 finding on the family's classical curve.
	half func(f *model.Finding) bool
}

// caseX25519 is X25519 as a whole case value: Go's crypto/tls CurveID
// (case X25519:), an algorithm constant (PublicKeyAlgorithmTags.X25519,
// WOLFSSL_ECC_X25519), also before Java's "->". Anywhere else a bare X25519
// is as likely the function (ecdh.X25519(), curve25519.X25519) or prose, and
// in a case label ecdh.X25519() is the curve, not an algorithm. The name is
// the only capturing group in classicOnly.
const caseX25519 = `(?m:^[ \t]*case[ \t]+(?:[^\n]*[,\s.:_])?([Xx]25519)[ \t]*(?:[,:]|->))`

var hybrids = []hybrid{
	{
		names: regexp.MustCompile(`(?i)mlkem768[-_]?x25519(?:-sha256)?|x25519[-_]?mlkem768|\bx-?wing\b`),
		// SSH's curve25519-sha256; Go's tls.X25519; X25519 as a case value.
		classicOnly: regexp.MustCompile(`(?i:\bcurve25519-sha256\b)|\btls\.X25519\b|` + caseX25519),
		// The IANA group name as a string literal ("x25519").
		groupName: regexp.MustCompile("(?i:[\"'`]x25519[\"'`])"),
		curveName: regexp.MustCompile(`(?i)x25519|curve25519`),
		half:      func(f *model.Finding) bool { return f.Algorithm == "X25519" },
	},
	{
		names: regexp.MustCompile(`(?i)mlkem768[-_]?nistp256(?:-sha256)?|secp256r1[-_]?mlkem768|mlkem768[-_]?p-?256|p-?256[-_]?mlkem768`),
		// SSH's ecdh-sha2-nistp256; Go's tls.CurveP256.
		classicOnly: regexp.MustCompile(`(?i:\becdh-sha2-nistp256\b)|\bCurveP256\b`),
		// IANA's secp256r1, also Python's ec.SECP256R1.
		groupName: regexp.MustCompile(`(?i:\bsecp256r1\b)`),
		curveName: regexp.MustCompile(`(?i)p-?256|secp256r1|prime256v1`),
		half:      curve("P-256"),
	},
	{
		names: regexp.MustCompile(`(?i)mlkem1024[-_]?nistp384(?:-sha384)?|secp384r1[-_]?mlkem1024|mlkem1024[-_]?p-?384|p-?384[-_]?mlkem1024`),
		// SSH's ecdh-sha2-nistp384; Go's tls.CurveP384.
		classicOnly: regexp.MustCompile(`(?i:\becdh-sha2-nistp384\b)|\bCurveP384\b`),
		// IANA's secp384r1, also Python's ec.SECP384R1.
		groupName: regexp.MustCompile(`(?i:\bsecp384r1\b)`),
		curveName: regexp.MustCompile(`(?i)p-?384|secp384r1`),
		half:      curve("P-384"),
	},
}

func curve(name string) func(f *model.Finding) bool {
	return func(f *model.Finding) bool {
		return f.Algorithm == "ECDH" && strings.Contains(f.Params, name)
	}
}

// outside returns the spans of re's matches in text that are not part of
// one of the family's hybrid names (secp256r1 in secp256r1-mlkem768, X25519
// in generateMLKEM768X25519KeyPair). A match with a capturing group is its
// group.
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

// namesClassical reports a classical-only method or group of the family in
// a case label.
func (h hybrid) namesClassical(text []byte) bool {
	return len(h.outside(h.classicOnly, text)) > 0 || len(h.outside(h.groupName, text)) > 0
}

// fileNamesClassical reports a classical-only method or group of the
// family anywhere in src. The curve's group name counts only where the
// scopes around it do not name the hybrid: inside class X25519MLKEM768,
// "X25519" builds the half.
func (h hybrid) fileNamesClassical(src []byte, lines [][]byte) bool {
	if len(h.outside(h.classicOnly, src)) > 0 {
		return true
	}
	for _, m := range h.outside(h.groupName, src) {
		if sd, _ := h.decide(scopes(lines, bytes.Count(src[:m[0]], []byte("\n"))+1)); sd != sideHybrid {
			return true
		}
	}
	return false
}

var (
	// hybridWord names a declaration for a hybrid (generateMLKEMCompositeKeyPair)
	// only with a post-quantum word beside it: on its own, "hybrid
	// encryption" is also classical ECIES or HPKE.
	hybridWord = regexp.MustCompile(`(?i)hybrid|composite`)
	pqWord     = regexp.MustCompile(`(?i)ml[-_]?kem|kyber|pq|quantum|x[-_]?wing|ntru|frodo`)
	// classicWord names a declaration for the classical side
	// (NewClassicRecipient, generateLegacyX25519KeyPair). Classic McEliece
	// is post-quantum.
	classicWord = regexp.MustCompile(`(?i)classic|legacy`)
	mceliece    = regexp.MustCompile(`(?i)classic[-_]?mc[-_]?eliece`)
	// defaultLabel is the arm no other label takes.
	defaultLabel = regexp.MustCompile(`^\s*(?:default\b|case\s+_\s*:)`)
)

// side is what the scopes around a call say about it.
type side int

const (
	sideNone side = iota
	sideHybrid
	sideClassic
)

// decide reads the scopes around a call, innermost first, and returns the
// side they put it on, with the hybrid name they give, if any.
//
// A case label decides at once: one that names a classical-only method or
// group, and a default arm, put the call on the classical side; one that
// names the hybrid puts it on the hybrid's. A label that names neither
// leaves it to the scopes outside. A declaration that names the hybrid
// decides too. One that names the classical side or the bare curve
// (NewClassicRecipient, X25519MakeKey) leans classical, but a scope further
// out that names the hybrid still wins: paramiko's _x25519_exchange is a
// method of its hybrid's class.
func (h hybrid) decide(ss []scope) (side, []byte) {
	classic := false
	for _, s := range ss {
		if s.label {
			switch {
			case h.namesClassical(s.text) || defaultLabel.Match(s.text):
				return sideClassic, nil
			case h.names.Match(s.text):
				return sideHybrid, h.names.Find(s.text)
			}
			continue
		}
		name := mceliece.ReplaceAll(s.text, nil)
		switch {
		case h.names.Match(name):
			return sideHybrid, h.names.Find(name)
		case hybridWord.Match(name) && pqWord.Match(name):
			return sideHybrid, nil
		case classicWord.Match(name) || len(h.outside(h.curveName, name)) > 0:
			classic = true
		}
	}
	if classic {
		return sideClassic, nil
	}
	return sideNone, nil
}

// hybridHalves turns the classical key agreement of a hybrid the file
// implements into RuleHybridHalf. The file must compute the raw ML-KEM
// primitive and name a hybrid that pairs ML-KEM with the finding's curve.
// A library that negotiates or computes the hybrid (a TLS group constant,
// crypto/hpke) does not count: any classical call next to it is a separate
// key agreement.
//
// The scopes around the call decide next (see decide). With no deciding
// scope, the file decides: the call is the half unless the file also names
// a classical-only method or group on the curve.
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
			switch sd, n := h.decide(scopes(lines, f.Loc.StartLine)); {
			case sd == sideClassic, sd == sideNone && both:
				continue
			case n != nil:
				hy = n
			}
			f.RuleID = RuleHybridHalf
			f.Message = f.Algorithm + " here is the classical half of the hybrid " + string(hy) +
				" this file implements; the hybrid as a whole is post-quantum, so this is not a site to migrate"
		}
	}
}

// scope is a line around a call: a case label, or a declaration's name.
type scope struct {
	label bool
	text  []byte
}

var (
	caseLine = regexp.MustCompile(`^\s*(?:case|default)\b`)
	// labelEnd ends a case label: a colon that is not part of "::", or an
	// arrow.
	labelEnd = regexp.MustCompile(`(?:^|[^:]):(?:[^:]|$)|->|=>`)
	// skipLine says nothing about nesting: a blank line, a comment, a
	// preprocessor directive, or brackets alone.
	skipLine = regexp.MustCompile(`^\s*(?:$|//|/\*|\*|#|[{}()\[\];,]+\s*$)`)
	// notDecl starts a statement, not a declaration.
	notDecl = regexp.MustCompile(`^\s*(?:if|else|elif|for|foreach|while|do|switch|match|select|return|throw|raise|new|delete|go|defer|await|yield|try|catch|except|finally|with|assert|goto|sizeof)\b`)
	// annotations are Java and C# attributes before a declaration on its
	// line (@Override).
	annotations = `(?:@[\w.]+(?:\([^)]*\))?\s+)*`
	// declKeyword declares a function, type or variable with a keyword (Go,
	// Python, Rust, Kotlin, JavaScript): its name is group 2, a Go method's
	// receiver group 1.
	declKeyword = regexp.MustCompile(`^\s*` + annotations + `(?:(?:export|pub(?:\([^)]*\))?|async|unsafe|public|private|protected|internal|static|final|abstract|sealed|open|override)\s+)*(?:(?:const\s+|extern\s+"[^"]*"\s+)*fn|func|fun|def|function|class|struct|interface|enum|record|type|mod|impl|trait|var|const|let|val)\s+(?:\(([^)]*)\)\s*)?([A-Za-z_]\w*)`)
	// declTyped is a C, C++, Java or C# function or method: types, then
	// the name and "(".
	declTyped = regexp.MustCompile(`^\s*` + annotations + `(?:[\w<>\[\],.?*&:]+\s+)+[*&]*([A-Za-z_]\w*)\s*\(`)
	// declMethod is a JavaScript or TypeScript class method: a name, its
	// parameters and "{" (async name(a, b) {).
	declMethod = regexp.MustCompile(`^\s*(?:(?:static|async|get|set|public|private|protected|readonly|override)\s+)*\*?\s*([A-Za-z_$][\w$]*)\s*\([^();]*\)\s*(?::\s*[^{;=]+)?\{\s*$`)
	// declBare is a C function name at the start of a line, its return type
	// on the line before.
	declBare = regexp.MustCompile(`^([A-Za-z_]\w*)\s*\(`)
	// receiverType is the type in a Go method's receiver (k *X25519MLKEM768).
	receiverType = regexp.MustCompile(`([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*$`)
)

// maxScopeLines bounds how far above a call its scopes are looked for.
const maxScopeLines = 400

// scopes returns the case labels and declarations around line n (1-based),
// innermost first. It walks out through the lines that enclose line n, each
// less indented than the last, up to a line with no indentation or
// maxScopeLines lines. A label split over lines is joined, and a signature
// whose parameters run onto later lines is read from its first line. A Go
// method's receiver type is a scope just outside the method. Indentation
// stands in for nesting: a scope on the call's own line, or in a file
// indented against its nesting, is not seen.
func scopes(lines [][]byte, n int) []scope {
	if n < 1 || n > len(lines) {
		return nil
	}
	var out []scope
	cur := indent(lines[n-1])
	stop := n - 1 - maxScopeLines
	for i := n - 2; i >= 0 && i >= stop && cur > 0; i-- {
		l := lines[i]
		if skipLine.Match(l) {
			continue
		}
		in := indent(l)
		if in >= cur {
			continue
		}
		cur = in
		if caseLine.Match(l) {
			for j := i + 1; j < n-1 && !labelEnd.Match(l); j++ {
				l = bytes.Join([][]byte{l, bytes.TrimSpace(lines[j])}, []byte(" "))
			}
			out = append(out, scope{label: true, text: l})
			continue
		}
		if bytes.HasPrefix(bytes.TrimSpace(l), []byte(")")) {
			// ") []byte {" or "):" closes a signature that opened above.
			for j := i - 1; j >= 0 && j >= stop; j-- {
				if skipLine.Match(lines[j]) || indent(lines[j]) != in {
					continue
				}
				if bytes.Contains(lines[j], []byte("(")) {
					i, l = j, lines[j]
				}
				break
			}
		}
		name, recv := declName(l)
		if name != nil {
			out = append(out, scope{text: name})
		}
		if recv != nil {
			out = append(out, scope{text: recv})
		}
	}
	return out
}

// declName returns the name a line declares, or nil, and a Go method's
// receiver type.
func declName(l []byte) (name, recv []byte) {
	if notDecl.Match(l) {
		return nil, nil
	}
	if m := declKeyword.FindSubmatch(l); m != nil {
		if m[1] != nil {
			if r := receiverType.FindSubmatch(m[1]); r != nil {
				recv = r[1]
			}
		}
		return m[2], recv
	}
	for _, re := range []*regexp.Regexp{declTyped, declMethod, declBare} {
		if m := re.FindSubmatch(l); m != nil {
			return m[1], nil
		}
	}
	return nil, nil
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
