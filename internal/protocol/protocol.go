// Package protocol refines key-agreement findings whose meaning the
// protocol around the call decides. A detector sees one call. The file it
// sits in can show that the call is the classical half of a hybrid key
// exchange the project implements itself, or the format a third party's API
// dictates. Both are still reported; neither is a site to migrate.
package protocol

import (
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
	// classicOnly names a classical-only method on the same curve. A file
	// that implements both cannot tell its calls apart, so it is left alone.
	classicOnly *regexp.Regexp
	// half reports a QR101 finding on the family's classical curve.
	half func(f *model.Finding) bool
}

var hybrids = []hybrid{
	{
		names:       regexp.MustCompile(`(?i)mlkem768[-_]?x25519(?:-sha256)?|x25519[-_]?mlkem768|\bx-?wing\b`),
		classicOnly: regexp.MustCompile(`(?i)\bcurve25519-sha256\b`),
		half:        func(f *model.Finding) bool { return f.Algorithm == "X25519" },
	},
	{
		names:       regexp.MustCompile(`(?i)mlkem768[-_]?nistp256(?:-sha256)?|secp256r1[-_]?mlkem768|mlkem768[-_]?p-?256|p-?256[-_]?mlkem768`),
		classicOnly: regexp.MustCompile(`(?i)\becdh-sha2-nistp256\b`),
		half:        curve("P-256"),
	},
	{
		names:       regexp.MustCompile(`(?i)mlkem1024[-_]?nistp384(?:-sha384)?|secp384r1[-_]?mlkem1024|mlkem1024[-_]?p-?384|p-?384[-_]?mlkem1024`),
		classicOnly: regexp.MustCompile(`(?i)\becdh-sha2-nistp384\b`),
		half:        curve("P-384"),
	},
}

func curve(name string) func(f *model.Finding) bool {
	return func(f *model.Finding) bool {
		return f.Algorithm == "ECDH" && strings.Contains(f.Params, name)
	}
}

// hybridHalves turns the classical key agreement of a hybrid the file
// implements into RuleHybridHalf. It needs three things in the file: the
// raw ML-KEM primitive, a name that pairs ML-KEM with the finding's curve,
// and no classical-only method on that curve. A library that negotiates or
// computes the hybrid (a TLS group constant, crypto/hpke) does not count:
// any classical call next to it is a separate key agreement.
func hybridHalves(src []byte, fs []model.Finding) {
	if !computesMLKEM(fs) {
		return
	}
	for _, h := range hybrids {
		name := h.names.Find(src)
		if name == nil || h.classicOnly.Match(src) {
			continue
		}
		for i := range fs {
			f := &fs[i]
			if f.RuleID != classicalKEX || !h.half(f) {
				continue
			}
			f.RuleID = RuleHybridHalf
			f.Message = f.Algorithm + " here is the classical half of the hybrid " + string(name) +
				" this file implements; the hybrid as a whole is post-quantum, so this is not a site to migrate"
		}
	}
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
