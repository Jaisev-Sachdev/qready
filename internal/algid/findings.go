package algid

import (
	"strings"

	"github.com/Jaisev-Sachdev/qready/internal/detect"
	"github.com/Jaisev-Sachdev/qready/internal/lineindex"
	"github.com/Jaisev-Sachdev/qready/internal/model"
)

// Rule IDs for identifier findings. All are inventory: status INFO, no
// penalty class, so they change neither the score nor the verdicts.
const (
	RuleSSHKEX  = "QR800" // classical SSH key-exchange method name
	RuleJOSESig = "QR801" // classical JOSE signature algorithm (JWS)
	RuleJOSEKey = "QR802" // classical JOSE key management algorithm (JWE)
	RuleXMLEnc  = "QR803" // XML Encryption key transport or agreement URI
	RuleXMLDSig = "QR804" // classical XML Signature method URI
	RuleCOSE    = "QR805" // classical COSE / WebAuthn algorithm
	RuleJCA     = "QR806" // classical JCA standard name in a constant or table
	RulePQ      = "QR807" // post-quantum or hybrid identifier, any namespace
)

// Findings turns the hits of one file into findings. lang is the file's
// language ("xml" for XML files).
func Findings(rel, lang string, src []byte, hits []Hit) []model.Finding {
	if len(hits) == 0 {
		return nil
	}
	in := detect.Input{Rel: rel, Lang: lang, Src: src, Lines: lineindex.New(src)}
	out := make([]model.Finding, 0, len(hits))
	for _, h := range hits {
		line, col := in.LineCol(h.Off)
		f := detect.New(in, ruleFor(h), h.alg, h.params, h.ns+" "+h.value, line, col, model.TierIdentifier, h.Confidence)
		f.Role = h.role
		f.Message = Describe(h)
		f.Identifier = &model.IdentifierInfo{Namespace: h.ns, Value: h.value, Name: h.name, Evidence: h.Evidence, PQ: h.pq}
		out = append(out, f)
	}
	return out
}

func ruleFor(h Hit) string {
	if h.pq {
		return RulePQ
	}
	switch h.ns {
	case NSSSH:
		return RuleSSHKEX
	case NSJOSE:
		if h.role == model.RoleSIG {
			return RuleJOSESig
		}
		return RuleJOSEKey
	case NSXMLEnc:
		return RuleXMLEnc
	case NSXMLDSig:
		return RuleXMLDSig
	case NSCOSE:
		return RuleCOSE
	}
	return RuleJCA
}

var nsLabel = map[string]string{
	NSSSH:     "SSH key exchange",
	NSJOSE:    "JOSE alg",
	NSCOSE:    "COSE alg",
	NSXMLDSig: "XML Signature method",
	NSXMLEnc:  "XML Encryption method",
	NSJCA:     "JCA name",
}

var evText = map[string]string{
	EvRegistry:  "a constant named after it",
	EvTyped:     "an algorithm type",
	EvConstant:  "a library constant",
	EvKey:       "an algorithm key",
	EvList:      "a list of algorithms",
	EvImport:    "a file that uses JOSE",
	EvAttribute: "an XML Algorithm attribute",
}

// Describe says in one line what the identifier names and how qready knew:
// `JOSE alg RS256: RSA signature (a constant named after it)`.
func Describe(h Hit) string {
	what := h.alg
	switch h.role {
	case model.RoleSIG:
		what += " signature"
	case model.RoleENC:
		what += " key transport"
	case model.RoleKEX:
		what += " key exchange"
	}
	if h.pq {
		what += ", post-quantum"
		if strings.Contains(h.alg, "x25519") || strings.Contains(h.value, "nistp") {
			what += " hybrid"
		}
	}
	id := model.IdentifierInfo{Namespace: h.ns, Value: h.value, Name: h.name}
	s := nsLabel[h.ns] + " " + id.Display() + ": " + what
	if t := evText[h.Evidence]; t != "" {
		s += " (" + t + ")"
	}
	return s
}

// Filter drops identifier findings that a code-tier finding (AST or
// lexical) on the same line already reports: Signature.getInstance(
// "SHA256withRSA") is a signing call, and the identifier inside it adds
// nothing. A code finding covers an identifier when it names the same
// algorithm or its params mention the identifier (QR305 lists the SSH
// names it saw). ids and code come from one file.
func Filter(ids, code []model.Finding) []model.Finding {
	if len(ids) == 0 {
		return ids
	}
	// Code findings by the lines they span: a minified file can hold
	// thousands of each, and comparing every pair was quadratic.
	byLine := map[int][]int{}
	for i, c := range code {
		if c.Tier != model.TierAST && c.Tier != model.TierLexical {
			continue
		}
		for ln := c.Loc.StartLine; ln <= max(c.Loc.EndLine, c.Loc.StartLine); ln++ {
			byLine[ln] = append(byLine[ln], i)
		}
	}
	out := ids[:0]
	for _, id := range ids {
		if !covered(id, code, byLine[id.Loc.StartLine]) {
			out = append(out, id)
		}
	}
	return out
}

func covered(id model.Finding, code []model.Finding, onLine []int) bool {
	for _, i := range onLine {
		c := code[i]
		if c.Loc.File != id.Loc.File {
			continue
		}
		if c.Algorithm == id.Algorithm || id.Identifier != nil && strings.Contains(c.Params, id.Identifier.Value) {
			return true
		}
	}
	return false
}
