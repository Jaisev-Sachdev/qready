package material

import (
	"regexp"
	"strings"
	"time"

	"github.com/Jaisev-Sachdev/qready/internal/model"
)

// Rule IDs for material findings. All are inventory: status INFO, no
// penalty class, so they change neither the score nor the verdicts.
const (
	RuleCertificate = "QR700" // certificate or CSR with a classical key
	RulePublicKey   = "QR701" // classical public key (RSA, EC, EdDSA, DSA)
	RuleKEXKey      = "QR702" // classical key-agreement key (X25519, X448, DH)
	RulePrivateKey  = "QR703" // private key committed to the repository
	RuleKeystore    = "QR704" // keystore, never opened
	RulePQ          = "QR705" // ML-DSA, SLH-DSA or ML-KEM certificate or key
)

// deprecation is NIST IR 8547's date after which RSA and ECDSA (112-bit
// and up) are deprecated; a classical certificate valid past it outlives
// the guidance.
var deprecation = time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC)

// testWord is test, tests or testing as a word of a name: "Test CA",
// "wolfssl-aia-test", "svr3.test.example.org". Inside a word (Attestation,
// Testflight, latest) it does not count.
var testWord = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])test(?:s|ing)?(?:[^a-z0-9]|$)`)

// NamesTest reports whether a certificate's or certificate request's
// subject or issuer calls it test material.
func NamesTest(m *model.MaterialInfo) bool {
	return m != nil && (testWord.MatchString(m.Subject) || testWord.MatchString(m.Issuer))
}

// Findings turns the items of one file into findings. lang is the source
// language for PEM blocks inside source files ("" for material files).
func Findings(rel, lang string, items []Item) []model.Finding {
	out := make([]model.Finding, 0, len(items))
	for _, it := range items {
		f := model.Finding{
			RuleID:     ruleFor(it),
			Algorithm:  it.Algorithm,
			Params:     it.Params,
			Symbol:     symbolFor(it),
			Confidence: model.ConfHigh,
			Tier:       model.TierMaterial,
			Language:   lang,
			Loc:        model.Location{File: rel, StartLine: it.Line, Snippet: Summary(it)},
			Material:   info(it),
		}
		if f.Algorithm == "" && it.Kind != KindKeystore {
			f.Algorithm = "unknown"
		}
		if unrecognised(f.Algorithm) {
			// QR700/QR701 titles say "classical"; an algorithm qready cannot
			// name (a composite or draft PQ OID, a PGP key) may not be.
			switch f.RuleID {
			case RuleCertificate:
				f.Title = "Certificate with an unrecognised key algorithm"
			case RulePublicKey:
				f.Title = "Public key with an unrecognised algorithm"
			}
			f.Message = f.Title
		}
		out = append(out, f)
	}
	return out
}

func ruleFor(it Item) string {
	switch {
	case it.Kind == KindPrivateKey:
		return RulePrivateKey
	case it.Kind == KindKeystore:
		return RuleKeystore
	case it.PQ:
		return RulePQ
	case it.Kind == KindCertificate || it.Kind == KindCSR:
		return RuleCertificate
	case it.Algorithm == "X25519" || it.Algorithm == "X448" || it.Algorithm == "DH":
		return RuleKEXKey
	}
	return RulePublicKey
}

// unrecognised reports an algorithm qready could not name: "unknown" or
// "unknown (<oid>)".
func unrecognised(alg string) bool { return strings.HasPrefix(alg, "unknown") }

// symbolFor keeps certificates in one bundle apart (subject, issuer and
// expiry), so deduplication does not merge two RSA-2048 certificates, not
// even a cross-signed intermediate that shares subject and key. None of
// these change when lines move, so fingerprints stay stable.
func symbolFor(it Item) string {
	if it.Kind != KindCertificate && it.Kind != KindCSR {
		return it.Kind
	}
	s := it.Kind
	if it.Subject != "" {
		s += " " + it.Subject
	}
	if it.Issuer != "" {
		s += " issued by " + it.Issuer
	}
	if !it.NotAfter.IsZero() {
		s += " until " + it.NotAfter.UTC().Format("2006-01-02")
	}
	return s
}

func info(it Item) *model.MaterialInfo {
	m := &model.MaterialInfo{
		Kind: it.Kind, Format: it.Format, SigAlg: it.SigAlg,
		Subject: it.Subject, Issuer: it.Issuer,
		IsCA: it.IsCA, SelfSigned: it.SelfSigned, Encrypted: it.Encrypted, PQ: it.PQ,
	}
	if !it.NotBefore.IsZero() {
		m.NotBefore = it.NotBefore.UTC().Format(time.RFC3339)
	}
	if !it.NotAfter.IsZero() {
		m.NotAfter = it.NotAfter.UTC().Format(time.RFC3339)
	}
	return m
}

// Summary describes an item in one line for reports. It is built only from
// parsed metadata, never from the file's content, so it cannot echo a key.
func Summary(it Item) string {
	alg := it.Algorithm
	if alg == "" {
		alg = "unknown algorithm"
	}
	if it.Params != "" {
		if it.Algorithm == "RSA" || it.Algorithm == "DSA" {
			alg += "-" + it.Params
		} else {
			alg += " " + it.Params
		}
	}
	var parts []string
	switch it.Kind {
	case KindCertificate, KindCSR:
		head := "X.509 certificate"
		switch {
		case it.Kind == KindCSR:
			head = "certificate request"
		case it.Format == "OpenSSH":
			head = "OpenSSH certificate"
		}
		if it.Subject != "" {
			head += ` "` + it.Subject + `"`
		}
		parts = append(parts, head, alg+" key")
		if it.SigAlg != "" {
			parts = append(parts, "signed "+it.SigAlg)
		}
		if !it.NotAfter.IsZero() {
			v := "valid until " + it.NotAfter.UTC().Format("2006-01-02")
			if !it.PQ && !it.NotAfter.Before(deprecation) {
				v += ", past 2030"
			}
			parts = append(parts, v)
		}
		switch {
		case it.SelfSigned && it.IsCA:
			parts = append(parts, "self-signed CA")
		case it.SelfSigned:
			parts = append(parts, "self-signed")
		case it.IsCA:
			parts = append(parts, "CA")
		}
	case KindPublicKey:
		head := "public key"
		if it.Format == "OpenSSH" {
			head = "SSH public key"
		}
		parts = append(parts, head, alg)
	case KindPrivateKey:
		state := "unencrypted"
		switch {
		case it.Encrypted:
			state = "passphrase-protected"
		case it.Format == "PGP":
			state = "protection not checked" // OpenPGP packets are not parsed
		}
		parts = append(parts, "private key", alg, it.Format+", "+state)
	case KindKeystore:
		parts = append(parts, it.Format+" keystore", "password-protected, contents not inspected")
	}
	return strings.Join(parts, " · ")
}
