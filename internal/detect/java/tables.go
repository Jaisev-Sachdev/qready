//go:build cgo

package java

import (
	"regexp"
	"strings"

	"github.com/Jaisev-Sachdev/qready/internal/model"
)

type spec struct {
	rule   string
	alg    string
	params string
	status model.Status
	role   model.Role
}

// JCA engine classes and their packages.
var jcaClasses = map[string]string{
	"KeyPairGenerator": "java.security",
	"Signature":        "java.security",
	"KeyFactory":       "java.security",
	"KeyAgreement":     "javax.crypto",
	"Cipher":           "javax.crypto",
	"KEM":              "javax.crypto",
}

var (
	reMLKEM  = regexp.MustCompile(`(?i)ML-?KEM`)
	reMLDSA  = regexp.MustCompile(`(?i)ML-?DSA`)
	reSLHDSA = regexp.MustCompile(`(?i)SLH-?DSA|SPHINCS`)
	reKyber  = regexp.MustCompile(`(?i)KYBER`)
	reDilith = regexp.MustCompile(`(?i)DILITHIUM`)
)

// pqSpec classifies post-quantum names; ok=false for anything else.
func pqSpec(name string) (spec, bool) {
	switch {
	case reMLKEM.MatchString(name):
		return spec{rule: "QR600", alg: "ML-KEM"}, true
	case reMLDSA.MatchString(name):
		return spec{rule: "QR601", alg: "ML-DSA"}, true
	case reSLHDSA.MatchString(name):
		return spec{rule: "QR601", alg: "SLH-DSA"}, true
	case reKyber.MatchString(name):
		return spec{rule: "QR303", alg: "Kyber"}, true
	case reDilith.MatchString(name):
		return spec{rule: "QR303", alg: "Dilithium", role: model.RoleSIG}, true
	}
	return spec{}, false
}

// jcaSpec classifies a JCA getInstance(algorithm) call.
func jcaSpec(class, alg string) (spec, bool) {
	if s, ok := pqSpec(alg); ok {
		return s, true
	}
	a := strings.ToUpper(alg)
	base := strings.SplitN(a, "/", 2)[0]
	switch class {
	case "KeyPairGenerator", "KeyFactory":
		switch base {
		case "RSA", "RSASSA-PSS":
			return spec{rule: "QR110", alg: "RSA"}, true
		case "EC", "ECDSA":
			return spec{rule: "QR110", alg: "EC"}, true
		case "ECDH", "ECDHC", "ECMQV": // Bouncy Castle aliases for EC keys meant for key agreement
			return spec{rule: "QR101", alg: "ECDH"}, true
		case "DSA":
			return spec{rule: "QR201", alg: "DSA"}, true
		case "DH", "DIFFIEHELLMAN":
			return spec{rule: "QR101", alg: "DH"}, true
		case "X25519":
			return spec{rule: "QR101", alg: "X25519"}, true
		case "X448":
			return spec{rule: "QR101", alg: "X448"}, true
		case "XDH":
			return spec{rule: "QR101", alg: "X25519", params: "XDH"}, true
		case "ED25519":
			return spec{rule: "QR201", alg: "Ed25519"}, true
		case "ED448":
			return spec{rule: "QR201", alg: "Ed448"}, true
		case "EDDSA":
			return spec{rule: "QR201", alg: "Ed25519", params: "EdDSA"}, true
		}
	case "Signature":
		// EdDSA names contain "DSA": check them before the DSA catch-all.
		switch {
		case a == "ED25519" || a == "EDDSA" || a == "PURE_ED25519":
			return spec{rule: "QR201", alg: "Ed25519"}, true
		case a == "ED448" || a == "PURE_ED448":
			return spec{rule: "QR201", alg: "Ed448"}, true
		case strings.Contains(a, "ECDSA"):
			return spec{rule: "QR201", alg: "ECDSA"}, true
		case strings.Contains(a, "RSA") || a == "RSASSA-PSS":
			return spec{rule: "QR201", alg: "RSA"}, true
		case strings.Contains(a, "DSA"):
			return spec{rule: "QR201", alg: "DSA"}, true
		}
	case "KeyAgreement":
		switch base {
		case "ECDH", "ECDHC", "ECMQV":
			return spec{rule: "QR101", alg: "ECDH"}, true
		case "DH", "DIFFIEHELLMAN":
			return spec{rule: "QR101", alg: "DH"}, true
		case "X25519", "XDH":
			return spec{rule: "QR101", alg: "X25519"}, true
		case "X448":
			return spec{rule: "QR101", alg: "X448"}, true
		}
	case "Cipher":
		switch base {
		case "RSA":
			return spec{rule: "QR100", alg: "RSA"}, true
		}
		if strings.HasPrefix(base, "ECIES") { // ECIES, ECIESwithAES-CBC, ECIESwithDESede-CBC ...
			return spec{rule: "QR101", alg: "ECDH"}, true
		}
	case "KEM":
		if strings.HasPrefix(a, "DHKEM") {
			return spec{rule: "QR101", alg: "ECDH", params: "DHKEM"}, true
		}
	}
	return spec{}, false
}

// Bouncy Castle lightweight / provider classes (simple names). PQ classes
// are classified by pqSpec first and never fall through to classical.
var bcClasses = map[string]spec{
	"RSAKeyPairGenerator":     {rule: "QR110", alg: "RSA"},
	"RSAEngine":               {rule: "QR100", alg: "RSA"},
	"RSABlindedEngine":        {rule: "QR100", alg: "RSA"},
	"OAEPEncoding":            {rule: "QR100", alg: "RSA", params: "OAEP"},
	"PKCS1Encoding":           {rule: "QR100", alg: "RSA", params: "PKCS1v15"},
	"RSADigestSigner":         {rule: "QR201", alg: "RSA"},
	"PSSSigner":               {rule: "QR201", alg: "RSA", params: "PSS"},
	"ECKeyPairGenerator":      {rule: "QR110", alg: "EC"},
	"ECDSASigner":             {rule: "QR201", alg: "ECDSA"},
	"DSASigner":               {rule: "QR201", alg: "DSA"},
	"DSAKeyPairGenerator":     {rule: "QR201", alg: "DSA"},
	"ECDHBasicAgreement":      {rule: "QR101", alg: "ECDH"},
	"ECDHCBasicAgreement":     {rule: "QR101", alg: "ECDH"},
	"DHBasicAgreement":        {rule: "QR101", alg: "DH"},
	"DHKeyPairGenerator":      {rule: "QR101", alg: "DH"},
	"X25519Agreement":         {rule: "QR101", alg: "X25519"},
	"X25519KeyPairGenerator":  {rule: "QR101", alg: "X25519"},
	"X448Agreement":           {rule: "QR101", alg: "X448"},
	"X448KeyPairGenerator":    {rule: "QR101", alg: "X448"},
	"Ed25519Signer":           {rule: "QR201", alg: "Ed25519"},
	"Ed25519ctxSigner":        {rule: "QR201", alg: "Ed25519"},
	"Ed25519KeyPairGenerator": {rule: "QR201", alg: "Ed25519"},
	"Ed448Signer":             {rule: "QR201", alg: "Ed448"},
	"Ed448KeyPairGenerator":   {rule: "QR201", alg: "Ed448"},
	"SM2Signer":               {rule: "QR201", alg: "ECDSA", params: "SM2"},
}

// Nimbus JOSE+JWT signer/encrypter classes.
var nimbusClasses = map[string]spec{
	"RSASSASigner":    {rule: "QR200", alg: "RSA"},
	"RSASSAVerifier":  {rule: "QR200", alg: "RSA"},
	"ECDSASigner":     {rule: "QR200", alg: "ECDSA"},
	"ECDSAVerifier":   {rule: "QR200", alg: "ECDSA"},
	"Ed25519Signer":   {rule: "QR200", alg: "Ed25519"},
	"Ed25519Verifier": {rule: "QR200", alg: "Ed25519"},
	"RSAEncrypter":    {rule: "QR100", alg: "RSA", params: "JWE"},
	"RSADecrypter":    {rule: "QR100", alg: "RSA", params: "JWE"},
	"ECDHEncrypter":   {rule: "QR101", alg: "ECDH", params: "JWE"},
	"ECDHDecrypter":   {rule: "QR101", alg: "ECDH", params: "JWE"},
	"X25519Encrypter": {rule: "QR101", alg: "X25519", params: "JWE"},
	"X25519Decrypter": {rule: "QR101", alg: "X25519", params: "JWE"},
}

var jwsField = regexp.MustCompile(`^(RS|PS|ES)(256|384|512)$`)

// joseField classifies JJWT / Nimbus algorithm constants.
func joseField(name string) (spec, bool) {
	switch {
	case jwsField.MatchString(name):
		if strings.HasPrefix(name, "ES") {
			return spec{rule: "QR200", alg: "ECDSA", params: name}, true
		}
		return spec{rule: "QR200", alg: "RSA", params: name}, true
	case name == "EdDSA" || name == "Ed25519" || name == "Ed448":
		return spec{rule: "QR200", alg: "Ed25519", params: name}, true
	case strings.HasPrefix(name, "RSA_OAEP") || name == "RSA1_5" || name == "RSA_OAEP_256":
		return spec{rule: "QR100", alg: "RSA", params: "JWE " + name}, true
	case strings.HasPrefix(name, "ECDH_ES"):
		return spec{rule: "QR101", alg: "ECDH", params: "JWE " + name}, true
	}
	if s, ok := pqSpec(name); ok {
		return s, true
	}
	return spec{}, false
}

var auth0Alg = regexp.MustCompile(`^(RSA|ECDSA)(256|384|512)$`)
