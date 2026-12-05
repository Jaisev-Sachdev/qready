package golang

import "github.com/Jaisev-Sachdev/qready/internal/model"

// spec maps a resolved API symbol to a rule.
type spec struct {
	rule   string
	alg    string
	params string       // fixed params, e.g. "ML-KEM-768"
	pfn    paramFn      // computes params from the call
	status model.Status // optional status override
	role   model.Role   // optional role override
}

type paramFn func(fc *fileCtx, args []astExpr) string

func sigTable(alg string, names ...string) map[string]spec {
	m := map[string]spec{}
	for _, n := range names {
		m[n] = spec{rule: "QR201", alg: alg}
	}
	return m
}

func merge(ms ...map[string]spec) map[string]spec {
	out := map[string]spec{}
	for _, m := range ms {
		for k, v := range m {
			out[k] = v
		}
	}
	return out
}

// calls: import path -> function name -> spec. Matched on call expressions.
var calls = map[string]map[string]spec{
	"crypto/rsa": merge(
		map[string]spec{
			"GenerateKey":               {rule: "QR110", alg: "RSA", pfn: intArg(1)},
			"GenerateMultiPrimeKey":     {rule: "QR110", alg: "RSA", pfn: intArg(2)},
			"EncryptOAEP":               {rule: "QR100", alg: "RSA", params: "OAEP"},
			"DecryptOAEP":               {rule: "QR100", alg: "RSA", params: "OAEP"},
			"EncryptPKCS1v15":           {rule: "QR100", alg: "RSA", params: "PKCS1v15"},
			"DecryptPKCS1v15":           {rule: "QR100", alg: "RSA", params: "PKCS1v15"},
			"DecryptPKCS1v15SessionKey": {rule: "QR100", alg: "RSA", params: "PKCS1v15"},
		},
		sigTable("RSA", "SignPKCS1v15", "SignPSS", "VerifyPKCS1v15", "VerifyPSS"),
	),
	"crypto/ecdsa": merge(
		map[string]spec{"GenerateKey": {rule: "QR201", alg: "ECDSA", pfn: curveArg(0)}},
		sigTable("ECDSA", "Sign", "SignASN1", "Verify", "VerifyASN1", "ParseRawPrivateKey", "ParseUncompressedPublicKey"),
	),
	"crypto/ecdh": {
		"X25519": {rule: "QR101", alg: "X25519"},
		"P256":   {rule: "QR101", alg: "ECDH", params: "P-256"},
		"P384":   {rule: "QR101", alg: "ECDH", params: "P-384"},
		"P521":   {rule: "QR101", alg: "ECDH", params: "P-521"},
	},
	// Deprecated low-level API: GenerateKey was the pre-crypto/ecdh way to
	// make ECDH keys; Marshal/Unmarshal encode raw EC points (inventory).
	"crypto/elliptic": {
		"GenerateKey":         {rule: "QR101", alg: "ECDH", pfn: curveArg(0)},
		"Marshal":             {rule: "QR110", alg: "EC", pfn: curveArg(0)},
		"MarshalCompressed":   {rule: "QR110", alg: "EC", pfn: curveArg(0)},
		"Unmarshal":           {rule: "QR110", alg: "EC", pfn: curveArg(0)},
		"UnmarshalCompressed": {rule: "QR110", alg: "EC", pfn: curveArg(0)},
	},
	"crypto/ed25519":                sigTable("Ed25519", "GenerateKey", "Sign", "Verify", "VerifyWithOptions", "NewKeyFromSeed"),
	"golang.org/x/crypto/ed25519":   sigTable("Ed25519", "GenerateKey", "Sign", "Verify", "NewKeyFromSeed"),
	"crypto/dsa":                    sigTable("DSA", "GenerateKey", "GenerateParameters", "Sign", "Verify"),
	"golang.org/x/crypto/nacl/sign": sigTable("Ed25519", "GenerateKey", "Sign", "Open"),
	"golang.org/x/crypto/curve25519": {
		"X25519":         {rule: "QR101", alg: "X25519"},
		"ScalarMult":     {rule: "QR101", alg: "X25519"},
		"ScalarBaseMult": {rule: "QR101", alg: "X25519"},
	},
	"golang.org/x/crypto/nacl/box": {
		"GenerateKey":             {rule: "QR101", alg: "X25519", params: "NaCl box"},
		"Seal":                    {rule: "QR101", alg: "X25519", params: "NaCl box"},
		"Open":                    {rule: "QR101", alg: "X25519", params: "NaCl box"},
		"Precompute":              {rule: "QR101", alg: "X25519", params: "NaCl box"},
		"SealAnonymous":           {rule: "QR101", alg: "X25519", params: "NaCl box"},
		"OpenAnonymous":           {rule: "QR101", alg: "X25519", params: "NaCl box"},
		"SealAfterPrecomputation": {rule: "QR101", alg: "X25519", params: "NaCl box"},
	},
	"crypto/x509": {
		"CreateCertificate":        {rule: "QR203", alg: "X.509"},
		"CreateCertificateRequest": {rule: "QR203", alg: "X.509", params: "CSR"},
		"CreateRevocationList":     {rule: "QR203", alg: "X.509", params: "CRL"},
		"ParsePKCS1PrivateKey":     {rule: "QR110", alg: "RSA"},
		"ParsePKCS1PublicKey":      {rule: "QR110", alg: "RSA"},
		"MarshalPKCS1PrivateKey":   {rule: "QR110", alg: "RSA"},
		"MarshalPKCS1PublicKey":    {rule: "QR110", alg: "RSA"},
		"ParseECPrivateKey":        {rule: "QR110", alg: "EC"},
		"MarshalECPrivateKey":      {rule: "QR110", alg: "EC"},
	},
	"crypto/tls": {
		"LoadX509KeyPair": {rule: "QR203", alg: "X.509", params: "TLS identity"},
		"X509KeyPair":     {rule: "QR203", alg: "X.509", params: "TLS identity"},
	},
	"golang.org/x/crypto/ssh": {
		"NewSignerFromKey":                 {rule: "QR202", alg: "SSH-key"},
		"NewSignerFromSigner":              {rule: "QR202", alg: "SSH-key"},
		"ParsePrivateKey":                  {rule: "QR202", alg: "SSH-key"},
		"ParsePrivateKeyWithPassphrase":    {rule: "QR202", alg: "SSH-key"},
		"ParseRawPrivateKey":               {rule: "QR202", alg: "SSH-key"},
		"ParseRawPrivateKeyWithPassphrase": {rule: "QR202", alg: "SSH-key"},
	},
	"crypto/mlkem": {
		"GenerateKey768":          {rule: "QR600", alg: "ML-KEM", params: "ML-KEM-768"},
		"GenerateKey1024":         {rule: "QR600", alg: "ML-KEM", params: "ML-KEM-1024"},
		"NewDecapsulationKey768":  {rule: "QR600", alg: "ML-KEM", params: "ML-KEM-768"},
		"NewDecapsulationKey1024": {rule: "QR600", alg: "ML-KEM", params: "ML-KEM-1024"},
		"NewEncapsulationKey768":  {rule: "QR600", alg: "ML-KEM", params: "ML-KEM-768"},
		"NewEncapsulationKey1024": {rule: "QR600", alg: "ML-KEM", params: "ML-KEM-1024"},
	},
	"crypto/mldsa": {
		"GenerateKey":   {rule: "QR601", alg: "ML-DSA", pfn: mldsaArg(0)},
		"NewPrivateKey": {rule: "QR601", alg: "ML-DSA", pfn: mldsaArg(0)},
		"NewPublicKey":  {rule: "QR601", alg: "ML-DSA", pfn: mldsaArg(0)},
		"Verify":        {rule: "QR601", alg: "ML-DSA"},
	},
	"crypto/hpke": {
		"MLKEM768X25519":      {rule: "QR600", alg: "MLKEM768X25519", params: "HPKE", status: model.StatusHybrid},
		"MLKEM768P256":        {rule: "QR600", alg: "ML-KEM", params: "HPKE MLKEM768-P256", status: model.StatusHybrid},
		"MLKEM1024P384":       {rule: "QR600", alg: "ML-KEM", params: "HPKE MLKEM1024-P384", status: model.StatusHybrid},
		"MLKEM768":            {rule: "QR600", alg: "ML-KEM", params: "HPKE ML-KEM-768"},
		"MLKEM1024":           {rule: "QR600", alg: "ML-KEM", params: "HPKE ML-KEM-1024"},
		"DHKEM":               {rule: "QR101", alg: "ECDH", params: "HPKE DHKEM"},
		"NewHybridPublicKey":  {rule: "QR600", alg: "ML-KEM", params: "HPKE hybrid", status: model.StatusHybrid},
		"NewHybridPrivateKey": {rule: "QR600", alg: "ML-KEM", params: "HPKE hybrid", status: model.StatusHybrid},
		"NewMLKEMPublicKey":   {rule: "QR600", alg: "ML-KEM", params: "HPKE ML-KEM"},
		"NewMLKEMPrivateKey":  {rule: "QR600", alg: "ML-KEM", params: "HPKE ML-KEM"},
		"NewDHKEMPublicKey":   {rule: "QR101", alg: "ECDH", params: "HPKE DHKEM"},
		"NewDHKEMPrivateKey":  {rule: "QR101", alg: "ECDH", params: "HPKE DHKEM"},
	},
	"github.com/ethereum/go-ethereum/crypto": {
		"GenerateKey":     {rule: "QR204", alg: "secp256k1"},
		"Sign":            {rule: "QR204", alg: "secp256k1"},
		"SigToPub":        {rule: "QR204", alg: "secp256k1"},
		"Ecrecover":       {rule: "QR204", alg: "secp256k1"},
		"VerifySignature": {rule: "QR204", alg: "secp256k1"},
		"HexToECDSA":      {rule: "QR204", alg: "secp256k1"},
		"ToECDSA":         {rule: "QR204", alg: "secp256k1"},
	},
	"github.com/btcsuite/btcd/btcec/v2": {
		"NewPrivateKey":    {rule: "QR204", alg: "secp256k1"},
		"PrivKeyFromBytes": {rule: "QR204", alg: "secp256k1"},
	},
	"github.com/btcsuite/btcd/btcec/v2/ecdsa": {
		"Sign":           {rule: "QR204", alg: "secp256k1", params: "ECDSA"},
		"SignCompact":    {rule: "QR204", alg: "secp256k1", params: "ECDSA"},
		"RecoverCompact": {rule: "QR204", alg: "secp256k1", params: "ECDSA"},
	},
	"github.com/btcsuite/btcd/btcec/v2/schnorr": {
		"Sign": {rule: "QR204", alg: "secp256k1", params: "Schnorr"},
	},
	"github.com/decred/dcrd/dcrec/secp256k1/v4": {
		"GeneratePrivateKey": {rule: "QR204", alg: "secp256k1"},
		"PrivKeyFromBytes":   {rule: "QR204", alg: "secp256k1"},
		"NewPrivateKey":      {rule: "QR204", alg: "secp256k1"},
	},
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa": {
		"Sign":        {rule: "QR204", alg: "secp256k1", params: "ECDSA"},
		"SignCompact": {rule: "QR204", alg: "secp256k1", params: "ECDSA"},
	},
	"github.com/decred/dcrd/dcrec/secp256k1/v4/schnorr": {
		"Sign": {rule: "QR204", alg: "secp256k1", params: "Schnorr"},
	},
	"golang.org/x/crypto/openpgp": {
		"DetachSign":            {rule: "QR201", alg: "OpenPGP"},
		"ArmoredDetachSign":     {rule: "QR201", alg: "OpenPGP"},
		"DetachSignText":        {rule: "QR201", alg: "OpenPGP"},
		"ArmoredDetachSignText": {rule: "QR201", alg: "OpenPGP"},
		"NewEntity":             {rule: "QR110", alg: "OpenPGP"},
		"Encrypt":               {rule: "QR100", alg: "OpenPGP"},
	},
}

func jwtTable() map[string]spec {
	m := map[string]spec{}
	for _, n := range []string{"RS256", "RS384", "RS512"} {
		m["SigningMethod"+n] = spec{rule: "QR200", alg: "RSA", params: n}
	}
	for _, n := range []string{"PS256", "PS384", "PS512"} {
		m["SigningMethod"+n] = spec{rule: "QR200", alg: "RSA", params: n}
	}
	for _, n := range []string{"ES256", "ES384", "ES512"} {
		m["SigningMethod"+n] = spec{rule: "QR200", alg: "ECDSA", params: n}
	}
	m["SigningMethodEdDSA"] = spec{rule: "QR200", alg: "Ed25519", params: "EdDSA"}
	m["SigningMethodRSA"] = spec{rule: "QR200", alg: "RSA"}
	m["SigningMethodRSAPSS"] = spec{rule: "QR200", alg: "RSA", params: "PSS"}
	m["SigningMethodECDSA"] = spec{rule: "QR200", alg: "ECDSA"}
	m["SigningMethodEd25519"] = spec{rule: "QR200", alg: "Ed25519", params: "EdDSA"}
	for _, n := range []string{"ParseRSAPrivateKeyFromPEM", "ParseRSAPublicKeyFromPEM"} {
		m[n] = spec{rule: "QR200", alg: "RSA"}
	}
	for _, n := range []string{"ParseECPrivateKeyFromPEM", "ParseECPublicKeyFromPEM"} {
		m[n] = spec{rule: "QR200", alg: "ECDSA"}
	}
	for _, n := range []string{"ParseEdPrivateKeyFromPEM", "ParseEdPublicKeyFromPEM"} {
		m[n] = spec{rule: "QR200", alg: "Ed25519"}
	}
	return m
}

func joseTable() map[string]spec {
	m := map[string]spec{}
	for _, n := range []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512"} {
		m[n] = spec{rule: "QR200", alg: "RSA", params: n}
	}
	for _, n := range []string{"ES256", "ES384", "ES512"} {
		m[n] = spec{rule: "QR200", alg: "ECDSA", params: n}
	}
	m["EdDSA"] = spec{rule: "QR200", alg: "Ed25519", params: "EdDSA"}
	for _, n := range []string{"RSA1_5", "RSA_OAEP", "RSA_OAEP_256", "RSA_OAEP_384", "RSA_OAEP_512"} {
		m[n] = spec{rule: "QR100", alg: "RSA", params: "JWE " + n}
	}
	for _, n := range []string{"ECDH_ES", "ECDH_ES_A128KW", "ECDH_ES_A192KW", "ECDH_ES_A256KW"} {
		m[n] = spec{rule: "QR101", alg: "ECDH", params: "JWE " + n}
	}
	return m
}

// idents: import path -> exported name -> spec. Matched on any selector
// (constants, types, function values) not covered by calls.
var idents = func() map[string]map[string]spec {
	jwt, jose := jwtTable(), joseTable()
	m := map[string]map[string]spec{
		"crypto/tls": {
			"X25519MLKEM768":        {rule: "QR600", alg: "X25519MLKEM768", status: model.StatusHybrid},
			"SecP256r1MLKEM768":     {rule: "QR600", alg: "SecP256r1MLKEM768", status: model.StatusHybrid},
			"SecP384r1MLKEM1024":    {rule: "QR600", alg: "SecP384r1MLKEM1024", status: model.StatusHybrid},
			"MLKEM1024":             {rule: "QR600", alg: "ML-KEM", params: "ML-KEM-1024"},
			"X25519Kyber768Draft00": {rule: "QR303", alg: "Kyber", params: "X25519Kyber768Draft00"},
		},
	}
	for _, p := range []string{
		"github.com/golang-jwt/jwt", "github.com/golang-jwt/jwt/v4", "github.com/golang-jwt/jwt/v5",
		"github.com/dgrijalva/jwt-go", "github.com/form3tech-oss/jwt-go",
	} {
		m[p] = jwt
	}
	for _, p := range []string{
		"github.com/go-jose/go-jose/v3", "github.com/go-jose/go-jose/v4", "gopkg.in/square/go-jose.v2",
		"gopkg.in/go-jose/go-jose.v2", "github.com/lestrrat-go/jwx/v2/jwa", "github.com/lestrrat-go/jwx/v3/jwa",
	} {
		m[p] = jose
	}
	return m
}()

// pqPrefixes: any selector use of a package under these import paths is a
// PQ (or pre-standard) marker.
var pqPrefixes = []struct {
	prefix string
	s      spec
}{
	{"github.com/cloudflare/circl/kem/mlkem", spec{rule: "QR600", alg: "ML-KEM"}},
	{"github.com/cloudflare/circl/kem/xwing", spec{rule: "QR600", alg: "ML-KEM", params: "X-Wing", status: model.StatusHybrid}},
	{"github.com/cloudflare/circl/kem/hybrid", spec{rule: "QR600", alg: "ML-KEM", params: "hybrid", status: model.StatusHybrid}},
	{"github.com/cloudflare/circl/kem/kyber", spec{rule: "QR303", alg: "Kyber"}},
	{"github.com/cloudflare/circl/sign/mldsa", spec{rule: "QR601", alg: "ML-DSA"}},
	{"github.com/cloudflare/circl/sign/slhdsa", spec{rule: "QR601", alg: "SLH-DSA"}},
	{"github.com/cloudflare/circl/sign/dilithium", spec{rule: "QR303", alg: "Dilithium", role: model.RoleSIG}},
	{"filippo.io/mlkem768", spec{rule: "QR600", alg: "ML-KEM", params: "ML-KEM-768"}},
}

// Default package names whose last path element differs from the name.
var knownPkgNames = map[string]string{
	"github.com/go-jose/go-jose/v3":             "jose",
	"github.com/go-jose/go-jose/v4":             "jose",
	"gopkg.in/square/go-jose.v2":                "jose",
	"gopkg.in/go-jose/go-jose.v2":               "jose",
	"github.com/dgrijalva/jwt-go":               "jwt",
	"github.com/form3tech-oss/jwt-go":           "jwt",
	"github.com/btcsuite/btcd/btcec/v2":         "btcec",
	"github.com/decred/dcrd/dcrec/secp256k1/v4": "secp256k1",
}

// Modules that mirror a standard-library crypto API under another path.
var mirrors = map[string]string{
	"filippo.io/hpke": "crypto/hpke", // standalone crypto/hpke (used by age before Go 1.26)
}

func init() {
	for mod, std := range mirrors {
		calls[mod] = calls[std]
	}
}
