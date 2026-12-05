//go:build cgo

package python

import "github.com/Jaisev-Sachdev/qready/internal/model"

// spec maps a fully qualified Python name to a rule.
type spec struct {
	rule   string
	alg    string
	params string
	pfn    string // parameter extractor: "keysize", "curve", "bits0", "oqs", "eccurve", "ecdsacurve"
	status model.Status
	role   model.Role
}

const cry = "cryptography.hazmat.primitives.asymmetric."

// exact: fully qualified callee -> spec.
var exact = map[string]spec{
	cry + "rsa.generate_private_key": {rule: "QR110", alg: "RSA", pfn: "keysize"},
	cry + "ec.generate_private_key":  {rule: "QR110", alg: "EC", pfn: "curve"},
	cry + "ec.derive_private_key":    {rule: "QR110", alg: "EC", pfn: "curve1"},
	cry + "ec.ECDH":                  {rule: "QR101", alg: "ECDH"},
	cry + "ec.ECDSA":                 {rule: "QR201", alg: "ECDSA"},
	cry + "dsa.generate_private_key": {rule: "QR201", alg: "DSA"},
	cry + "dsa.generate_parameters":  {rule: "QR201", alg: "DSA"},
	cry + "dh.generate_parameters":   {rule: "QR101", alg: "DH"},
	cry + "dh.DHParameterNumbers":    {rule: "QR101", alg: "DH"},
	cry + "padding.OAEP":             {rule: "QR100", alg: "RSA", params: "OAEP"},
	cry + "padding.PSS":              {rule: "QR201", alg: "RSA", params: "PSS"},
	// PKCS#1 v1.5 pads both encryption and signatures; the rule follows the
	// call it is passed to (pub.encrypt / priv.sign).
	cry + "padding.PKCS1v15": {rule: "QR110", alg: "RSA", params: "PKCS1v15", pfn: "pkcs1v15"},

	"jwt.encode":                     {rule: "QR200", pfn: "jwtalg"},
	"jwt.decode":                     {rule: "QR200", pfn: "jwtalg"},
	"jwt.api_jwt.encode":             {rule: "QR200", pfn: "jwtalg"},
	"jwt.api_jwt.decode":             {rule: "QR200", pfn: "jwtalg"},
	"jose.jwt.encode":                {rule: "QR200", pfn: "jwtalg"},
	"jose.jwt.decode":                {rule: "QR200", pfn: "jwtalg"},
	"jose.jws.sign":                  {rule: "QR200", pfn: "jwtalg"},
	"jose.jws.verify":                {rule: "QR200", pfn: "jwtalg"},
	"authlib.jose.jwt.encode":        {rule: "QR200", pfn: "jwtalg"},
	"jwt.algorithms.RSAAlgorithm":    {rule: "QR200", alg: "RSA"},
	"jwt.algorithms.RSAPSSAlgorithm": {rule: "QR200", alg: "RSA", params: "PSS"},
	"jwt.algorithms.ECAlgorithm":     {rule: "QR200", alg: "ECDSA"},
	"jwt.algorithms.OKPAlgorithm":    {rule: "QR200", alg: "Ed25519", params: "EdDSA"},
	"jwcrypto.jwk.JWK.generate":      {rule: "QR110", pfn: "jwk"},

	"nacl.public.PrivateKey":           {rule: "QR101", alg: "X25519", params: "NaCl box"},
	"nacl.public.PrivateKey.generate":  {rule: "QR101", alg: "X25519", params: "NaCl box"},
	"nacl.public.Box":                  {rule: "QR101", alg: "X25519", params: "NaCl box"},
	"nacl.public.SealedBox":            {rule: "QR101", alg: "X25519", params: "NaCl sealed box"},
	"nacl.signing.SigningKey":          {rule: "QR201", alg: "Ed25519"},
	"nacl.signing.SigningKey.generate": {rule: "QR201", alg: "Ed25519"},
	"nacl.signing.VerifyKey":           {rule: "QR201", alg: "Ed25519"},

	"Crypto.PublicKey.RSA.generate":    {rule: "QR110", alg: "RSA", pfn: "bits0"},
	"Crypto.PublicKey.RSA.import_key":  {rule: "QR110", alg: "RSA"},
	"Crypto.PublicKey.RSA.importKey":   {rule: "QR110", alg: "RSA"},
	"Crypto.PublicKey.RSA.construct":   {rule: "QR110", alg: "RSA"},
	"Crypto.PublicKey.ECC.generate":    {rule: "QR110", alg: "EC", pfn: "eccurve"},
	"Crypto.PublicKey.ECC.import_key":  {rule: "QR110", alg: "EC"},
	"Crypto.PublicKey.ECC.construct":   {rule: "QR110", alg: "EC", pfn: "eccurve"},
	"Crypto.PublicKey.DSA.generate":    {rule: "QR201", alg: "DSA"},
	"Crypto.Cipher.PKCS1_OAEP.new":     {rule: "QR100", alg: "RSA", params: "OAEP"},
	"Crypto.Cipher.PKCS1_v1_5.new":     {rule: "QR100", alg: "RSA", params: "PKCS1v15"},
	"Crypto.Signature.pkcs1_15.new":    {rule: "QR201", alg: "RSA", params: "PKCS1v15"},
	"Crypto.Signature.PKCS1_v1_5.new":  {rule: "QR201", alg: "RSA", params: "PKCS1v15"},
	"Crypto.Signature.pss.new":         {rule: "QR201", alg: "RSA", params: "PSS"},
	"Crypto.Signature.PKCS1_PSS.new":   {rule: "QR201", alg: "RSA", params: "PSS"},
	"Crypto.Signature.DSS.new":         {rule: "QR201", alg: "ECDSA", params: "DSS"},
	"Crypto.Signature.eddsa.new":       {rule: "QR201", alg: "Ed25519"},
	"Crypto.Protocol.DH.key_agreement": {rule: "QR101", alg: "ECDH"},

	"ecdsa.SigningKey.generate":      {rule: "QR201", alg: "ECDSA", pfn: "ecdsacurve"},
	"ecdsa.SigningKey.from_string":   {rule: "QR201", alg: "ECDSA", pfn: "ecdsacurve"},
	"ecdsa.SigningKey.from_pem":      {rule: "QR201", alg: "ECDSA"},
	"ecdsa.SigningKey.from_der":      {rule: "QR201", alg: "ECDSA"},
	"ecdsa.VerifyingKey.from_string": {rule: "QR201", alg: "ECDSA", pfn: "ecdsacurve"},
	"ecdsa.VerifyingKey.from_pem":    {rule: "QR201", alg: "ECDSA"},
	"ecdsa.ECDH":                     {rule: "QR101", alg: "ECDH"},

	"rsa.newkeys": {rule: "QR110", alg: "RSA", pfn: "bits0"},
	"rsa.sign":    {rule: "QR201", alg: "RSA"},
	"rsa.verify":  {rule: "QR201", alg: "RSA"},
	"rsa.encrypt": {rule: "QR100", alg: "RSA"},
	"rsa.decrypt": {rule: "QR100", alg: "RSA"},

	"coincurve.PrivateKey":                 {rule: "QR204", alg: "secp256k1"},
	"coincurve.PublicKey":                  {rule: "QR204", alg: "secp256k1"},
	"secp256k1.PrivateKey":                 {rule: "QR204", alg: "secp256k1"},
	"eth_keys.keys.PrivateKey":             {rule: "QR204", alg: "secp256k1"},
	"eth_account.Account.create":           {rule: "QR204", alg: "secp256k1"},
	"eth_account.Account.sign_message":     {rule: "QR204", alg: "secp256k1"},
	"eth_account.Account.sign_transaction": {rule: "QR204", alg: "secp256k1"},
	"eth_account.Account.from_key":         {rule: "QR204", alg: "secp256k1"},

	"oqs.KeyEncapsulation": {rule: "QR600", alg: "ML-KEM", pfn: "oqs"},
	"oqs.Signature":        {rule: "QR601", alg: "ML-DSA", pfn: "oqs"},
}

// prefixes: qualified-name prefix -> spec (for class families and modules).
var prefixes = []struct {
	prefix string
	s      spec
}{
	{cry + "x25519.", spec{rule: "QR101", alg: "X25519"}},
	{cry + "x448.", spec{rule: "QR101", alg: "X448"}},
	{cry + "ed25519.", spec{rule: "QR201", alg: "Ed25519"}},
	{cry + "ed448.", spec{rule: "QR201", alg: "Ed448"}},
	{cry + "mlkem", spec{rule: "QR600", alg: "ML-KEM"}},
	{cry + "mldsa", spec{rule: "QR601", alg: "ML-DSA"}},
	{"paramiko.RSAKey", spec{rule: "QR202", alg: "SSH-key", params: "RSA"}},
	{"paramiko.rsakey.RSAKey", spec{rule: "QR202", alg: "SSH-key", params: "RSA"}},
	{"paramiko.ECDSAKey", spec{rule: "QR202", alg: "SSH-key", params: "ECDSA"}},
	{"paramiko.ecdsakey.ECDSAKey", spec{rule: "QR202", alg: "SSH-key", params: "ECDSA"}},
	{"paramiko.Ed25519Key", spec{rule: "QR202", alg: "SSH-key", params: "Ed25519"}},
	{"paramiko.ed25519key.Ed25519Key", spec{rule: "QR202", alg: "SSH-key", params: "Ed25519"}},
	{"paramiko.DSSKey", spec{rule: "QR202", alg: "SSH-key", params: "DSA"}},
	{"paramiko.dsskey.DSSKey", spec{rule: "QR202", alg: "SSH-key", params: "DSA"}},
	{"nacl.bindings.crypto_box", spec{rule: "QR101", alg: "X25519", params: "libsodium crypto_box"}},
	{"nacl.bindings.crypto_kx", spec{rule: "QR101", alg: "X25519", params: "libsodium crypto_kx"}},
	{"nacl.bindings.crypto_scalarmult", spec{rule: "QR101", alg: "X25519"}},
	{"nacl.bindings.crypto_sign", spec{rule: "QR201", alg: "Ed25519"}},
	{"pqcrypto.kem.", spec{rule: "QR600", alg: "ML-KEM", pfn: "pqcrypto"}},
	{"pqcrypto.sign.", spec{rule: "QR601", alg: "ML-DSA", pfn: "pqcrypto"}},
}

var curveByClass = map[string]string{
	"SECP256R1": "P-256", "SECP384R1": "P-384", "SECP521R1": "P-521", "SECP224R1": "P-224",
	"SECP256K1": "secp256k1", "SECP192R1": "P-192", "BrainpoolP256R1": "brainpoolP256r1",
	"NIST256p": "P-256", "NIST384p": "P-384", "NIST521p": "P-521", "SECP256k1": "secp256k1",
	"Ed25519": "Ed25519", "Ed448": "Ed448",
}
