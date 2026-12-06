package algid

import (
	"slices"
	"strings"
	"testing"

	"github.com/Jaisev-Sachdev/qready/internal/model"
)

// got lists the hits in src as "namespace value evidence", in file order.
func got(lang, src string) []string {
	var out []string
	for _, h := range Inspect(lang, []byte(src)) {
		out = append(out, h.ns+" "+h.value+" "+h.Evidence)
	}
	return out
}

func check(t *testing.T, name, lang, src string, want ...string) {
	t.Helper()
	if g := got(lang, src); !slices.Equal(g, want) {
		t.Errorf("%s:\n got  %q\n want %q", name, g, want)
	}
}

func TestSSHKexNames(t *testing.T) {
	check(t, "paramiko kex class", "python", `
class KexGroup14(KexGroup1):
    name = "diffie-hellman-group14-sha256"
    P = 0xFFFFFFFF
`, "ssh-kex diffie-hellman-group14-sha256 literal")

	check(t, "preference tuple", "python", `
_preferred_kex = (
    "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256",
    "diffie-hellman-group16-sha512",
)
`, "ssh-kex curve25519-sha256@libssh.org literal", "ssh-kex ecdh-sha2-nistp256 literal", "ssh-kex diffie-hellman-group16-sha512 literal")

	check(t, "comma list in one string", "go", `package p
var kex = "sntrup761x25519-sha512@openssh.com,curve25519-sha256,diffie-hellman-group-exchange-sha256"
`, "ssh-kex sntrup761x25519-sha512@openssh.com literal", "ssh-kex curve25519-sha256 literal", "ssh-kex diffie-hellman-group-exchange-sha256 literal")

	check(t, "hybrid ML-KEM", "go", `package p
var cfg = ssh.Config{KeyExchanges: []string{"mlkem768x25519-sha256"}}
`, "ssh-kex mlkem768x25519-sha256 literal")

	// prose and unknown names are not identifiers
	check(t, "docstring and comment", "python", `
def kex():
    """Implements diffie-hellman-group14-sha256 by hand."""
    # name = "diffie-hellman-group14-sha256"
    return "ssh-rsa"
`)
	check(t, "a list with an unknown name", "go", `package p
var s = "diffie-hellman-group14-sha256 is fine"
`)
}

func TestJOSE(t *testing.T) {
	check(t, "registry constant", "java", `
public interface Algorithm {
    String RS256 = "RS256";
    public static final String ES384 = "ES384";
}
`, "jose RS256 registry", "jose ES384 registry")

	check(t, "go-jose typed literals", "go", `package p
func f() {
	alg := jose.SignatureAlgorithm("ES384")
	allowed := []jose.SignatureAlgorithm{"RS256", "PS256"}
	_, _ = alg, allowed
}
`, "jose ES384 typed", "jose RS256 typed", "jose PS256 typed")

	check(t, "nimbus typed", "java", `
JWSAlgorithm alg = new JWSAlgorithm("PS512");
JWEAlgorithm kek = JWEAlgorithm.parse("RSA-OAEP-256");
`, "jose PS512 typed", "jose RSA-OAEP-256 typed")

	check(t, "alg key", "javascript", `
const header = { alg: "RS256", typ: "JWT" };
jwt.sign(payload, key, { algorithm: "ES256" });
`, "jose RS256 key", "jose ES256 key")

	check(t, "list of algorithms", "python", `
SUPPORTED = ["RS256", "ES256"]
`, "jose RS256 list", "jose ES256 list")

	check(t, "neighbouring lines", "typescript", `
const a = "PS256";
const b = "ES512";
`, "jose PS256 list", "jose ES512 list")

	check(t, "a file that uses JOSE", "python", `
import jwt

def pick():
    return "ES256"
`, "jose ES256 import")

	check(t, "key management", "go", `package p
var enc = map[string]string{"alg": "ECDH-ES+A256KW"}
`, "jose ECDH-ES+A256KW key")

	check(t, "post-quantum", "java", `
public static final JWSAlgorithm ML_DSA_65 = new JWSAlgorithm("ML-DSA-65");
`, "jose ML-DSA-65 registry")

	// HMAC and symmetric algorithms are known names but not reported.
	check(t, "HS256 and A256GCM", "python", `
token = jwt.encode(p, k, algorithm="HS256")
enc = {"alg": "dir", "enc": "A256GCM"}
`)
	// A bare name with nothing around it that says JOSE.
	check(t, "bare RS256", "python", `
x = "RS256"
`)
	// "none" and "dir" are configuration words, not a second algorithm.
	check(t, "none and dir are no neighbours", "python", `
key_type = "ES256"
compression = "none"
output = "dir"
`)
	check(t, "prose", "python", `
def f():
    """Signs with RS256 and ES256."""
    # alg = "RS256"
    print("use RS256 here")
`)
}

func TestJOSECurveNames(t *testing.T) {
	// Ed25519 is a JWK curve (crv) as well as a JOSE algorithm.
	check(t, "crv comparison in a JOSE file", "go", `package p
import "github.com/go-jose/go-jose/v4"
func f(raw rawJSONWebKey) bool { return raw.Crv == "Ed25519" }
`)
	check(t, "curve table", "go", `package p
var curveNames = map[Curve]string{
	Ed25519: "Ed25519",
	Ed448:   "Ed448",
}
`)
	check(t, "algorithm", "java", `
jwk.setAlgorithm("Ed25519");
`, "jose Ed25519 key")
	// AlgEd25519 counts through its alg word, not as a constant's name.
	check(t, "alg-named constant", "go", `package p
var names = map[COSEAlgorithmIdentifier]string{
	AlgEd25519: "Ed25519",
}
`, "jose Ed25519 key")
	// A constant's name, a list or a JOSE file is not enough for a curve
	// name.
	check(t, "key type constant", "python", `
import jwt
KEY_TYPE_ED25519 = "Ed25519"
ED448 = "Ed448"
`)
	check(t, "list of curves", "python", `
supported_curves = "Ed25519,Ed448"
other = "Ed25519, Ed448"
`)
	check(t, "a curve in a list of algorithms", "typescript", `
const accepted = "RS256,Ed25519";
const header = { alg: "EdDSA,Ed448" };
`, "jose RS256 list", "jose EdDSA key", "jose Ed448 key")
	check(t, "a curve as the neighbour", "python", `
first = "Ed25519"
second = "ES256"
`)
}

func TestGoOIDCConstants(t *testing.T) {
	check(t, "go-oidc", "go", `package p
import "github.com/coreos/go-oidc/v3/oidc"
var cfg = &oidc.Config{SupportedSigningAlgs: []string{oidc.RS256, oidc.ES256, oidc.HS256}}
`, "jose RS256 constant", "jose ES256 constant")

	check(t, "renamed import", "go", `package p
import gooidc "github.com/coreos/go-oidc"
var algs = []string{gooidc.PS256}
`, "jose PS256 constant")

	check(t, "no go-oidc import", "go", `package p
var algs = []string{oidc.RS256}
`)
}

func TestCOSE(t *testing.T) {
	check(t, "registry", "go", `package webauthncose
const (
	AlgES256 COSEAlgorithmIdentifier = -7
	AlgRS256 COSEAlgorithmIdentifier = -257
	AlgMLDSA44 COSEAlgorithmIdentifier = -48
)
`, "cose -7 registry", "cose -257 registry", "cose -48 registry")

	check(t, "python enum", "python", `
class COSEAlgorithmIdentifier(int, Enum):
    ECDSA_SHA_256 = -7
    EDDSA = -8
    RSASSA_PKCS1_v1_5_SHA_1 = -65535
`, "cose -7 registry", "cose -8 registry", "cose -65535 registry")

	check(t, "WebAuthn pubKeyCredParams", "javascript", `
const pubKeyCredParams = [
  { type: "public-key", alg: -7 },
  { type: "public-key", alg: -257 },
];
`, "cose -7 key", "cose -257 key")

	check(t, "factory call", "java", `
COSEAlgorithmIdentifier id = COSEAlgorithmIdentifier.create(-8);
`, "cose -8 typed")

	check(t, "library constants", "python", `
from webauthn.helpers.cose import COSEAlgorithmIdentifier
algs = [COSEAlgorithmIdentifier.ECDSA_SHA_256, COSEAlgorithmIdentifier.RSASSA_PSS_SHA_256]
`, "cose -7 constant", "cose -37 constant")

	check(t, "go-webauthn constants", "go", `package p
var params = []CredentialParameter{{Algorithm: webauthncose.AlgES256}, {Algorithm: webauthncose.AlgEd25519}}
`, "cose -7 constant", "cose -19 constant")

	// Numbers that are not COSE algorithms.
	check(t, "arithmetic and indexes", "go", `package p
func f(y int, a []int) int {
	x := y -7
	z := a[len(a)-8]
	offset := -7
	return x - 257 + z + offset
}
`)
	check(t, "decimal", "javascript", `const alg = -7.5;`)
	check(t, "unknown id", "javascript", `const alg = -3;`)

	// Curve constants share names with algorithms.
	check(t, "COSE curves", "python", `
if key.crv != COSECRV.ED25519:
    pass
`)
	check(t, "go-webauthn curve", "go", `package p
var k = OKPPublicKeyData{Curve: webauthncose.Ed25519}
`)
}

func TestXMLSecurityURIs(t *testing.T) {
	check(t, "constants class", "java", `
public static final String RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
public static final String RSA_OAEP = "http://www.w3.org/2009/xmlenc11#rsa-oaep";
public static final String RSA_1_5 = "http://www.w3.org/2001/04/xmlenc#rsa-1_5";
`, "xmldsig http://www.w3.org/2001/04/xmldsig-more#rsa-sha256 literal",
		"xmlenc http://www.w3.org/2009/xmlenc11#rsa-oaep literal",
		"xmlenc http://www.w3.org/2001/04/xmlenc#rsa-1_5 literal")

	check(t, "Algorithm attribute in a template", "python", `
TPL = '<ds:SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha1"/>'
`, "xmldsig http://www.w3.org/2000/09/xmldsig#rsa-sha1 attribute")

	check(t, "library constants", "java", `
XMLCipher cipher = XMLCipher.getInstance(XMLCipher.RSA_OAEP);
XMLCipher legacy = XMLCipher.getInstance(XMLCipher.RSA_v1dot5);
String m = XMLSignature.ALGO_ID_SIGNATURE_RSA_SHA256;
`, "xmlenc http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p constant",
		"xmlenc http://www.w3.org/2001/04/xmlenc#rsa-1_5 constant",
		"xmldsig http://www.w3.org/2001/04/xmldsig-more#rsa-sha256 constant")

	check(t, "xmlsec", "python", `
ctx.sign_method = xmlsec.Transform.RSA_SHA1
`, "xmldsig http://www.w3.org/2000/09/xmldsig#rsa-sha1 constant")

	check(t, "goxmldsig", "go", `package p
var ctx = &dsig.SigningContext{Method: dsig.RSASHA256SignatureMethod}
`, "xmldsig http://www.w3.org/2001/04/xmldsig-more#rsa-sha256 constant")

	// Digests, MACs, symmetric ciphers and transforms are not reported.
	check(t, "not public-key", "java", `
String a = "http://www.w3.org/2000/09/xmldsig#hmac-sha1";
String b = "http://www.w3.org/2001/04/xmlenc#sha256";
String c = "http://www.w3.org/2001/04/xmlenc#aes128-cbc";
String d = "http://www.w3.org/2001/10/xml-exc-c14n#";
`)
}

func TestXMLFiles(t *testing.T) {
	check(t, "signed document", "xml", `<?xml version="1.0"?>
<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
  <!-- <ds:SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#dsa-sha1"/> -->
  <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
  <xenc:EncryptionMethod Algorithm='http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p'/>
  <md:Method>http://www.w3.org/2001/04/xmlenc#rsa-1_5</md:Method>
</ds:Signature>
`, "xmldsig http://www.w3.org/2001/04/xmldsig-more#rsa-sha256 attribute",
		"xmlenc http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p attribute",
		"xmlenc http://www.w3.org/2001/04/xmlenc#rsa-1_5 literal")

	check(t, "no security namespace", "xml", `<project><name>demo</name></project>`)
}

func TestJCANames(t *testing.T) {
	check(t, "standard names", "java", `
public static final String RS256 = "SHA256withRSA";
public static final String PS256 = "SHA256withRSAandMGF1";
private static final String WRAP = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
String pq = "ML-DSA-65";
`, "jca SHA256withRSA literal", "jca SHA256withRSAandMGF1 literal", "jca RSA/ECB/OAEPWithSHA-256AndMGF1Padding literal", "jca ML-DSA-65 literal")

	// JCA names are a Java convention: elsewhere they are just strings.
	check(t, "python", "python", `alg = "SHA256withRSA"`)
	check(t, "symmetric", "java", `String c = "AES/GCM/NoPadding";`)

	hs := Inspect("java", []byte(`String a = "SHA256WithECDSA";`))
	if len(hs) != 1 || hs[0].params != "SHA256withECDSA" || hs[0].alg != "ECDSA" {
		t.Errorf("JCA spelling: %+v", hs)
	}
}

func TestStripping(t *testing.T) {
	// A Go raw string that contains // is a string, not a comment.
	check(t, "go raw string", "go", "package p\nvar doc = `see http://example.com // here`\nconst RS256 = \"RS256\"\n",
		"jose RS256 registry")
	check(t, "go comment", "go", "package p\n// const RS256 = \"RS256\"\n/* AlgES256 COSEAlgorithmIdentifier = -7 */\n")
	check(t, "java block comment", "java", "/*\n String RS256 = \"RS256\";\n*/\nclass A {}\n")
	// Template literals are strings too.
	check(t, "template literal", "javascript", "const header = { alg: `ES256` };\n", "jose ES256 key")
	check(t, "unsupported language", "ruby", `ALG = "RS256"`)
	// A C/C++ branch that is never compiled holds no identifiers.
	check(t, "c #if 0", "c", `#include <libssh/libssh.h>
#if 0
static const char *old_kex = "diffie-hellman-group1-sha1";
#endif
static const char *kex = "curve25519-sha256";
`, "ssh-kex curve25519-sha256 literal")
	hs := Inspect("c", []byte("#if 0\nconst char *k = \"diffie-hellman-group1-sha1\";\n#endif\n"))
	if len(hs) != 0 {
		t.Errorf("#if 0 string reported: %+v", hs)
	}
}

func TestSupports(t *testing.T) {
	for _, l := range []string{"go", "python", "java", "c", "cpp", "javascript", "typescript", "xml"} {
		if !Supports(l) {
			t.Errorf("Supports(%q) = false", l)
		}
	}
	if Supports("ruby") || Supports("") {
		t.Error("Supports accepts an unsupported language")
	}
}

func TestHitsCarryRoleAndConfidence(t *testing.T) {
	hs := Inspect("javascript", []byte(`const p = [{ type: "public-key", alg: -7 }];`))
	if len(hs) != 1 {
		t.Fatalf("hits: %+v", hs)
	}
	h := hs[0]
	if h.alg != "ECDSA" || h.params != "ES256" || h.role != model.RoleSIG || h.Confidence != model.ConfMedium || h.pq {
		t.Errorf("hit: %+v", h)
	}
	if !strings.HasPrefix(string([]byte(`const p = [{ type: "public-key", alg: -7 }];`)[h.Off:]), "-7") {
		t.Errorf("offset %d does not point at the identifier", h.Off)
	}
}
