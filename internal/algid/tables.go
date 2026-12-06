package algid

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/Jaisev-Sachdev/qready/internal/model"
)

// Namespaces: the registry an identifier belongs to.
const (
	NSSSH     = "ssh-kex" // SSH key-exchange method names (RFC 4253, 8731, 9142, OpenSSH)
	NSJOSE    = "jose"    // JOSE "alg" values (RFC 7518, 8037, 9864, 9964)
	NSCOSE    = "cose"    // COSE algorithm integers (RFC 9053, 9864, 9964), as WebAuthn uses them
	NSXMLDSig = "xmldsig" // XML Signature SignatureMethod URIs (W3C, RFC 6931, 9231)
	NSXMLEnc  = "xmlenc"  // XML Encryption key transport and agreement URIs
	NSJCA     = "jca"     // Java Cryptography Architecture standard names
)

// entry is one known identifier.
type entry struct {
	ns     string
	value  string // as registered: "RS256", "-7", a URI
	name   string // registry name: "ES256" for COSE -7, the fragment of a URI
	alg    string // algorithm family, a name in rules/algorithms.yaml
	params string // parameter set; also what keeps assets apart in the CBOM
	role   model.Role
	pq     bool
}

// ---- SSH key exchange ----

var (
	sshDH   = regexp.MustCompile(`^diffie-hellman-group(?:\d+|-exchange)-sha\d+(?:@[a-z0-9.-]+)?$`)
	sshECDH = regexp.MustCompile(`^ecdh-sha2-(?:nistp\d+|[0-9.]+)$`)
	// sshToken is the shape of any SSH algorithm name, so a name list
	// ("curve25519-sha256,ext-info-c") is recognised as one.
	sshToken = regexp.MustCompile(`^[a-z0-9][a-z0-9@._+-]*$`)
)

func sshEntry(v string) (entry, bool) {
	e := entry{ns: NSSSH, value: v, name: v, params: v, role: model.RoleKEX}
	switch {
	case sshDH.MatchString(v):
		e.alg = "DH"
	case sshECDH.MatchString(v):
		e.alg = "ECDH"
	case v == "curve25519-sha256" || v == "curve25519-sha256@libssh.org":
		e.alg = "X25519"
	case v == "curve448-sha512":
		e.alg = "X448"
	case v == "rsa1024-sha1" || v == "rsa2048-sha256": // RFC 4432 RSA key exchange
		e.alg, e.role = "RSA", model.RoleENC
	case v == "mlkem768x25519-sha256" || v == "mlkem768nistp256-sha256" || v == "mlkem1024nistp384-sha384":
		// hybrids: the method is the algorithm, so the CBOM does not count
		// a hybrid as pure ML-KEM
		e.alg, e.params, e.pq = v, "", true
	case v == "sntrup761x25519-sha512" || v == "sntrup761x25519-sha512@openssh.com":
		e.alg, e.params, e.pq = "sntrup761x25519-sha512", "", true
	default:
		return entry{}, false
	}
	return e, true
}

// ---- JOSE ----

// joseKnown lists JOSE alg values that name no public-key algorithm
// (HMAC, symmetric key wrapping, "none"). They count as JOSE when deciding
// whether a list is a list of algorithms, but are never reported.
var joseKnown = map[string]bool{
	"HS256": true, "HS384": true, "HS512": true, "none": true, "dir": true,
	"A128KW": true, "A192KW": true, "A256KW": true,
	"A128GCMKW": true, "A192GCMKW": true, "A256GCMKW": true,
	"PBES2-HS256+A128KW": true, "PBES2-HS384+A192KW": true, "PBES2-HS512+A256KW": true,
	"A128GCM": true, "A192GCM": true, "A256GCM": true,
	"A128CBC-HS256": true, "A192CBC-HS384": true, "A256CBC-HS512": true,
}

var joseTable = func() map[string]entry {
	m := map[string]entry{}
	add := func(v, alg, params string, role model.Role, pq bool) {
		m[v] = entry{ns: NSJOSE, value: v, name: v, alg: alg, params: params, role: role, pq: pq}
	}
	for _, n := range []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512"} {
		add(n, "RSA", n, model.RoleSIG, false)
	}
	for _, n := range []string{"ES256", "ES384", "ES512"} {
		add(n, "ECDSA", n, model.RoleSIG, false)
	}
	add("ES256K", "secp256k1", "ES256K", model.RoleSIG, false)
	add("EdDSA", "Ed25519", "EdDSA", model.RoleSIG, false)
	add("Ed25519", "Ed25519", "Ed25519", model.RoleSIG, false) // RFC 9864
	add("Ed448", "Ed448", "Ed448", model.RoleSIG, false)
	for _, n := range []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} { // RFC 9964
		add(n, "ML-DSA", n, model.RoleSIG, true)
	}
	for _, n := range []string{"RSA1_5", "RSA-OAEP", "RSA-OAEP-256", "RSA-OAEP-384", "RSA-OAEP-512"} {
		add(n, "RSA", n, model.RoleENC, false)
	}
	for _, n := range []string{"ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A192KW", "ECDH-ES+A256KW"} {
		add(n, "ECDH", n, model.RoleKEX, false)
	}
	return m
}()

// ---- COSE ----

// coseEntry is a COSE algorithm and the names libraries give it, upper
// case without separators: webauthn4j and Yubico use ES256, go-webauthn
// AlgES256, py_webauthn ECDSA_SHA_256.
type coseEntry struct {
	entry
	aliases []string
}

var coseTable = func() map[int]coseEntry {
	m := map[int]coseEntry{}
	add := func(id int, name, alg string, pq bool, aliases ...string) {
		m[id] = coseEntry{
			entry:   entry{ns: NSCOSE, value: strconv.Itoa(id), name: name, alg: alg, params: name, role: model.RoleSIG, pq: pq},
			aliases: append([]string{norm(name)}, aliases...),
		}
	}
	add(-7, "ES256", "ECDSA", false, "ECDSASHA256", "ECDSAWSHA256")
	add(-35, "ES384", "ECDSA", false, "ECDSASHA384", "ECDSAWSHA384")
	add(-36, "ES512", "ECDSA", false, "ECDSASHA512", "ECDSAWSHA512")
	add(-9, "ESP256", "ECDSA", false) // RFC 9864 fully specified
	add(-51, "ESP384", "ECDSA", false)
	add(-52, "ESP512", "ECDSA", false)
	add(-265, "ESB256", "ECDSA", false)
	add(-266, "ESB320", "ECDSA", false)
	add(-267, "ESB384", "ECDSA", false)
	add(-268, "ESB512", "ECDSA", false)
	add(-47, "ES256K", "secp256k1", false)
	add(-8, "EdDSA", "Ed25519", false)
	add(-19, "Ed25519", "Ed25519", false)
	add(-53, "Ed448", "Ed448", false)
	add(-257, "RS256", "RSA", false, "RSASSAPKCS1V15SHA256", "RSASHA256")
	add(-258, "RS384", "RSA", false, "RSASSAPKCS1V15SHA384", "RSASHA384")
	add(-259, "RS512", "RSA", false, "RSASSAPKCS1V15SHA512", "RSASHA512")
	add(-65535, "RS1", "RSA", false, "RSASSAPKCS1V15SHA1", "RSASHA1")
	add(-37, "PS256", "RSA", false, "RSASSAPSSSHA256", "RSAPSSSHA256")
	add(-38, "PS384", "RSA", false, "RSASSAPSSSHA384", "RSAPSSSHA384")
	add(-39, "PS512", "RSA", false, "RSASSAPSSSHA512", "RSAPSSSHA512")
	add(-48, "ML-DSA-44", "ML-DSA", true) // RFC 9964
	add(-49, "ML-DSA-65", "ML-DSA", true)
	add(-50, "ML-DSA-87", "ML-DSA", true)
	return m
}()

// coseAlias maps every alias to its COSE algorithm.
var coseAlias = func() map[string]int {
	m := map[string]int{}
	for id, c := range coseTable {
		for _, a := range c.aliases {
			m[a] = id
		}
	}
	return m
}()

// cosePrefixes are stripped from a constant or registry name before it is
// compared with the aliases: AlgES256 (go-webauthn), AlgorithmES256
// (go-cose), COSE_ES256 (libfido2), kCOSEAlgorithmES256.
var cosePrefixes = []string{"KCOSEALGORITHM", "COSEALGORITHMIDENTIFIER", "COSEALGORITHM", "COSEALG", "KCOSEALG", "ALGORITHM", "KALG", "ALG", "COSE"}

// coseCurveNames are COSE algorithm aliases that also name a COSE curve.
// As a bare constant (webauthncose.Ed25519) they are the curve.
var coseCurveNames = map[string]bool{"ED25519": true, "ED448": true}

// coseByName finds the COSE algorithm a constant or registry name stands
// for. The name, once a known prefix is removed, must be an alias exactly.
func coseByName(name string) (coseEntry, bool) {
	n := norm(name)
	if id, ok := coseAlias[n]; ok {
		return coseTable[id], true
	}
	for _, p := range cosePrefixes {
		if rest, ok := strings.CutPrefix(n, p); ok && rest != "" {
			if id, ok := coseAlias[rest]; ok {
				return coseTable[id], true
			}
		}
	}
	return coseEntry{}, false
}

// ---- XML Signature and XML Encryption ----

var xmlBases = []struct {
	prefix string
	enc    bool // an XML Encryption namespace
}{
	{"http://www.w3.org/2000/09/xmldsig#", false},
	{"http://www.w3.org/2001/04/xmldsig-more#", false},
	{"http://www.w3.org/2007/05/xmldsig-more#", false},
	{"http://www.w3.org/2009/xmldsig11#", false},
	{"http://www.w3.org/2021/04/xmldsig-more#", false},
	{"http://www.w3.org/2001/04/xmlenc#", true},
	{"http://www.w3.org/2009/xmlenc11#", true},
}

var (
	xmlRSASig   = regexp.MustCompile(`^rsa-(?:sha1|sha224|sha256|sha384|sha512|md5|ripemd160|whirlpool|sha3-(?:224|256|384|512))$`)
	xmlRSAPSS   = regexp.MustCompile(`^(?:(?:sha1|sha224|sha256|sha384|sha512|md2|md5|ripemd128|ripemd160|whirlpool|sha3-(?:224|256|384|512))-rsa-MGF1|rsa-pss)$`)
	xmlECDSASig = regexp.MustCompile(`^ecdsa-(?:sha1|sha224|sha256|sha384|sha512|ripemd160|whirlpool|sha3-(?:224|256|384|512))$`)
	xmlDSASig   = regexp.MustCompile(`^dsa-sha(?:1|256)$`)
	// xmlURI finds a URI under one of the XML security namespaces.
	xmlURI = regexp.MustCompile(`http://www\.w3\.org/(?:2000/09/xmldsig|2001/04/xmldsig-more|2007/05/xmldsig-more|2009/xmldsig11|2021/04/xmldsig-more|2001/04/xmlenc|2009/xmlenc11)#[A-Za-z0-9_.-]+`)
)

// xmlEntry classifies an XML Signature or Encryption algorithm URI. HMAC,
// digest, symmetric and transform URIs return false.
func xmlEntry(uri string) (entry, bool) {
	frag, enc, ok := "", false, false
	for _, b := range xmlBases {
		if f, found := strings.CutPrefix(uri, b.prefix); found {
			frag, enc, ok = f, b.enc, true
			break
		}
	}
	if !ok {
		return entry{}, false
	}
	e := entry{ns: NSXMLDSig, value: uri, name: frag, params: frag, role: model.RoleSIG}
	switch {
	case !enc && xmlRSASig.MatchString(frag), !enc && xmlRSAPSS.MatchString(frag):
		e.alg = "RSA"
	case !enc && xmlECDSASig.MatchString(frag):
		e.alg = "ECDSA"
	case !enc && xmlDSASig.MatchString(frag):
		e.alg = "DSA"
	case !enc && frag == "eddsa-ed25519":
		e.alg = "Ed25519"
	case !enc && frag == "eddsa-ed448":
		e.alg = "Ed448"
	case enc && (frag == "rsa-1_5" || frag == "rsa-oaep-mgf1p" || frag == "rsa-oaep"):
		e.ns, e.alg, e.role = NSXMLEnc, "RSA", model.RoleENC
	case enc && (frag == "dh" || frag == "dh-es"):
		e.ns, e.alg, e.role = NSXMLEnc, "DH", model.RoleKEX
	case enc && frag == "ECDH-ES":
		e.ns, e.alg, e.role = NSXMLEnc, "ECDH", model.RoleKEX
	case strings.HasPrefix(uri, "http://www.w3.org/2021/04/xmldsig-more#") && (frag == "x25519" || frag == "x448"):
		// RFC 9231 key agreement URIs live in the xmldsig-more namespace.
		e.ns, e.role = NSXMLEnc, model.RoleKEX
		e.alg = strings.ToUpper(frag[:1]) + frag[1:]
	default:
		return entry{}, false
	}
	return e, true
}

// xmlConstURI maps the field of a library constant (Apache Santuario's
// XMLCipher and XMLSignature, javax.xml.crypto's SignatureMethod, OpenSAML's
// SignatureConstants and EncryptionConstants, python-xmlsec, signxml,
// goxmldsig) to the URI it holds. Fields are normalised: upper case, no
// underscores, with ALGO_ID_SIGNATURE_ (and similar) prefixes and a
// SignatureMethod suffix removed.
var xmlConstURI = map[string]string{
	"RSASHA1":        "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
	"RSASHA224":      "http://www.w3.org/2001/04/xmldsig-more#rsa-sha224",
	"RSASHA256":      "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
	"RSASHA384":      "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384",
	"RSASHA512":      "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",
	"RSARIPEMD160":   "http://www.w3.org/2001/04/xmldsig-more#rsa-ripemd160",
	"RSAMD5":         "http://www.w3.org/2001/04/xmldsig-more#rsa-md5",
	"DSASHA1":        "http://www.w3.org/2000/09/xmldsig#dsa-sha1",
	"DSASHA256":      "http://www.w3.org/2009/xmldsig11#dsa-sha256",
	"ECDSASHA1":      "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha1",
	"ECDSASHA224":    "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha224",
	"ECDSASHA256":    "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
	"ECDSASHA384":    "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384",
	"ECDSASHA512":    "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512",
	"ECDSARIPEMD160": "http://www.w3.org/2007/05/xmldsig-more#ecdsa-ripemd160",
	"SHA1RSAMGF1":    "http://www.w3.org/2007/05/xmldsig-more#sha1-rsa-MGF1",
	"SHA224RSAMGF1":  "http://www.w3.org/2007/05/xmldsig-more#sha224-rsa-MGF1",
	"SHA256RSAMGF1":  "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1",
	"SHA384RSAMGF1":  "http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1",
	"SHA512RSAMGF1":  "http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1",
	"RSAPSS":         "http://www.w3.org/2007/05/xmldsig-more#rsa-pss",
	"EDDSAED25519":   "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519",
	"ED25519":        "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519",
	"EDDSAED448":     "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed448",
	"ED448":          "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed448",
	"RSAOAEP":        "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p",
	"RSAOAEPMGF1P":   "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p",
	"RSAOAEP11":      "http://www.w3.org/2009/xmlenc11#rsa-oaep",
	"RSAV1DOT5":      "http://www.w3.org/2001/04/xmlenc#rsa-1_5",
	"RSA15":          "http://www.w3.org/2001/04/xmlenc#rsa-1_5",
	"RSAPKCS1":       "http://www.w3.org/2001/04/xmlenc#rsa-1_5",
	"DH":             "http://www.w3.org/2001/04/xmlenc#dh",
	"DHES":           "http://www.w3.org/2009/xmlenc11#dh-es",
	"ECDHES":         "http://www.w3.org/2009/xmlenc11#ECDH-ES",
}

// xmlConstEntry classifies Qualifier.FIELD for the XML security constant
// classes. Bare RSA and DSA fields only count under Santuario's
// ALGO_ID_SIGNATURE_ prefix, where they mean rsa-sha1 and dsa-sha1.
func xmlConstEntry(field string) (entry, bool) {
	f := strings.ToUpper(field)
	sig := false
	for _, p := range []string{"ALGO_ID_SIGNATURE_", "ALGO_ID_KEYTRANSPORT_", "ALGO_ID_KEYAGREEMENT_"} {
		if rest, ok := strings.CutPrefix(f, p); ok {
			f, sig = rest, p == "ALGO_ID_SIGNATURE_"
			break
		}
	}
	f = strings.TrimPrefix(f, "NOT_RECOMMENDED_")
	f = strings.ReplaceAll(f, "_", "")
	f = strings.TrimPrefix(f, "TRANSFORM")
	f = strings.TrimSuffix(f, "SIGNATUREMETHOD")
	if sig && (f == "RSA" || f == "DSA") {
		f += "SHA1"
	}
	uri, ok := xmlConstURI[f]
	if !ok {
		return entry{}, false
	}
	return xmlEntry(uri)
}

// ---- JCA standard names (Java only) ----

var (
	jcaSig    = regexp.MustCompile(`(?i)^(?:NONE|MD2|MD5|SHA-?1|SHA-?224|SHA-?256|SHA-?384|SHA-?512(?:/224|/256)?|SHA3-(?:224|256|384|512)|RIPEMD160)with(RSA(?:/PSS|andMGF1|/ISO9796-2)?|ECDSA|PLAIN-ECDSA|CVC-ECDSA|ECDDSA|ECNR|DSA|DDSA)$`)
	jcaCipher = regexp.MustCompile(`(?i)^RSA/[A-Z0-9]+/[A-Z0-9-]+$`)
	jcaPQ     = regexp.MustCompile(`^(?:ML-DSA(?:-44|-65|-87)?|HASH-ML-DSA(?:-44|-65|-87)?(?:-WITH-SHA512)?|ML-KEM(?:-512|-768|-1024)?|SLH-DSA(?:-(?:SHA2|SHAKE)-(?:128|192|256)[SF])?)$`)
)

func jcaEntry(v string) (entry, bool) {
	e := entry{ns: NSJCA, value: v, name: v, params: v, role: model.RoleSIG}
	switch {
	case jcaSig.MatchString(v):
		// one spelling per algorithm, so SHA256WithECDSA and
		// SHA256withECDSA are one CBOM asset
		w := strings.Index(strings.ToLower(v), "with")
		e.params = strings.ToUpper(v[:w]) + "with" + strings.Replace(strings.ToUpper(v[w+4:]), "ANDMGF1", "andMGF1", 1)
		switch k := strings.ToUpper(jcaSig.FindStringSubmatch(v)[1]); {
		case strings.HasPrefix(k, "RSA"):
			e.alg = "RSA"
		case strings.Contains(k, "EC"):
			e.alg = "ECDSA"
		default:
			e.alg = "DSA"
		}
	case strings.EqualFold(v, "RSASSA-PSS"):
		e.alg = "RSA"
	case jcaCipher.MatchString(v):
		e.alg, e.role = "RSA", model.RoleENC
	case jcaPQ.MatchString(v):
		e.pq = true
		switch {
		case strings.Contains(v, "ML-KEM"):
			e.alg, e.role = "ML-KEM", model.RoleKEX
		case strings.HasPrefix(v, "SLH-DSA"):
			e.alg = "SLH-DSA"
		default:
			e.alg = "ML-DSA"
		}
		if e.params == e.alg {
			e.params = ""
		}
	default:
		return entry{}, false
	}
	return e, true
}

// norm upper-cases a name and drops separators, so RSA_OAEP_256,
// rsa-oaep-256 and RsaOaep256 compare equal.
func norm(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
			b.WriteByte(c - 'a' + 'A')
		case c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
			b.WriteByte(c)
		}
	}
	return b.String()
}
