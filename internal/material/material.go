// Package material inventories cryptographic material committed to a
// repository: certificates, public keys, private keys and keystores.
//
// It parses only. Key bytes are never kept or returned: an Item says what
// a piece of material is (algorithm, size, validity), not what it contains.
// Keystores are recognised by their magic bytes and never opened, because
// opening one needs its password.
package material

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Kind of material.
const (
	KindCertificate = "certificate"
	KindCSR         = "csr"
	KindPublicKey   = "public-key"
	KindPrivateKey  = "private-key"
	KindKeystore    = "keystore"
)

// Item is one piece of material and where it is.
type Item struct {
	Kind       string
	Format     string // PEM, DER, OpenSSH, JKS, JCEKS, PKCS12
	Algorithm  string // RSA, ECDSA, Ed25519, ML-DSA-65, ...; "" when unknown
	Params     string // key size or curve: "2048", "P-256"
	SigAlg     string // certificates and CSRs: the issuer's signature algorithm
	Subject    string
	Issuer     string
	NotBefore  time.Time
	NotAfter   time.Time
	IsCA       bool
	SelfSigned bool
	Encrypted  bool // private key or keystore protected by a passphrase
	Line       int  // 1-based; 0 for a whole binary file
	PQ         bool // post-quantum (ML-DSA, SLH-DSA, ML-KEM)
}

// IsCandidate reports whether a file name looks like key, certificate or
// keystore material, so the walker can select it. Source files are
// inspected separately (PEM blocks in raw strings).
func IsCandidate(base string) bool {
	b := strings.ToLower(base)
	if sshKeyName.MatchString(b) || b == "authorized_keys" || b == "authorized_keys2" || b == "known_hosts" {
		return true
	}
	return materialExt[path.Ext(b)]
}

var (
	materialExt = map[string]bool{
		".pem": true, ".crt": true, ".cer": true, ".cert": true, ".der": true,
		".pub": true, ".key": true, ".csr": true,
		".p12": true, ".pfx": true, ".jks": true, ".jceks": true,
		".keystore": true, ".truststore": true,
	}
	sshKeyName  = regexp.MustCompile(`^id_(rsa|dsa|ecdsa|ed25519|ecdsa_sk|ed25519_sk|xmss)$`)
	keystoreExt = map[string]bool{".p12": true, ".pfx": true, ".jks": true, ".jceks": true, ".keystore": true, ".truststore": true}
)

// Inspect returns the material in one file. name is the file's path (only
// its extension is used); src is its content.
func Inspect(name string, src []byte) []Item {
	ext := strings.ToLower(path.Ext(name))
	if it, ok := keystore(src, ext); ok {
		return []Item{it}
	}
	var items []Item
	if bytes.Contains(src, []byte("-----BEGIN ")) {
		items = append(items, pemItems(src)...)
	}
	items = append(items, sshPublicKeys(src)...)
	if len(items) == 0 {
		var it Item
		var ok bool
		switch ext {
		case ".der", ".cer", ".crt", ".cert":
			it, ok = derItem(src)
		case ".key":
			it, ok = derPrivateKey(src)
		case ".csr":
			it, ok = csrItem(src, "DER")
		}
		if ok {
			items = append(items, it)
		}
	}
	return items
}

// keystore recognises JKS, JCEKS and PKCS#12 by magic bytes. PKCS#12 has
// no magic, so it is only accepted for keystore extensions.
func keystore(src []byte, ext string) (Item, bool) {
	if len(src) >= 4 {
		switch binary.BigEndian.Uint32(src) {
		case 0xFEEDFEED:
			return Item{Kind: KindKeystore, Format: "JKS", Encrypted: true}, true
		case 0xCECECECE:
			return Item{Kind: KindKeystore, Format: "JCEKS", Encrypted: true}, true
		}
	}
	if keystoreExt[ext] && isPKCS12(src) {
		return Item{Kind: KindKeystore, Format: "PKCS12", Encrypted: true}, true
	}
	return Item{}, false
}

// isPKCS12 checks the header of PFX ::= SEQUENCE { version INTEGER (3), ... }.
// Only the header is read, so BER files with indefinite or non-minimal
// lengths (as Windows exports them) are recognised as well as DER.
func isPKCS12(src []byte) bool {
	if len(src) < 2 || src[0] != 0x30 {
		return false
	}
	i := 2
	if l := src[1]; l > 0x80 { // long-form length: l&0x7f length bytes follow
		i += int(l & 0x7f)
	}
	return len(src) >= i+3 && src[i] == 0x02 && src[i+1] == 0x01 && src[i+2] == 0x03
}

var (
	pemBegin      = []byte("-----BEGIN ")
	pemEnd        = []byte("-----END ")
	pgpPrivateKey = []byte("-----BEGIN PGP PRIVATE KEY BLOCK-----")
	pgpPublicKey  = []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----")
)

// pemItems finds PEM blocks in one linear pass: each "-----END " closes the
// last "-----BEGIN " before it, the only header that can start that block,
// so a stray or unclosed header never causes a rescan and never lends its
// line number to a later block.
func pemItems(src []byte) []Item {
	var items []Item
	off, line, lineAt := 0, 1, 0 // line is the line number at offset lineAt
	for off < len(src) {
		e := bytes.Index(src[off:], pemEnd)
		if e < 0 {
			return items
		}
		e += off
		stop := len(src) // end of the END line
		if nl := bytes.IndexByte(src[e:], '\n'); nl >= 0 {
			stop = e + nl + 1
		}
		if b := bytes.LastIndex(src[off:e], pemBegin); b >= 0 {
			b += off
			var it Item
			var ok bool
			switch {
			case bytes.HasPrefix(src[b:], pgpPrivateKey):
				// OpenPGP armor is not PEM (its CRC line breaks base64), and
				// its packets are not parsed: listed by header only.
				it, ok = Item{Kind: KindPrivateKey, Format: "PGP"}, true
			case bytes.HasPrefix(src[b:], pgpPublicKey):
				it, ok = Item{Kind: KindPublicKey, Format: "PGP"}, true
			default:
				if block, _ := pem.Decode(src[b:stop]); block != nil {
					it, ok = pemBlock(block)
				}
			}
			if ok {
				line += bytes.Count(src[lineAt:b], []byte("\n"))
				lineAt = b
				it.Line = line
				items = append(items, it)
			}
		}
		off = stop
	}
	return items
}

func pemBlock(b *pem.Block) (Item, bool) {
	switch b.Type {
	case "CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE":
		return certItem(b.Bytes, "PEM")
	case "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST":
		return csrItem(b.Bytes, "PEM")
	case "PUBLIC KEY":
		it := Item{Kind: KindPublicKey, Format: "PEM"}
		it.Algorithm, it.Params = spki(b.Bytes)
		return finish(it), true
	case "RSA PUBLIC KEY":
		it := Item{Kind: KindPublicKey, Format: "PEM", Algorithm: "RSA"}
		if k, err := x509.ParsePKCS1PublicKey(b.Bytes); err == nil {
			it.Params = strconv.Itoa(k.N.BitLen())
		}
		return it, true
	case "OPENSSH PRIVATE KEY":
		return opensshPrivate(b.Bytes), true
	case "ENCRYPTED PRIVATE KEY":
		return Item{Kind: KindPrivateKey, Format: "PEM", Encrypted: true}, true
	case "PRIVATE KEY":
		it := Item{Kind: KindPrivateKey, Format: "PEM"}
		it.Algorithm, it.Params = pkcs8(b.Bytes)
		return finish(it), true
	}
	if strings.HasSuffix(b.Type, " PRIVATE KEY") {
		// RSA, EC, DSA, legacy PEM; Proc-Type marks an encrypted one.
		alg := strings.TrimSuffix(b.Type, " PRIVATE KEY")
		it := Item{Kind: KindPrivateKey, Format: "PEM", Algorithm: alg,
			Encrypted: strings.Contains(b.Headers["Proc-Type"], "ENCRYPTED")}
		switch alg {
		case "EC":
			it.Algorithm = "ECDSA"
		case "RSA":
			if !it.Encrypted {
				if k, err := x509.ParsePKCS1PrivateKey(b.Bytes); err == nil {
					it.Params = strconv.Itoa(k.N.BitLen())
				}
			}
		}
		return finish(it), true
	}
	return Item{}, false
}

func derItem(src []byte) (Item, bool) {
	if it, ok := certItem(src, "DER"); ok {
		return it, true
	}
	if alg, params := spki(src); alg != "" {
		return finish(Item{Kind: KindPublicKey, Format: "DER", Algorithm: alg, Params: params}), true
	}
	return Item{}, false
}

// derPrivateKey recognises a binary private key: PKCS#8, encrypted PKCS#8,
// PKCS#1 RSA or SEC 1 EC. It reports the type and size only.
func derPrivateKey(src []byte) (Item, bool) {
	it := Item{Kind: KindPrivateKey, Format: "DER"}
	if alg, params := pkcs8(src); alg != "" {
		it.Algorithm, it.Params = alg, params
		return finish(it), true
	}
	if k, err := x509.ParsePKCS1PrivateKey(src); err == nil {
		it.Algorithm, it.Params = "RSA", strconv.Itoa(k.N.BitLen())
		return it, true
	}
	if k, err := x509.ParseECPrivateKey(src); err == nil {
		it.Algorithm, it.Params = "ECDSA", k.Curve.Params().Name
		return it, true
	}
	var enc struct { // EncryptedPrivateKeyInfo
		Algorithm pkix.AlgorithmIdentifier
		Data      []byte
	}
	if rest, err := asn1.Unmarshal(src, &enc); err == nil && len(rest) == 0 {
		it.Encrypted = true
		return it, true
	}
	return Item{}, false
}

func certItem(der []byte, format string) (Item, bool) {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return Item{}, false
	}
	it := Item{Kind: KindCertificate, Format: format,
		Subject: name(c.Subject), Issuer: name(c.Issuer),
		NotBefore: c.NotBefore.UTC(), NotAfter: c.NotAfter.UTC(),
		IsCA: c.IsCA, SelfSigned: bytes.Equal(c.RawSubject, c.RawIssuer)}
	it.Algorithm, it.Params = spki(c.RawSubjectPublicKeyInfo)
	it.SigAlg = sigAlg(c.SignatureAlgorithm, certSigOID(c.Raw))
	return finish(it), true
}

func csrItem(der []byte, format string) (Item, bool) {
	c, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return Item{}, false
	}
	it := Item{Kind: KindCSR, Format: format, Subject: name(c.Subject)}
	it.Algorithm, it.Params = spki(c.RawSubjectPublicKeyInfo)
	it.SigAlg = sigAlg(c.SignatureAlgorithm, nil)
	return finish(it), true
}

func name(n pkix.Name) string {
	s := n.CommonName
	if s == "" {
		s = n.String()
	}
	if len(s) > 120 {
		n := 120
		for n > 0 && !utf8.RuneStart(s[n]) {
			n-- // never cut a multi-byte character in half
		}
		s = s[:n]
	}
	return s
}

// spki names the algorithm in a SubjectPublicKeyInfo, with its size or curve.
func spki(der []byte) (alg, params string) {
	if pub, err := x509.ParsePKIXPublicKey(der); err == nil {
		switch k := pub.(type) {
		case *rsa.PublicKey:
			return "RSA", strconv.Itoa(k.N.BitLen())
		case *ecdsa.PublicKey:
			return "ECDSA", k.Curve.Params().Name
		case ed25519.PublicKey:
			return "Ed25519", ""
		case *ecdh.PublicKey:
			if k.Curve() == ecdh.X25519() {
				return "X25519", ""
			}
		}
	}
	var info struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &info); err != nil {
		return "", ""
	}
	if n, ok := oidNames[info.Algorithm.Algorithm.String()]; ok {
		return n, ""
	}
	return "unknown (" + info.Algorithm.Algorithm.String() + ")", ""
}

// pkcs8 names the algorithm of an unencrypted PKCS#8 private key. The key
// itself is dropped as soon as its type is known.
func pkcs8(der []byte) (alg, params string) {
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		switch k := k.(type) {
		case *rsa.PrivateKey:
			return "RSA", strconv.Itoa(k.N.BitLen())
		case *ecdsa.PrivateKey:
			return "ECDSA", k.Curve.Params().Name
		case ed25519.PrivateKey:
			return "Ed25519", ""
		case *ecdh.PrivateKey:
			if k.Curve() == ecdh.X25519() {
				return "X25519", ""
			}
		}
	}
	var info struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
	}
	if _, err := asn1.Unmarshal(der, &info); err != nil {
		return "", ""
	}
	if n, ok := oidNames[info.Algorithm.Algorithm.String()]; ok {
		return n, ""
	}
	return "unknown (" + info.Algorithm.Algorithm.String() + ")", ""
}

// oidNames covers algorithms crypto/x509 does not parse into a key type.
var oidNames = map[string]string{
	"1.2.840.113549.1.1.1":    "RSA",
	"1.2.840.113549.1.1.10":   "RSA-PSS",
	"1.2.840.10045.2.1":       "ECDSA",
	"1.2.840.10040.4.1":       "DSA",
	"1.3.101.110":             "X25519",
	"1.3.101.111":             "X448",
	"1.3.101.112":             "Ed25519",
	"1.3.101.113":             "Ed448",
	"1.2.840.10046.2.1":       "DH",
	"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
	"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
	"2.16.840.1.101.3.4.3.19": "ML-DSA-87",
	"2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
	"2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
	"2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
	"2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
	"2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
	"2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
	"2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
	"2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
	"2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
	"2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
	"2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
	"2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
	"2.16.840.1.101.3.4.4.1":  "ML-KEM-512",
	"2.16.840.1.101.3.4.4.2":  "ML-KEM-768",
	"2.16.840.1.101.3.4.4.3":  "ML-KEM-1024",
}

// certSigOID reads the outer signatureAlgorithm OID of a certificate, for
// algorithms crypto/x509 reports as unknown.
func certSigOID(raw []byte) asn1.ObjectIdentifier {
	var c struct {
		TBS    asn1.RawValue
		SigAlg pkix.AlgorithmIdentifier
		Sig    asn1.BitString
	}
	if _, err := asn1.Unmarshal(raw, &c); err != nil {
		return nil
	}
	return c.SigAlg.Algorithm
}

func sigAlg(a x509.SignatureAlgorithm, oid asn1.ObjectIdentifier) string {
	if a != x509.UnknownSignatureAlgorithm {
		return a.String()
	}
	if oid == nil {
		return ""
	}
	if n, ok := oidNames[oid.String()]; ok {
		return n
	}
	return "unknown (" + oid.String() + ")"
}

func finish(it Item) Item {
	it.PQ = isPQ(it.Algorithm)
	return it
}

func isPQ(alg string) bool {
	return strings.HasPrefix(alg, "ML-DSA") || strings.HasPrefix(alg, "SLH-DSA") || strings.HasPrefix(alg, "ML-KEM")
}

// sshLine matches an OpenSSH public key: an optional options or host field,
// the key type and its base64 blob. In source the key usually sits in a
// string literal or an assignment, so a quote, backtick, '=', ':', ',', '['
// or '(' may come before the type as well as whitespace.
var sshLine = regexp.MustCompile(`(?m)(?:^|[\s"'\x60=:,\[(])((?:ssh-(?:rsa|dss|ed25519|ed448)|ecdsa-sha2-nistp(?:256|384|521)|sk-(?:ecdsa-sha2-nistp256|ssh-ed25519)@openssh\.com|ssh-mldsa\d+-ed25519)(?:-cert-v01@openssh\.com)?) (AAAA[A-Za-z0-9+/]+={0,2})`)

var sshAlgs = map[string]string{
	"ssh-rsa": "RSA", "ssh-dss": "DSA", "ssh-ed25519": "Ed25519", "ssh-ed448": "Ed448",
	"ecdsa-sha2-nistp256": "ECDSA", "ecdsa-sha2-nistp384": "ECDSA", "ecdsa-sha2-nistp521": "ECDSA",
	"sk-ecdsa-sha2-nistp256@openssh.com": "ECDSA", "sk-ssh-ed25519@openssh.com": "Ed25519",
}

func sshPublicKeys(src []byte) []Item {
	var items []Item
	line, lineAt := 1, 0 // running line count: matches come in order
	for _, m := range sshLine.FindAllSubmatchIndex(src, -1) {
		typ := string(src[m[2]:m[3]])
		blob, err := base64.StdEncoding.DecodeString(string(src[m[4]:m[5]]))
		if err != nil {
			continue
		}
		inner, rest, ok := sshString(blob)
		if !ok || !strings.HasPrefix(typ, string(inner)) {
			continue // the blob must name the same key type
		}
		isCert := strings.HasSuffix(typ, "-cert-v01@openssh.com")
		if isCert {
			_, rest, _ = sshString(rest) // a certificate's nonce precedes the key fields
		}
		line += bytes.Count(src[lineAt:m[2]], []byte("\n"))
		lineAt = m[2]
		base := strings.TrimSuffix(typ, "-cert-v01@openssh.com")
		it := Item{Kind: KindPublicKey, Format: "OpenSSH", Line: line}
		switch {
		case strings.HasPrefix(base, "ssh-mldsa"):
			// Composite ML-DSA + Ed25519 (OpenSSH 10.6+).
			it.Algorithm = "ML-DSA-" + strings.TrimSuffix(strings.TrimPrefix(base, "ssh-mldsa"), "-ed25519") + "+Ed25519"
			it.PQ = true
		default:
			it.Algorithm = sshAlgs[base]
		}
		switch {
		case base == "ssh-rsa":
			if _, r2, ok := sshString(rest); ok { // e
				if n, _, ok := sshString(r2); ok {
					it.Params = strconv.Itoa(mpintBits(n))
				}
			}
		case strings.HasPrefix(base, "ecdsa-sha2-nistp"):
			it.Params = "P-" + strings.TrimPrefix(base, "ecdsa-sha2-nistp")
		case strings.HasPrefix(base, "sk-ecdsa"):
			it.Params = "P-256"
		}
		if isCert {
			it.Kind = KindCertificate
		}
		items = append(items, it)
	}
	return items
}

// opensshPrivate reads the key type from the unencrypted public half of an
// openssh-key-v1 private key; the private half is never decoded.
func opensshPrivate(b []byte) Item {
	it := Item{Kind: KindPrivateKey, Format: "OpenSSH"}
	const magic = "openssh-key-v1\x00"
	if !bytes.HasPrefix(b, []byte(magic)) {
		return it
	}
	r := b[len(magic):]
	cipher, r, ok := sshString(r)
	if !ok {
		return it
	}
	it.Encrypted = string(cipher) != "none"
	_, r, ok = sshString(r) // kdfname
	if !ok {
		return it
	}
	_, r, ok = sshString(r) // kdfoptions
	if !ok || len(r) < 4 {
		return it
	}
	r = r[4:] // number of keys
	pub, _, ok := sshString(r)
	if !ok {
		return it
	}
	typ, rest, ok := sshString(pub)
	if !ok {
		return it
	}
	it.Algorithm = sshAlgs[string(typ)]
	switch t := string(typ); {
	case t == "ssh-rsa":
		if _, r2, ok := sshString(rest); ok {
			if n, _, ok := sshString(r2); ok {
				it.Params = strconv.Itoa(mpintBits(n))
			}
		}
	case strings.HasPrefix(t, "ecdsa-sha2-nistp"):
		it.Params = "P-" + strings.TrimPrefix(t, "ecdsa-sha2-nistp")
	case strings.HasPrefix(t, "ssh-mldsa"):
		it.Algorithm = "ML-DSA-" + strings.TrimSuffix(strings.TrimPrefix(t, "ssh-mldsa"), "-ed25519") + "+Ed25519"
		it.PQ = true
	}
	return it
}

func sshString(b []byte) (s, rest []byte, ok bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(n) > uint64(len(b)-4) {
		return nil, nil, false
	}
	return b[4 : 4+n], b[4+n:], true
}

func mpintBits(n []byte) int {
	for len(n) > 0 && n[0] == 0 {
		n = n[1:]
	}
	if len(n) == 0 {
		return 0
	}
	bits := (len(n) - 1) * 8
	for c := n[0]; c > 0; c >>= 1 {
		bits++
	}
	return bits
}
