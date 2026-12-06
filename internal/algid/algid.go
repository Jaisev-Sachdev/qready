// Package algid inventories algorithm identifiers that no crypto call
// reveals: SSH key-exchange method names (paramiko computes its
// finite-field Diffie-Hellman with pow() and names it only by string), JOSE
// and COSE algorithm identifiers (JWT libraries, WebAuthn), XML Signature
// and XML Encryption algorithm URIs (SAML), and JCA standard names kept in
// lookup tables (Keycloak picks its JCA signature through one).
//
// An identifier is reported only in a crypto context, never as a word in
// prose: comments are stripped, a string must hold the identifier and
// nothing else (or a comma-separated list of them), and a name that could
// mean something else ("RS256", -7) also needs a constant named after it,
// an alg or algorithm key, a typed JOSE or COSE value, a library constant,
// other identifiers of its kind next to it, or a JOSE library in the file.
package algid

import (
	"bytes"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/Jaisev-Sachdev/qready/internal/detect/lexical"
	"github.com/Jaisev-Sachdev/qready/internal/lineindex"
	"github.com/Jaisev-Sachdev/qready/internal/model"
)

// Evidence: what made the context a crypto one.
const (
	EvRegistry  = "registry"  // a constant named after its value: String RS256 = "RS256"
	EvTyped     = "typed"     // a JOSE or COSE algorithm type: jose.SignatureAlgorithm("RS256")
	EvConstant  = "constant"  // a library's algorithm constant: XMLCipher.RSA_OAEP
	EvKey       = "key"       // an alg or algorithm key, or a JOSE word on the line
	EvList      = "list"      // next to other identifiers of its kind
	EvImport    = "import"    // a JOSE library is used in the file
	EvLiteral   = "literal"   // an identifier that cannot be anything else
	EvAttribute = "attribute" // an XML Algorithm attribute
)

// Hit is one identifier found in a file.
type Hit struct {
	entry
	Off        int // byte offset in the file
	Evidence   string
	Confidence model.Confidence
}

// Supports reports whether Inspect understands lang ("xml" for XML files).
func Supports(lang string) bool {
	switch lang {
	case "go", "python", "java", "c", "cpp", "javascript", "typescript", "xml":
		return true
	}
	return false
}

// needles: a file holding none of these cannot hold an identifier, so it
// is not stripped at all.
var needles = [][]byte{
	[]byte("diffie-hellman"), []byte("ecdh-sha2-"), []byte("curve25519-sha256"), []byte("curve448-sha512"),
	[]byte("rsa1024-sha1"), []byte("rsa2048-sha256"), []byte("mlkem"), []byte("sntrup761"),
	[]byte("w3.org/20"), []byte("XMLCipher"), []byte("XMLSignature"), []byte("SignatureMethod"),
	[]byte("SignatureConstants"), []byte("EncryptionConstants"), []byte("xmlsec"),
	[]byte("S256"), []byte("S384"), []byte("S512"), []byte("ESP"), []byte("EdDSA"), []byte("Ed25519"), []byte("Ed448"),
	[]byte("RSA"), []byte("DSA"), []byte("ECDH-ES"), []byte("ML-KEM"),
	[]byte("alg"), []byte("Alg"), []byte("ALG"), []byte("cose"), []byte("COSE"), []byte("Cose"),
}

func mayContain(src []byte) bool {
	for _, n := range needles {
		if bytes.Contains(src, n) {
			return true
		}
	}
	return false
}

// Inspect returns the identifiers in one file of language lang, in file
// order.
func Inspect(lang string, src []byte) []Hit {
	if !Supports(lang) {
		return nil
	}
	if lang == "xml" {
		return inspectXML(src)
	}
	if !mayContain(src) {
		return nil
	}
	f := &file{lang: lang, src: src}
	if lang == "go" {
		f.code, f.inStr = stripGo(src)
	} else {
		f.code, f.inStr = lexical.Strip(src, lang)
	}
	f.blank = append([]byte(nil), f.code...)
	for i, s := range f.inStr {
		if s && f.blank[i] != '\n' {
			f.blank[i] = ' '
		}
	}
	f.lines = lineindex.New(f.code)
	f.collectLiterals()
	f.scanLiterals()
	f.scanNumbers()
	f.scanConstants()
	sort.SliceStable(f.hits, func(i, j int) bool { return f.hits[i].Off < f.hits[j].Off })
	return dedupe(f.hits)
}

type file struct {
	lang  string
	src   []byte
	code  []byte // comments blanked, strings kept
	blank []byte // comments and string contents blanked
	inStr []bool
	lines *lineindex.Index
	lits  []lit
	// joseAt maps a line to the JOSE names written there as whole strings,
	// for the list rule.
	joseAt map[int]map[string]bool
	jose   int // usesJOSE: 0 unknown, 1 yes, -1 no
	hits   []Hit
}

// lit is one complete string literal.
type lit struct {
	open, start, end int // opening delimiter, first content byte, after the closing delimiter
	val              string
	line             int
}

func (f *file) add(e entry, off int, ev string, conf model.Confidence) {
	f.hits = append(f.hits, Hit{entry: e, Off: off, Evidence: ev, Confidence: conf})
}

// collectLiterals turns the runs of inStr into literals. A run that does
// not end with its opening quote (a template literal cut by ${...}, a C++
// raw string) is skipped.
func (f *file) collectLiterals() {
	f.joseAt = map[int]map[string]bool{}
	for i := 0; i < len(f.inStr); {
		if !f.inStr[i] {
			i++
			continue
		}
		j := i
		for j < len(f.inStr) && f.inStr[j] {
			j++
		}
		if l, ok := f.literal(i, j); ok {
			f.lits = append(f.lits, l)
			// "none" and "dir" are words of any configuration, and Ed25519
			// and Ed448 name curves too: as a neighbour they would make a
			// lone name a list.
			if v := strings.TrimSpace(l.val); isJOSEName(v) && v != "none" && v != "dir" && !joseCurves[v] {
				if f.joseAt[l.line] == nil {
					f.joseAt[l.line] = map[string]bool{}
				}
				f.joseAt[l.line][v] = true
			}
		}
		i = j
	}
}

func (f *file) literal(i, j int) (lit, bool) {
	if i == 0 {
		return lit{}, false
	}
	q := f.src[i-1]
	if q != '"' && q != '\'' && q != '`' {
		return lit{}, false
	}
	n := 1
	if i >= 3 && f.src[i-2] == q && f.src[i-3] == q && j-i >= 3 && f.src[j-2] == q && f.src[j-3] == q {
		n = 3
	}
	if f.src[j-1] != q || j-n < i {
		return lit{}, false
	}
	line, _ := f.lines.LineCol(i)
	return lit{open: i - n, start: i, end: j, val: string(f.src[i : j-n]), line: line}, true
}

func isJOSEName(v string) bool {
	_, ok := joseTable[v]
	return ok || joseKnown[v]
}

// around returns the code on the literal's line before its opening quote
// and after its closing quote, at most ctxWindow bytes each way. Other
// strings on the line keep their text, so a key written as "alg" is seen.
func (f *file) around(open, end int) (pre, post string) {
	return string(f.code[lineStart(f.code, open):open]), string(f.code[end:lineEnd(f.code, end)])
}

// ctxWindow bounds how far from an identifier its context is looked for. A
// minified bundle is one line of hundreds of kilobytes; reading the whole
// line for each of its identifiers made a scan quadratic.
const ctxWindow = 256

// lineStart returns where off's line starts, or a point at most ctxWindow
// bytes back if it starts further away. A word cut by the window is
// dropped, so a cut "signalg" does not read as alg.
func lineStart(b []byte, off int) int {
	lo := max(0, off-ctxWindow)
	if k := bytes.LastIndexByte(b[lo:off], '\n'); k >= 0 {
		return lo + k + 1
	}
	for lo > 0 && lo < off && isWord(b[lo-1]) && isWord(b[lo]) {
		lo++
	}
	return lo
}

// lineEnd returns where off's line ends, or a point at most ctxWindow bytes
// on, dropping a word the window cuts.
func lineEnd(b []byte, off int) int {
	hi := min(len(b), off+ctxWindow)
	if k := bytes.IndexByte(b[off:hi], '\n'); k >= 0 {
		return off + k
	}
	for hi < len(b) && hi > off && isWord(b[hi-1]) && isWord(b[hi]) {
		hi--
	}
	return hi
}

func (f *file) scanLiterals() {
	for _, l := range f.lits {
		f.scanLiteral(l)
	}
}

// xmlAttr matches an Algorithm attribute just before a URI inside a string
// that holds XML (\" escapes included).
var xmlAttr = regexp.MustCompile(`Algorithm\s*=\s*\\?["']$`)

func (f *file) scanLiteral(l lit) {
	v := strings.TrimSpace(l.val)
	plain := v != "" && !strings.ContainsRune(v, '\\') && len(v) <= 256
	if plain {
		if e, ok := xmlEntry(v); ok {
			f.add(e, l.start, EvLiteral, model.ConfHigh)
			return
		}
	}
	// XML held in a string: only URIs in an Algorithm attribute count.
	if strings.Contains(l.val, "w3.org/20") {
		for _, m := range xmlURI.FindAllStringIndex(l.val, -1) {
			if !xmlAttr.MatchString(l.val[max(0, m[0]-64):m[0]]) {
				continue
			}
			if e, ok := xmlEntry(l.val[m[0]:m[1]]); ok {
				f.add(e, l.start+m[0], EvAttribute, model.ConfHigh)
			}
		}
	}
	if !plain {
		return
	}
	var parts []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			parts = append(parts, p)
		}
	}
	if len(parts) == 0 {
		return
	}
	// SSH key-exchange names, alone or in a name list.
	allSSH, ssh := true, []entry{}
	for _, p := range parts {
		if !sshToken.MatchString(p) {
			allSSH = false
			break
		}
		if e, ok := sshEntry(p); ok {
			ssh = append(ssh, e)
		}
	}
	if allSSH && len(ssh) > 0 {
		for _, e := range ssh {
			f.add(e, l.start, EvLiteral, model.ConfHigh)
		}
		return
	}
	// JOSE names: every element must be one.
	allJOSE := true
	for _, p := range parts {
		if !isJOSEName(p) {
			allJOSE = false
			break
		}
	}
	if allJOSE {
		if ev, conf := f.joseContext(l, parts); ev != "" {
			for _, p := range parts {
				if joseCurves[p] && !curveEvidence(ev) {
					continue // a curve name in a list: likely a list of curves
				}
				if e, ok := joseTable[p]; ok {
					f.add(e, l.start, ev, conf)
				}
			}
			return
		}
	}
	if f.lang == "java" && len(parts) == 1 {
		if e, ok := jcaEntry(parts[0]); ok {
			f.add(e, l.start, EvLiteral, model.ConfHigh)
		}
	}
}

var (
	// A JOSE algorithm type or factory just before the literal.
	reJOSETyped = regexp.MustCompile(`(?:JWSAlgorithm|JWEAlgorithm|JwsAlgorithm|JweAlgorithm|SignatureAlgorithm|KeyAlgorithm|KeyEncryptionAlgorithm|ContentEncryptionAlgorithm)\s*(?:\.\s*\w+\s*)?[({][^(){}]*$`)

	joseWords = map[string]bool{
		"alg": true, "algs": true, "algorithm": true, "algorithms": true,
		"jws": true, "jwt": true, "jwe": true, "jwa": true, "jwk": true, "jwks": true, "jose": true, "oidc": true,
		"token": true, "tokens": true, "signing": true, "signature": true, "signer": true, "sig": true,
		"verifier": true, "verification": true,
	}
	joseCurves = map[string]bool{"Ed25519": true, "Ed448": true}
	curveWords = map[string]bool{"crv": true, "curve": true, "curves": true, "okp": true}
	joseGate   = map[string]bool{
		"jwt": true, "jws": true, "jwe": true, "jwk": true, "jwks": true, "jwa": true, "jose": true,
		"jsonwebtoken": true, "nimbusds": true, "jwcrypto": true, "oidc": true, "openid": true,
	}
)

// joseContext decides whether a string of JOSE names is one, and how sure
// qready is. "" means no crypto context: the string is not reported.
func (f *file) joseContext(l lit, parts []string) (string, model.Confidence) {
	pre, post := f.around(l.open, l.end)
	// Ed25519 and Ed448 are JWK curve names (crv) as well as algorithms.
	// Next to a curve word they are curves. Otherwise they are algorithms
	// only with a JOSE type or a JOSE word next to them: a constant's name
	// (KEY_TYPE_ED25519), a list or a file that uses JOSE is not enough,
	// and scanLiteral leaves them out of a string reported on that evidence.
	curves := 0
	for _, p := range parts {
		if joseCurves[p] {
			curves++
		}
	}
	if curves > 0 && (hasWord(pre, curveWords) || hasWord(post, curveWords)) {
		return "", ""
	}
	if len(parts) == 1 && curves == 0 {
		for _, n := range registryNames(pre) {
			if nv := norm(parts[0]); nv != "" && strings.HasSuffix(norm(n), nv) {
				return EvRegistry, model.ConfHigh
			}
		}
	}
	if strings.Contains(pre, "Algorithm") && reJOSETyped.MatchString(pre) {
		return EvTyped, model.ConfHigh
	}
	if hasWord(pre, joseWords) || hasWord(post, joseWords) {
		return EvKey, model.ConfMedium
	}
	if curves == len(parts) {
		return "", ""
	}
	if len(parts) > 1 || f.joseNeighbour(l.line, parts[0]) {
		return EvList, model.ConfMedium
	}
	if f.usesJOSE() {
		return EvImport, model.ConfMedium
	}
	return "", ""
}

// curveEvidence reports whether evidence ev is strong enough for a curve
// name to count as an algorithm (see joseContext).
func curveEvidence(ev string) bool { return ev == EvTyped || ev == EvKey }

// joseNeighbour reports another JOSE name written as a string within two
// lines: two of them together are a list of algorithms.
func (f *file) joseNeighbour(line int, v string) bool {
	for ln := line - 2; ln <= line+2; ln++ {
		for o := range f.joseAt[ln] {
			if o != v {
				return true
			}
		}
	}
	return false
}

var (
	reRegAssign = regexp.MustCompile(`([A-Za-z_$][\w$]*)["']?\s*(?::=|[:=(])\s*$`)
	reRegCall   = regexp.MustCompile(`([A-Za-z_$][\w$]*)\s*=\s*[\w.]+\s*\(\s*$`)       // RS256 = SignatureAlgorithm(
	reRegTyped  = regexp.MustCompile(`([A-Za-z_$][\w$]*)\s+[\w.*\[\]]+\s*=\s*$`)       // RS256 SignatureAlgorithm =
	reRegDefine = regexp.MustCompile(`#\s*define\s+([A-Za-z_]\w*)\s+\(?\s*$`)          // #define COSE_ES256 (
	reRegNew    = regexp.MustCompile(`([A-Za-z_$][\w$]*)\s*=\s*new\s+[\w.]+\s*\(\s*$`) // ES256 = new COSEAlgorithmIdentifier(
)

// registryNames returns the names a value just after pre is assigned to.
// A name never spans a list element or a statement, so only the code after
// the last comma, semicolon or brace is read.
func registryNames(pre string) []string {
	if i := strings.LastIndexAny(pre, ",;{}"); i >= 0 {
		pre = pre[i+1:]
	}
	var out []string
	for _, re := range []*regexp.Regexp{reRegAssign, reRegCall, reRegTyped, reRegDefine, reRegNew} {
		if m := re.FindStringSubmatch(pre); m != nil {
			out = append(out, m[1])
		}
	}
	return out
}

// ---- COSE algorithm integers ----

var (
	reNeg      = regexp.MustCompile(`-(\d{1,5})\b`)
	reCOSECall = regexp.MustCompile(`(?i)\w*cose\w*\s*(?:\.\s*\w+\s*)?\(\s*(?:-?\d+\s*,\s*)*$`)
	reAlgKey   = regexp.MustCompile(`["']?([A-Za-z_$][\w$]*)["']?\s*(?::=|[:=])\s*[\[({]?\s*(?:-?\d+\s*,\s*)*$`)
	coseWords  = map[string]bool{"alg": true, "algs": true, "algorithm": true, "algorithms": true, "cose": true}
)

func (f *file) scanNumbers() {
	for _, m := range reNeg.FindAllSubmatchIndex(f.blank, -1) {
		off := m[0]
		if p := prevNonSpace(f.blank, off); p >= 0 {
			if c := f.blank[p]; isWord(c) || c == ')' || c == ']' || c == '}' || c == '.' || c == '-' {
				continue // subtraction, an index, a decrement
			}
		}
		if m[1] < len(f.blank) && f.blank[m[1]] == '.' {
			continue // -7.5
		}
		id, _ := strconv.Atoi(string(f.blank[m[2]:m[3]]))
		c, ok := coseTable[-id]
		if !ok {
			continue
		}
		pre := string(f.code[lineStart(f.code, off):off])
		// Both regexes below need a "cose" or an "alg" word: a cheap test
		// first spares them on a minified line full of numbers.
		low := strings.ToLower(pre)
		cose := strings.Contains(low, "cose")
		switch {
		case anyCOSEName(registryNames(pre), c):
			f.add(c.entry, off, EvRegistry, model.ConfHigh)
		case cose && reCOSECall.MatchString(pre):
			f.add(c.entry, off, EvTyped, model.ConfHigh)
		case cose || strings.Contains(low, "alg"):
			if k := reAlgKey.FindStringSubmatch(pre); k != nil && hasWord(k[1], coseWords) {
				f.add(c.entry, off, EvKey, model.ConfMedium)
			}
		}
	}
}

func anyCOSEName(names []string, c coseEntry) bool {
	for _, n := range names {
		if got, ok := coseByName(n); ok && got.value == c.value {
			return true
		}
	}
	return false
}

func prevNonSpace(b []byte, off int) int {
	for i := off - 1; i >= 0; i-- {
		if b[i] != ' ' && b[i] != '\t' {
			if b[i] == '\n' || b[i] == '\r' {
				return -1
			}
			return i
		}
	}
	return -1
}

func isWord(c byte) bool {
	return c == '_' || c == '$' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// ---- library constants ----

var (
	reXMLConst  = regexp.MustCompile(`\b(XMLCipher|XMLSignature|SignatureMethod|SignatureConstants|EncryptionConstants|xmlsec\s*\.\s*Transform|xmlsec\s*\.\s*constants)\s*\.\s*([A-Za-z_]\w*)`)
	reGoXMLDSig = regexp.MustCompile(`\.\s*((?:RSA|ECDSA)SHA(?:1|256|384|512)SignatureMethod)\b`) // goxmldsig
	reCOSEConst = regexp.MustCompile(`\b(\w*[Cc][Oo][Ss][Ee]\w*)\s*\.\s*([A-Za-z_]\w*)\b`)
	reGoOIDC    = regexp.MustCompile(`(?:\b([A-Za-z_]\w*)[ \t]+)?"github\.com/coreos/go-oidc(?:/v\d+)?/oidc"|(?:\b([A-Za-z_]\w*)[ \t]+)?"github\.com/coreos/go-oidc"`)
	goOIDCAlgs  = `(RS256|RS384|RS512|ES256|ES384|ES512|PS256|PS384|PS512|EdDSA)`
)

func (f *file) scanConstants() {
	for _, m := range reXMLConst.FindAllSubmatchIndex(f.blank, -1) {
		if e, ok := xmlConstEntry(string(f.blank[m[4]:m[5]])); ok {
			f.add(e, m[0], EvConstant, model.ConfHigh)
		}
	}
	if f.lang == "go" {
		for _, m := range reGoXMLDSig.FindAllSubmatchIndex(f.blank, -1) {
			if e, ok := xmlConstEntry(string(f.blank[m[2]:m[3]])); ok {
				f.add(e, m[2], EvConstant, model.ConfHigh)
			}
		}
		f.scanGoOIDC()
	}
	// A COSE constant: COSEAlgorithmIdentifier.ES256 (webauthn4j, Yubico),
	// webauthncose.AlgES256, cose.AlgorithmPS256, ECDSA_SHA_256 (py_webauthn).
	for _, m := range reCOSEConst.FindAllSubmatchIndex(f.blank, -1) {
		qual, field := string(f.blank[m[2]:m[3]]), string(f.blank[m[4]:m[5]])
		q := strings.ToLower(qual) // COSECRV is one upper-case run
		if strings.Contains(q, "crv") || strings.Contains(q, "curve") || coseCurveNames[norm(field)] {
			continue // COSECRV.ED25519, webauthncose.Ed25519: a curve
		}
		if c, ok := coseByName(field); ok {
			f.add(c.entry, m[0], EvConstant, model.ConfHigh)
		}
	}
}

// scanGoOIDC finds go-oidc's algorithm constants (oidc.RS256), which are
// plain strings to the Go AST tier.
func (f *file) scanGoOIDC() {
	m := reGoOIDC.FindSubmatch(f.code)
	if m == nil {
		return
	}
	name := "oidc"
	if len(m[1]) > 0 {
		name = string(m[1])
	} else if len(m[2]) > 0 {
		name = string(m[2])
	}
	if name == "import" { // import "github.com/coreos/go-oidc/v3/oidc"
		name = "oidc"
	}
	if name == "_" || name == "." {
		return
	}
	re := regexp.MustCompile(`\b` + regexp.QuoteMeta(name) + `\s*\.\s*` + goOIDCAlgs + `\b`)
	for _, c := range re.FindAllSubmatchIndex(f.blank, -1) {
		if e, ok := joseTable[string(f.blank[c[2]:c[3]])]; ok {
			f.add(e, c[0], EvConstant, model.ConfHigh)
		}
	}
}

// ---- words ----

// hasWord reports whether any identifier word in s (split at
// non-alphanumerics and camelCase, plus each whole run) is in set.
func hasWord(s string, set map[string]bool) bool {
	found := false
	eachWord(s, func(w string) bool {
		if set[w] {
			found = true
			return false
		}
		return true
	})
	return found
}

// usesJOSE reports whether the file's code (strings included, so import
// paths count) names a JOSE or JWT library or concept. Computed once.
func (f *file) usesJOSE() bool {
	if f.jose == 0 {
		f.jose = -1
		if hasWord(string(f.code), joseGate) {
			f.jose = 1
		}
	}
	return f.jose == 1
}

// eachWord calls fn with every lower-case word of s until fn returns false.
// "JWTVerifier" gives jwtverifier, jwt and verifier; "supportedAlgorithmIDs"
// gives supportedalgorithmids, supported, algorithm, i and ds.
func eachWord(s string, fn func(string) bool) {
	isAlpha := func(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
	isUpper := func(c byte) bool { return c >= 'A' && c <= 'Z' }
	for i := 0; i < len(s); {
		if !isAlpha(s[i]) {
			i++
			continue
		}
		j := i
		for j < len(s) && isAlpha(s[j]) {
			j++
		}
		run := s[i:j]
		if !fn(strings.ToLower(run)) {
			return
		}
		start := 0
		for k := 1; k < len(run); k++ {
			split := !isUpper(run[k-1]) && isUpper(run[k]) ||
				isUpper(run[k-1]) && isUpper(run[k]) && k+1 < len(run) && !isUpper(run[k+1])
			if split {
				if !fn(strings.ToLower(run[start:k])) {
					return
				}
				start = k
			}
		}
		if start > 0 && !fn(strings.ToLower(run[start:])) {
			return
		}
		i = j
	}
}

// dedupe drops a second hit for the same identifier at the same offset.
func dedupe(hs []Hit) []Hit {
	out := hs[:0]
	seen := map[string]bool{}
	for _, h := range hs {
		k := strconv.Itoa(h.Off) + "\x1f" + h.ns + "\x1f" + h.value
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, h)
	}
	return out
}

// ---- XML files ----

var xmlAttrPlain = regexp.MustCompile(`Algorithm\s*=\s*["']$`)

func inspectXML(src []byte) []Hit {
	if !bytes.Contains(src, []byte("w3.org/20")) {
		return nil
	}
	code := stripXML(src)
	var hits []Hit
	for _, m := range xmlURI.FindAllIndex(code, -1) {
		e, ok := xmlEntry(string(code[m[0]:m[1]]))
		if !ok {
			continue
		}
		ev := EvLiteral
		if xmlAttrPlain.Match(code[max(0, m[0]-40):m[0]]) {
			ev = EvAttribute
		}
		hits = append(hits, Hit{entry: e, Off: m[0], Evidence: ev, Confidence: model.ConfHigh})
	}
	return hits
}
