package algid

import (
	"bytes"
	"os"
	"testing"
)

var fuzzLangs = []string{"go", "python", "java", "c", "cpp", "javascript", "typescript", "xml"}

// FuzzInspect: arbitrary source in any supported language must never panic,
// every hit must point inside the file in file order, and every finding must
// sit on one of its lines.
func FuzzInspect(f *testing.F) {
	seeds := map[string]string{
		"go":         "package p\nimport \"github.com/coreos/go-oidc/v3/oidc\"\nvar a = []jose.SignatureAlgorithm{\"RS256\", oidc.ES256}\nconst kex = \"mlkem768x25519-sha256,curve25519-sha256\"\n",
		"python":     "import jwt\nKEX = (\"diffie-hellman-group14-sha256\",)\nalg = \"\"\"ES256\"\"\"\nCOSE = {\"alg\": -7}\n",
		"java":       "class A {\n  String RS256 = \"RS256\";\n  String s = \"SHA256withECDSA\";\n  Object c = XMLCipher.RSA_OAEP;\n  int x = COSEAlgorithmIdentifier.ES256;\n}\n",
		"c":          "#include <libssh/libssh.h>\n#if 0\nconst char *k = \"diffie-hellman-group1-sha1\";\n#endif\n#define COSE_ES256 (-7)\n",
		"cpp":        "auto k = R\"(ecdh-sha2-nistp256)\";\nconst char *u = \"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\";\n",
		"javascript": "const header = { alg: `ES256`, typ: \"JWT\" };\nconst pubKeyCredParams = [{ alg: -7 }, { alg: -257 }];\n",
		"typescript": "const xml = '<ds:SignatureMethod Algorithm=\"http://www.w3.org/2000/09/xmldsig#rsa-sha1\"/>';\nconst accepted = \"RS256,Ed25519\";\n",
		"xml":        "<md:EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#rsa-1_5\"/>\n<!-- Algorithm=\"http://www.w3.org/2000/09/xmldsig#rsa-sha1\" -->\n",
	}
	for i, lang := range fuzzLangs {
		f.Add(uint8(i), []byte(seeds[lang]))
	}
	for i, p := range map[int]string{7: "../../testdata/e2e/sample/deploy/saml-sp.xml", 6: "../../testdata/e2e/sample/web/src/server.ts"} {
		if b, err := os.ReadFile(p); err == nil {
			f.Add(uint8(i), b)
		}
	}
	f.Fuzz(func(t *testing.T, sel uint8, src []byte) {
		lang := fuzzLangs[int(sel)%len(fuzzLangs)]
		hits := Inspect(lang, src)
		for i, h := range hits {
			if h.Off < 0 || h.Off >= len(src) {
				t.Fatalf("%s: hit %s at offset %d outside 0..%d", lang, h.value, h.Off, len(src))
			}
			if i > 0 && h.Off < hits[i-1].Off {
				t.Fatalf("%s: hits out of order at %d", lang, i)
			}
		}
		lines := 1 + bytes.Count(src, []byte{'\n'})
		for _, fi := range Findings("f", lang, src, hits) {
			if fi.Loc.StartLine < 1 || fi.Loc.StartLine > lines {
				t.Fatalf("%s: finding %s at line %d outside 1..%d", lang, fi.RuleID, fi.Loc.StartLine, lines)
			}
		}
	})
}
