package algid

import (
	"testing"

	"github.com/Jaisev-Sachdev/qready/internal/model"
	"github.com/Jaisev-Sachdev/qready/internal/ruleset"
)

func TestFindingsRuleForEachFamily(t *testing.T) {
	cases := []struct {
		lang, src  string
		rule, alg  string
		role       model.Role
		ns, value  string
		message    string
		confidence model.Confidence
	}{
		{"python", `name = "diffie-hellman-group14-sha256"`, RuleSSHKEX, "DH", model.RoleKEX, NSSSH, "diffie-hellman-group14-sha256",
			"SSH key exchange diffie-hellman-group14-sha256: DH key exchange", model.ConfHigh},
		{"java", `String RS256 = "RS256";`, RuleJOSESig, "RSA", model.RoleSIG, NSJOSE, "RS256",
			"JOSE alg RS256: RSA signature (a constant named after it)", model.ConfHigh},
		{"java", `String RSA_OAEP = "RSA-OAEP";`, RuleJOSEKey, "RSA", model.RoleENC, NSJOSE, "RSA-OAEP",
			"JOSE alg RSA-OAEP: RSA key transport (a constant named after it)", model.ConfHigh},
		{"java", `String ENC = "http://www.w3.org/2001/04/xmlenc#rsa-1_5";`, RuleXMLEnc, "RSA", model.RoleENC, NSXMLEnc, "http://www.w3.org/2001/04/xmlenc#rsa-1_5",
			"XML Encryption method xmlenc#rsa-1_5: RSA key transport", model.ConfHigh},
		{"java", `String SIG = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";`, RuleXMLDSig, "ECDSA", model.RoleSIG, NSXMLDSig, "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
			"XML Signature method xmldsig-more#ecdsa-sha256: ECDSA signature", model.ConfHigh},
		{"javascript", `const p = { type: "public-key", alg: -257 };`, RuleCOSE, "RSA", model.RoleSIG, NSCOSE, "-257",
			"COSE alg -257 (RS256): RSA signature (an algorithm key)", model.ConfMedium},
		{"java", `String S = "SHA384withECDSA";`, RuleJCA, "ECDSA", model.RoleSIG, NSJCA, "SHA384withECDSA",
			"JCA name SHA384withECDSA: ECDSA signature", model.ConfHigh},
		{"go", "package p\nconst AlgMLDSA65 COSEAlgorithmIdentifier = -49\n", RulePQ, "ML-DSA", model.RoleSIG, NSCOSE, "-49",
			"COSE alg -49 (ML-DSA-65): ML-DSA signature, post-quantum (a constant named after it)", model.ConfHigh},
		{"go", "package p\nvar k = \"mlkem768x25519-sha256\"\n", RulePQ, "mlkem768x25519-sha256", model.RoleKEX, NSSSH, "mlkem768x25519-sha256",
			"SSH key exchange mlkem768x25519-sha256: mlkem768x25519-sha256 key exchange, post-quantum hybrid", model.ConfHigh},
	}
	rs := ruleset.Default()
	for _, c := range cases {
		src := []byte(c.src)
		fs := Findings("src/x."+c.lang, c.lang, src, Inspect(c.lang, src))
		if len(fs) != 1 {
			t.Fatalf("%s: %d findings: %+v", c.src, len(fs), fs)
		}
		f := fs[0]
		if f.RuleID != c.rule || f.Algorithm != c.alg || f.Role != c.role || f.Tier != model.TierIdentifier || f.Confidence != c.confidence {
			t.Errorf("%s: %s %s %s %s %s", c.src, f.RuleID, f.Algorithm, f.Role, f.Tier, f.Confidence)
		}
		if f.Identifier == nil || f.Identifier.Namespace != c.ns || f.Identifier.Value != c.value {
			t.Errorf("%s: identifier %+v", c.src, f.Identifier)
		}
		if f.Message != c.message {
			t.Errorf("%s: message %q, want %q", c.src, f.Message, c.message)
		}
		if f.Loc.File != "src/x."+c.lang || f.Loc.StartLine == 0 || f.Loc.Snippet == "" {
			t.Errorf("%s: location %+v", c.src, f.Loc)
		}
		if err := rs.Apply(&f); err != nil {
			t.Fatal(err)
		}
		// Inventory only: never scored, never a verdict input, never a
		// build failure.
		if f.Status != model.StatusInfo || f.Class != "" || f.Penalisable() || f.IsPositive() {
			t.Errorf("%s: status %s class %q: identifiers must be unscored INFO", c.src, f.Status, f.Class)
		}
		// The detector's own message and role survive Apply.
		if f.Message != c.message || f.Role != c.role || f.Title == "" {
			t.Errorf("%s: after Apply: role %s title %q message %q", c.src, f.Role, f.Title, f.Message)
		}
	}
}

func TestIdentifierRulesAreInventory(t *testing.T) {
	rs := ruleset.Default()
	for _, id := range []string{RuleSSHKEX, RuleJOSESig, RuleJOSEKey, RuleXMLEnc, RuleXMLDSig, RuleCOSE, RuleJCA, RulePQ} {
		r := rs.Rule(id)
		if r == nil {
			t.Errorf("%s missing from rules.yaml", id)
			continue
		}
		if r.Status != model.StatusInfo || r.Class != "" {
			t.Errorf("%s: status %s class %q; scoring v1 is frozen, identifiers are INFO with no class", id, r.Status, r.Class)
		}
	}
}

func TestDisplay(t *testing.T) {
	cases := []struct {
		id   model.IdentifierInfo
		want string
	}{
		{model.IdentifierInfo{Namespace: NSCOSE, Value: "-7", Name: "ES256"}, "-7 (ES256)"},
		{model.IdentifierInfo{Namespace: NSXMLDSig, Value: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"}, "xmldsig-more#rsa-sha256"},
		{model.IdentifierInfo{Namespace: NSXMLEnc, Value: "http://www.w3.org/2009/xmlenc11#rsa-oaep"}, "xmlenc11#rsa-oaep"},
		{model.IdentifierInfo{Namespace: NSJOSE, Value: "RS256", Name: "RS256"}, "RS256"},
		{model.IdentifierInfo{Namespace: NSSSH, Value: "curve25519-sha256"}, "curve25519-sha256"},
	}
	for _, c := range cases {
		if got := c.id.Display(); got != c.want {
			t.Errorf("%+v: %q, want %q", c.id, got, c.want)
		}
	}
}

func TestFilter(t *testing.T) {
	id := func(line int, alg, value string) model.Finding {
		return model.Finding{RuleID: "QR8xx", Algorithm: alg, Tier: model.TierIdentifier,
			Loc: model.Location{File: "a.java", StartLine: line}, Identifier: &model.IdentifierInfo{Value: value}}
	}
	code := func(file string, line, end int, alg, params string, tier model.Tier) model.Finding {
		return model.Finding{RuleID: "QR2xx", Algorithm: alg, Params: params, Tier: tier,
			Loc: model.Location{File: file, StartLine: line, EndLine: end}}
	}
	ids := []model.Finding{
		id(5, "RSA", "SHA256withRSA"),                // same line, same algorithm: dropped
		id(7, "DH", "diffie-hellman-group14-sha256"), // named in a lexical finding's params: dropped
		id(9, "ECDSA", "SHA256withECDSA"),            // inside a multi-line call: dropped
		id(20, "RSA", "RS256"),                       // no code finding on the line: kept
		id(30, "RSA", "RSA/ECB/PKCS1Padding"),        // a code finding in another file: kept
		id(40, "Ed25519", "EdDSA"),                   // a posture finding is not code: kept
		id(50, "ECDSA", "ES256"),                     // a different algorithm on the line: kept
	}
	cf := []model.Finding{
		code("a.java", 5, 5, "RSA", "", model.TierAST),
		code("a.java", 7, 7, "SSH", "diffie-hellman-group14-sha256,curve25519-sha256", model.TierLexical),
		code("a.java", 8, 10, "ECDSA", "P-256", model.TierAST),
		code("b.java", 30, 30, "RSA", "", model.TierAST),
		code("a.java", 40, 40, "Ed25519", "", model.TierPosture),
		code("a.java", 50, 50, "RSA", "2048", model.TierAST),
	}
	var lines []int
	for _, f := range Filter(ids, cf) {
		lines = append(lines, f.Loc.StartLine)
	}
	want := []int{20, 30, 40, 50}
	if len(lines) != len(want) {
		t.Fatalf("kept lines %v, want %v", lines, want)
	}
	for i := range want {
		if lines[i] != want[i] {
			t.Fatalf("kept lines %v, want %v", lines, want)
		}
	}
	if Filter(nil, cf) != nil {
		t.Error("Filter(nil) should be nil")
	}
}
