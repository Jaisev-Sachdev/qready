package term

import (
	"strings"
	"testing"

	"github.com/Jaisev-Sachdev/qready/internal/model"
	"github.com/Jaisev-Sachdev/qready/internal/ruleset"
	"github.com/Jaisev-Sachdev/qready/internal/score"
	"github.com/Jaisev-Sachdev/qready/internal/testutil"
)

func TestWrite(t *testing.T) {
	r := testutil.Result()
	r.Score = score.Compute(r.Findings, r.Stats, nil, ruleset.Default())
	var b strings.Builder
	if err := Write(&b, r, Options{}); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{"KEY EXCHANGE", "SIGNATURES", "Score "} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b") {
		t.Error("colour off must emit no escape sequences")
	}
}

// Paths, snippets, notices and certificate names come from the scanned tree
// or a remote server: none may reach the terminal as control sequences or
// start a new line (a CI log would read "::error::…" as a workflow command).
func TestWriteNeutralisesControlSequences(t *testing.T) {
	r := testutil.Result()
	r.Score = score.Compute(r.Findings, r.Stats, nil, ruleset.Default())
	r.Target.Name = "repo\x1b]0;pwned\x07"
	r.Notices = append(r.Notices, "parse error in x.go: bad\n::error::injected")
	r.Score.Headline = "head\rline\x1b[2J"
	for i := range r.Findings {
		r.Findings[i].Loc.File = "dir/\x1b[31mevil\u202e.go"
		r.Findings[i].Loc.Snippet = "rsa.GenerateKey()\x1b[8m hidden"
		r.Findings[i].Message = "msg\x9b31m"
		r.Findings[i].Fix.Target = "upgrade\n::warning::x"
	}
	r.Probes = []model.ProbeResult{{
		Target: "example.test:443\x1b[1m",
		Chain:  []model.ProbeCert{{Issuer: "CN=evil\x1b]8;;https://e\x07"}},
	}}
	for _, color := range []bool{false, true} {
		var b strings.Builder
		if err := Write(&b, r, Options{Color: color, Verbose: true}); err != nil {
			t.Fatal(err)
		}
		out := b.String()
		if color {
			// Only the painter's own SGR sequences may remain.
			for _, code := range []string{"\x1b[0m", "\x1b[1m", "\x1b[2m", "\x1b[31m", "\x1b[32m", "\x1b[33m"} {
				out = strings.ReplaceAll(out, code, "")
			}
		}
		for _, bad := range []string{"\x1b", "\x07", "\r", "\x9b", "\u202e"} {
			if strings.Contains(out, bad) {
				t.Errorf("color=%v: %q reached the terminal:\n%q", color, bad, out)
			}
		}
		for _, ln := range strings.Split(out, "\n") {
			if strings.HasPrefix(ln, "::") {
				t.Errorf("color=%v: untrusted text started a line: %q", color, ln)
			}
		}
	}
}

// Keys and certificates get their own section, listed even without
// --verbose and never counted as hidden informational findings.
func TestWriteMaterialSection(t *testing.T) {
	r := testutil.Result()
	mat := []model.Finding{
		{RuleID: "QR700", Title: "Certificate with a classical key", Tier: model.TierMaterial, Status: model.StatusInfo, Context: model.CtxProd,
			Loc:      model.Location{File: "certs/api.crt", StartLine: 1, Snippet: "X.509 certificate \"api\x1b[2J\" · RSA-2048 key"},
			Material: &model.MaterialInfo{Kind: "certificate"}},
		{RuleID: "QR705", Title: "Post-quantum certificate or key", Tier: model.TierMaterial, Status: model.StatusInfo, Context: model.CtxProd,
			Loc:      model.Location{File: "certs/pq.crt", StartLine: 1, Snippet: "X.509 certificate \"pq\" · ML-DSA-65 key"},
			Material: &model.MaterialInfo{Kind: "certificate", PQ: true}},
		{RuleID: "QR703", Title: "Private key in the repository", Tier: model.TierMaterial, Status: model.StatusInfo, Context: model.CtxProd,
			Loc:      model.Location{File: "secrets/a.key", StartLine: 1, Snippet: "private key · Ed25519 · PEM, unencrypted"},
			Material: &model.MaterialInfo{Kind: "private-key"}},
	}
	r.Findings = append(r.Findings, mat...)
	r.Score = score.Compute(r.Findings, r.Stats, nil, ruleset.Default())
	var b strings.Builder
	if err := Write(&b, r, Options{}); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{"KEYS AND CERTIFICATES", "2 certificates, 1 private key · inventory, not scored",
		"✓ certs/pq.crt:1", "! secrets/a.key:1", "QR700"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b") {
		t.Error("a certificate subject reached the terminal as a control sequence")
	}
	kex := out[strings.Index(out, "KEY EXCHANGE"):strings.Index(out, "KEYS AND CERTIFICATES")]
	if strings.Contains(kex, "certs/") || strings.Contains(kex, "secrets/") {
		t.Errorf("material listed outside its section:\n%s", kex)
	}
}

// Algorithm identifiers get their own section, one row per identifier,
// listed even without --verbose and never counted as hidden informational
// findings.
func TestWriteIdentifierSection(t *testing.T) {
	r := testutil.Result()
	id := func(rule, file string, line int, alg string, role model.Role, ns, value, name string, pq bool) model.Finding {
		return model.Finding{RuleID: rule, Algorithm: alg, Role: role, Tier: model.TierIdentifier, Status: model.StatusInfo, Context: model.CtxProd,
			Loc:        model.Location{File: file, StartLine: line, Snippet: "x"},
			Identifier: &model.IdentifierInfo{Namespace: ns, Value: value, Name: name, PQ: pq}}
	}
	rs256 := id("QR801", "jose/Algorithm.java", 3, "RSA", model.RoleSIG, "jose", "RS256", "RS256", false)
	rs256.Lines = []int{3, 5, 8} // Dedupe merged three lines into one finding
	r.Findings = append(r.Findings,
		rs256,
		id("QR801", "jose/Other.java", 9, "RSA", model.RoleSIG, "jose", "RS256", "RS256", false),
		id("QR805", "web/register.js", 2, "ECDSA", model.RoleSIG, "cose", "-7", "ES256", false),
		id("QR803", "saml/Enc.java", 4, "RSA", model.RoleENC, "xmlenc", "http://www.w3.org/2001/04/xmlenc#rsa-1_5", "rsa-1_5", false),
		id("QR807", "web/register.js", 3, "ML-DSA", model.RoleSIG, "cose", "-48", "ML-DSA-44", true),
		id("QR800", "kex.py", 7, "DH", model.RoleKEX, "ssh-kex", "diffie-hellman-group14-sha256\x1b[2J", "", false),
	)
	r.Score = score.Compute(r.Findings, r.Stats, nil, ruleset.Default())
	var b strings.Builder
	if err := Write(&b, r, Options{}); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		"ALGORITHM IDENTIFIERS", "1 SSH KEX, 1 JOSE, 2 COSE, 1 XML Encryption in 8 places · inventory, not scored",
		"✓ cose -48 (ML-DSA-44)  web/register.js:3", "ML-DSA signature, post-quantum   QR807",
		"jose RS256  jose/Algorithm.java:3 (+3)", "RSA signature   QR801",
		"cose -7 (ES256)  web/register.js:2",
		"xmlenc xmlenc#rsa-1_5  saml/Enc.java:4", "RSA key transport   QR803",
		"DH key exchange   QR800",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b") {
		t.Error("an identifier reached the terminal as a control sequence")
	}
	if strings.Contains(out, "informational (--verbose)") {
		t.Errorf("identifiers counted as hidden informational findings:\n%s", out)
	}
	// post-quantum first, then SSH before JOSE
	if i, j, k := strings.Index(out, "-48 (ML-DSA-44)"), strings.Index(out, "ssh-kex"), strings.Index(out, "jose RS256"); i >= j || j >= k {
		t.Errorf("identifier rows out of order:\n%s", out)
	}
	kex := out[strings.Index(out, "KEY EXCHANGE"):strings.Index(out, "ALGORITHM IDENTIFIERS")]
	if strings.Contains(kex, "register.js") || strings.Contains(kex, "Enc.java") {
		t.Errorf("identifiers listed outside their section:\n%s", kex)
	}
}
