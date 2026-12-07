package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Jaisev-Sachdev/qready/internal/model"
	"github.com/Jaisev-Sachdev/qready/internal/report/cbom"
	jsonrep "github.com/Jaisev-Sachdev/qready/internal/report/json"
	"github.com/Jaisev-Sachdev/qready/internal/report/term"
)

const idMetadata = `<?xml version="1.0"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata">
  <md:KeyDescriptor use="encryption">
    <md:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-1_5"/>
  </md:KeyDescriptor>
  <!-- qready:ignore QR804 reason="signature method kept for an old SP" -->
  <ds:SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha1"/>
  <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
</md:EntityDescriptor>
`

const idJava = `package app;

import java.security.Signature;

class Signer {
    static final String ALG = "SHA256withECDSA";

    byte[] sign(java.security.PrivateKey k, byte[] m) throws Exception {
        Signature s = Signature.getInstance("SHA256withRSA");
        s.initSign(k);
        s.update(m);
        return s.sign();
    }
}
`

const idGo = `package auth

import "github.com/go-jose/go-jose/v4"

var allowed = []jose.SignatureAlgorithm{"RS256", "ML-DSA-65"}
`

const idPython = `class KexGroup14:
    name = "diffie-hellman-group14-sha256"
`

const idJS = `const pubKeyCredParams = [{ type: "public-key", alg: -7 }];
`

const idFixture = `interface Algs {
    String PS256 = "PS256";
}
`

// TestIdentifierInventory scans a repository with algorithm identifiers
// next to the same repository without them: the identifiers show up as
// inventory, in every report, and the score and both verdicts do not move.
func TestIdentifierInventory(t *testing.T) {
	// The same files on both sides, so visibility and the signing call in
	// Signer.java are the same: only the identifiers differ.
	withIDs := map[string][]byte{
		"go.mod":                  []byte(baseGoMod),
		"main.go":                 []byte(baseMain),
		"auth/jwt.go":             []byte(idGo),
		"kex/kex.py":              []byte(idPython),
		"web/register.js":         []byte(idJS),
		"saml/idp-metadata.xml":   []byte(idMetadata),
		"app/Signer.java":         []byte(idJava),
		"test/fixtures/Algs.java": []byte(idFixture),
		"docs/README.md":          []byte("Use RS256 or alg: -7.\n"),
	}
	neutral := strings.NewReplacer("RS256", "none", "ML-DSA-65", "none", "diffie-hellman-group14-sha256", "group14",
		"alg: -7", "alg: 0", "SHA256withECDSA", "none", "PS256", "none", "http://www.w3.org/", "urn:x:")
	base := map[string][]byte{}
	for k, v := range withIDs {
		if k == "app/Signer.java" {
			// keep the signing call's own algorithm name
			base[k] = []byte(strings.Replace(string(v), "SHA256withECDSA", "none", 1))
			continue
		}
		base[k] = []byte(neutral.Replace(string(v)))
	}
	run := func(files map[string][]byte) *model.Result {
		dir := t.TempDir()
		writeFiles(t, dir, files)
		res, err := Run(context.Background(), Options{Root: dir, Workers: 2, ToolVersion: "test", Now: time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	before, after := run(base), run(withIDs)

	if before.Score.Score >= 100 || before.Score.KEX.State != "at risk" || before.Score.SIG.State == "not observed" {
		t.Fatalf("baseline should be at risk on both sides: %d %+v %+v", before.Score.Score, before.Score.KEX, before.Score.SIG)
	}
	if !reflect.DeepEqual(before.Score, after.Score) {
		t.Errorf("identifiers changed the score:\nbefore %+v\nafter  %+v", before.Score, after.Score)
	}

	var got []string
	for _, f := range after.Findings {
		if f.Tier != model.TierIdentifier {
			continue
		}
		if f.Status != model.StatusInfo || f.Class != "" || f.Identifier == nil {
			t.Errorf("%s %s: status %s class %q identifier %v, want unscored INFO", f.RuleID, f.Loc.File, f.Status, f.Class, f.Identifier)
			continue
		}
		state := ""
		switch {
		case f.Suppressed:
			state = " suppressed"
		case f.Hidden:
			state = " hidden"
		}
		got = append(got, f.RuleID+" "+f.Loc.File+" "+f.Identifier.Value+state)
	}
	slices.Sort(got)
	want := []string{
		"QR800 kex/kex.py diffie-hellman-group14-sha256",
		"QR801 auth/jwt.go RS256",
		"QR801 test/fixtures/Algs.java PS256 hidden",
		"QR803 saml/idp-metadata.xml http://www.w3.org/2001/04/xmlenc#rsa-1_5",
		"QR804 saml/idp-metadata.xml http://www.w3.org/2000/09/xmldsig#rsa-sha1 suppressed",
		"QR804 saml/idp-metadata.xml http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
		"QR805 web/register.js -7",
		// The constant is reported; the name inside Signature.getInstance
		// is not, because the signing call already is.
		"QR806 app/Signer.java SHA256withECDSA",
		"QR807 auth/jwt.go ML-DSA-65",
	}
	if !slices.Equal(got, want) {
		t.Errorf("identifier findings:\n got  %q\n want %q", got, want)
	}

	var tb bytes.Buffer
	if err := term.Write(&tb, after, term.Options{}); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"ALGORITHM IDENTIFIERS", "inventory, not scored", "xmlenc#rsa-1_5", "-7 (ES256)"} {
		if !strings.Contains(tb.String(), s) {
			t.Errorf("terminal report lacks %q:\n%s", s, tb.String())
		}
	}
	var jb bytes.Buffer
	if err := jsonrep.Write(&jb, after); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(jb.String(), `"namespace": "xmlenc"`) {
		t.Error("JSON report lacks the identifier object")
	}
	out, err := cbom.Marshal(after, cbom.Spec17)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(out, []byte(`"qready:identifiers"`)) || !bytes.Contains(out, []byte(`"location": "saml/idp-metadata.xml"`)) {
		t.Error("CBOM lacks the identifier assets")
	}
}

// A minified bundle is one line of hundreds of kilobytes. Reading the whole
// line for each candidate made the identifier pass quadratic: an 89 KB line
// of "v0=-7," took 160 s, and a 55 KB line of "a0=\"RS256\"," took 31 s.
func TestIdentifierLongLineScalesLinearly(t *testing.T) {
	if testing.Short() {
		t.Skip("large input")
	}
	line := func(head, item string, size int) []byte {
		var b strings.Builder
		b.WriteString(head)
		for i := 0; b.Len() < size; i++ {
			b.WriteString("v")
			b.WriteString(strconv.Itoa(i))
			b.WriteString(item)
		}
		b.WriteString("0;")
		return []byte(b.String())
	}
	// Under -race this takes a few seconds; the quadratic version took
	// minutes at half this size.
	dir := t.TempDir()
	writeFiles(t, dir, map[string][]byte{
		"bundle.js":  line("var alg=1;var ", "=-7,", 200<<10),
		"app.min.js": line("var jwt=1;var ", `="RS256",`, 200<<10),
	})
	start := time.Now()
	res, err := Run(context.Background(), Options{Root: dir, Workers: 1, ToolVersion: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 30*time.Second {
		t.Errorf("scan took %s; identifier context is not bounded", d)
	}
	var rs256 bool
	for _, f := range res.Findings {
		if f.Loc.File == "app.min.js" && f.RuleID == "QR801" {
			rs256 = true
			if len(f.Loc.Snippet) > 210 {
				t.Errorf("snippet is %d bytes, want it capped", len(f.Loc.Snippet))
			}
		}
		if f.Loc.File == "bundle.js" && f.Identifier != nil {
			t.Errorf("bundle.js: -7 assigned to a minified name is not an identifier: %+v", f)
		}
	}
	if !rs256 {
		t.Error("app.min.js: the RS256 strings in a JWT file are not reported")
	}
}

// An SSH hybrid named in C (the lexical tier, QR600) and in Go (the
// identifier inventory, QR807) is one CBOM asset, named by its method and
// marked hybrid, never pure ML-KEM.
func TestSSHHybridOneAssetAcrossTiers(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string][]byte{
		"c/kex.c":   []byte("static const char *kex = \"mlkem768nistp256-sha256,mlkem1024nistp384-sha384\";\n"),
		"go/kex.go": []byte("package kex\n\nvar Kex = []string{\"mlkem768nistp256-sha256\", \"mlkem1024nistp384-sha384\"}\n"),
	})
	res, err := Run(context.Background(), Options{Root: dir, Workers: 1, ToolVersion: "test"})
	if err != nil {
		t.Fatal(err)
	}
	out, err := cbom.Marshal(res, cbom.Spec16)
	if err != nil {
		t.Fatal(err)
	}
	var d struct {
		Components []struct {
			Name       string `json:"name"`
			Properties []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"properties"`
		} `json:"components"`
	}
	if err := json.Unmarshal(out, &d); err != nil {
		t.Fatal(err)
	}
	count, rules := map[string]int{}, map[string]string{}
	for _, c := range d.Components {
		if strings.HasPrefix(c.Name, "ML-KEM") {
			t.Errorf("a hybrid SSH method became an ML-KEM asset: %s", c.Name)
		}
		if !strings.HasPrefix(c.Name, "mlkem") {
			continue
		}
		count[c.Name]++
		for _, p := range c.Properties {
			if p.Name == "qready:quantum" && p.Value != "hybrid" {
				t.Errorf("%s: quantum %q, want hybrid", c.Name, p.Value)
			}
			if p.Name == "qready:rules" {
				rules[c.Name] = p.Value
			}
		}
	}
	for _, name := range []string{"mlkem768nistp256-sha256", "mlkem1024nistp384-sha384"} {
		if count[name] != 1 {
			t.Errorf("%s: %d assets, want 1 (all: %v)", name, count[name], count)
		}
		if rules[name] != "QR600,QR807" {
			t.Errorf("%s: rules %q, want the lexical and identifier findings in one asset", name, rules[name])
		}
	}
}
