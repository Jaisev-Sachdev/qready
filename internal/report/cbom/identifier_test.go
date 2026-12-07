package cbom

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Jaisev-Sachdev/qready/internal/algid"
	"github.com/Jaisev-Sachdev/qready/internal/model"
	"github.com/Jaisev-Sachdev/qready/internal/ruleset"
)

func identifierResult(t *testing.T) *model.Result {
	t.Helper()
	files := []struct{ rel, lang, src string }{
		{"jose/Algorithm.java", "java", "interface Algorithm {\n    String RS256 = \"RS256\";\n    String ES256 = \"ES256\";\n}\n"},
		{"web/register.js", "javascript", "const pubKeyCredParams = [\n  { type: \"public-key\", alg: -257 },\n  { type: \"public-key\", alg: -48 },\n];\n"},
		{"saml/Enc.java", "java", "class Enc {\n  static final String M = \"http://www.w3.org/2001/04/xmlenc#rsa-1_5\";\n}\n"},
		{"ignored/Alg.java", "java", "interface Alg {\n    String PS256 = \"PS256\";\n}\n"},
	}
	r := &model.Result{
		Tool:     model.ToolInfo{Name: "qready", Version: "test"},
		Target:   model.Target{Name: "repo"},
		ScanTime: time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC),
	}
	rs := ruleset.Default()
	for _, f := range files {
		src := []byte(f.src)
		for _, fi := range algid.Findings(f.rel, f.lang, src, algid.Inspect(f.lang, src)) {
			fi.Context = model.CtxProd
			if err := rs.Apply(&fi); err != nil {
				t.Fatal(err)
			}
			if strings.HasPrefix(f.rel, "ignored/") {
				fi.Suppressed = true
			}
			r.Findings = append(r.Findings, fi)
		}
	}
	// A go-jose signing call the AST tier reports for the same algorithm.
	call := model.Finding{RuleID: "QR200", Algorithm: "RSA", Params: "RS256", Symbol: "jose.NewSigner", Role: model.RoleSIG,
		Tier: model.TierAST, Confidence: model.ConfHigh, Context: model.CtxProd, Language: "go",
		Loc: model.Location{File: "svc/token.go", StartLine: 12, EndLine: 12, Snippet: "jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: k}, nil)"}}
	if err := rs.Apply(&call); err != nil {
		t.Fatal(err)
	}
	r.Findings = append(r.Findings, call)
	return r
}

// Identifiers join the asset of the algorithm they name: a JOSE RS256
// constant, a COSE -257 and a go-jose signing call are one RSA (RS256)
// asset with three occurrences.
func TestIdentifierAssets(t *testing.T) {
	r := identifierResult(t)
	for _, v := range []string{Spec16, Spec17} {
		t.Run(v, func(t *testing.T) {
			out, err := Marshal(r, v)
			if err != nil {
				t.Fatal(err)
			}
			validate(t, compileCycloneDX(t, v), out)
			var d struct {
				Components []jsonComp `json:"components"`
				Citations  []citation `json:"citations"`
			}
			if err := json.Unmarshal(out, &d); err != nil {
				t.Fatal(err)
			}
			byName := map[string]jsonComp{}
			for _, c := range d.Components {
				byName[c.Name] = c
			}

			rs256, ok := byName["RSA (RS256)"]
			if !ok || rs256.CryptoProperties.AssetType != "algorithm" {
				t.Fatalf("no RSA (RS256) asset: %+v", d.Components)
			}
			if got := rs256.prop("qready:identifiers"); got != "cose:-257,jose:RS256" {
				t.Errorf("RS256 identifiers %q", got)
			}
			if got := rs256.prop("qready:rules"); got != "QR200,QR801,QR805" {
				t.Errorf("RS256 rules %q", got)
			}
			var locs []string
			for _, o := range rs256.Evidence.Occurrences {
				locs = append(locs, o.Location)
			}
			if !slices.Equal(locs, []string{"jose/Algorithm.java", "svc/token.go", "web/register.js"}) {
				t.Errorf("RS256 occurrences %v", locs)
			}

			// A post-quantum identifier is a post-quantum asset.
			pq, ok := byName["ML-DSA-44"]
			if !ok || pq.prop("qready:quantum") != "pq" || pq.prop("qready:identifiers") != "cose:-48" {
				t.Errorf("ML-DSA-44 asset: %+v", pq)
			}
			// XML Encryption key transport is an RSA asset with its URI.
			if enc := byName["RSA (rsa-1_5)"]; enc.prop("qready:identifiers") != "xmlenc:http://www.w3.org/2001/04/xmlenc#rsa-1_5" {
				t.Errorf("rsa-1_5 asset: %+v", enc)
			}
			// Suppressed identifiers stay out.
			if _, ok := byName["RSA (PS256)"]; ok {
				t.Error("a suppressed identifier reached the CBOM")
			}
			// Assets with no identifier carry no identifier property.
			if es := byName["ECDSA (ES256)"]; es.prop("qready:identifiers") != "jose:ES256" {
				t.Errorf("ES256 asset: %+v", es)
			}

			if v == Spec17 {
				found := false
				for _, c := range d.Citations {
					if strings.HasPrefix(c.Note, "Found as an algorithm identifier") {
						found = len(c.Pointers) >= 4
					}
				}
				if !found {
					t.Errorf("no citation for identifier assets: %+v", d.Citations)
				}
			}
		})
	}
}

// The NIST-curve ML-KEM SSH methods are hybrids, not pure ML-KEM: each is
// its own asset, marked hybrid.
func TestSSHHybridIdentifierAssets(t *testing.T) {
	src := []byte("package kex\n\nvar Kex = []string{\"mlkem768nistp256-sha256\", \"mlkem1024nistp384-sha384\"}\n")
	r := &model.Result{Tool: model.ToolInfo{Name: "qready", Version: "test"}, Target: model.Target{Name: "repo"},
		ScanTime: time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)}
	rs := ruleset.Default()
	for _, fi := range algid.Findings("kex/kex.go", "go", src, algid.Inspect("go", src)) {
		fi.Context = model.CtxProd
		if err := rs.Apply(&fi); err != nil {
			t.Fatal(err)
		}
		r.Findings = append(r.Findings, fi)
	}
	out, err := Marshal(r, Spec16)
	if err != nil {
		t.Fatal(err)
	}
	var d struct {
		Components []jsonComp `json:"components"`
	}
	if err := json.Unmarshal(out, &d); err != nil {
		t.Fatal(err)
	}
	byName := map[string]jsonComp{}
	for _, c := range d.Components {
		byName[c.Name] = c
	}
	for _, name := range []string{"mlkem768nistp256-sha256", "mlkem1024nistp384-sha384"} {
		if c, ok := byName[name]; !ok || c.prop("qready:quantum") != "hybrid" {
			t.Errorf("%s asset: %+v (all: %v)", name, c, slices.Collect(maps.Keys(byName)))
		}
	}
	for name := range byName {
		if strings.HasPrefix(name, "ML-KEM") {
			t.Errorf("a hybrid SSH method became a pure ML-KEM asset: %s", name)
		}
	}
}
