package cbom

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/Jaisev-Sachdev/qready/internal/model"
)

var update = flag.Bool("update", false, "rewrite golden files")

// schemaDir is the repo-level testdata/schemas directory.
var schemaDir = filepath.Join("..", "..", "..", "testdata", "schemas")

func compileCycloneDX(t *testing.T, version string) *jsonschema.Schema {
	t.Helper()
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	files := []string{"spdx.schema.json", "jsf-0.82.schema.json", "bom-" + version + ".schema.json"}
	if version == Spec17 {
		files = append(files, "cryptography-defs.schema.json")
	}
	for _, name := range files {
		fh, err := os.Open(filepath.Join(schemaDir, name))
		if err != nil {
			t.Fatalf("open schema %s: %v", name, err)
		}
		doc, err := jsonschema.UnmarshalJSON(fh)
		_ = fh.Close()
		if err != nil {
			t.Fatalf("parse schema %s: %v", name, err)
		}
		if err := c.AddResource("http://cyclonedx.org/schema/"+name, doc); err != nil {
			t.Fatalf("add schema %s: %v", name, err)
		}
	}
	sch, err := c.Compile("http://cyclonedx.org/schema/bom-" + version + ".schema.json")
	if err != nil {
		t.Fatalf("compile schema %s: %v", version, err)
	}
	return sch
}

func validate(t *testing.T, sch *jsonschema.Schema, out []byte) {
	t.Helper()
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(out))
	if err != nil {
		t.Fatalf("output is not JSON: %v", err)
	}
	if err := sch.Validate(inst); err != nil {
		t.Fatalf("schema validation failed:\n%v", err)
	}
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("missing golden %s (run go test -update): %v", path, err)
	}
	want = bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n"))
	if !bytes.Equal(got, want) {
		t.Errorf("%s differs from golden; run `go test ./internal/report/cbom/ -update` and review the diff", name)
	}
}

func TestSchemaValid(t *testing.T) {
	for _, v := range []string{Spec16, Spec17} {
		t.Run(v, func(t *testing.T) {
			out, err := Marshal(fixtureResult(), v)
			if err != nil {
				t.Fatal(err)
			}
			validate(t, compileCycloneDX(t, v), out)
			golden(t, "cbom-"+v+".json", out)
		})
	}
}

// TestSchemaRejectsInvalid proves the validation is not vacuous.
func TestSchemaRejectsInvalid(t *testing.T) {
	out, err := Marshal(fixtureResult(), Spec16)
	if err != nil {
		t.Fatal(err)
	}
	bad := bytes.Replace(out, []byte(`"primitive": "kem"`), []byte(`"primitive": "lattice"`), 1)
	if bytes.Equal(bad, out) {
		t.Fatal("fixture has no kem primitive to corrupt")
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(bad))
	if err != nil {
		t.Fatal(err)
	}
	if err := compileCycloneDX(t, Spec16).Validate(inst); err == nil {
		t.Fatal("schema accepted an invalid primitive")
	}
}

func TestEmptyResultValid(t *testing.T) {
	r := &model.Result{Tool: model.ToolInfo{Name: "qready", Version: "0.1.0"}, Target: model.Target{Name: "empty"}}
	for _, v := range []string{Spec16, Spec17} {
		out, err := Marshal(r, v)
		if err != nil {
			t.Fatal(err)
		}
		validate(t, compileCycloneDX(t, v), out)
	}
}

func TestDeterministic(t *testing.T) {
	a, _ := Marshal(fixtureResult(), "")
	b, _ := Marshal(fixtureResult(), "")
	if !bytes.Equal(a, b) {
		t.Fatal("two renders of the same result differ")
	}
	// Reordering the input findings must not change the output.
	r := fixtureResult()
	for i, j := 0, len(r.Findings)-1; i < j; i, j = i+1, j-1 {
		r.Findings[i], r.Findings[j] = r.Findings[j], r.Findings[i]
	}
	c, _ := Marshal(r, "")
	if !bytes.Equal(a, c) {
		t.Fatal("output depends on finding order")
	}
}

func TestUnsupportedVersion(t *testing.T) {
	if _, err := Marshal(fixtureResult(), "1.5"); err == nil {
		t.Fatal("expected error for 1.5")
	}
}

type doc struct {
	SerialNumber string `json:"serialNumber"`
	Components   []struct {
		Type             string `json:"type"`
		BOMRef           string `json:"bom-ref"`
		Name             string `json:"name"`
		Purl             string `json:"purl"`
		CryptoProperties *struct {
			AssetType           string `json:"assetType"`
			AlgorithmProperties *struct {
				Primitive                string   `json:"primitive"`
				AlgorithmFamily          string   `json:"algorithmFamily"`
				Curve                    string   `json:"curve"`
				EllipticCurve            string   `json:"ellipticCurve"`
				ParameterSetIdentifier   string   `json:"parameterSetIdentifier"`
				CryptoFunctions          []string `json:"cryptoFunctions"`
				ClassicalSecurityLevel   *int     `json:"classicalSecurityLevel"`
				NISTQuantumSecurityLevel *int     `json:"nistQuantumSecurityLevel"`
			} `json:"algorithmProperties"`
		} `json:"cryptoProperties"`
		Evidence *struct {
			Occurrences []struct {
				Location string `json:"location"`
				Line     int    `json:"line"`
			} `json:"occurrences"`
		} `json:"evidence"`
	} `json:"components"`
	Dependencies []struct {
		Ref       string   `json:"ref"`
		DependsOn []string `json:"dependsOn"`
		Provides  []string `json:"provides"`
	} `json:"dependencies"`
}

func parse(t *testing.T, v string) doc {
	t.Helper()
	out, err := Marshal(fixtureResult(), v)
	if err != nil {
		t.Fatal(err)
	}
	var d doc
	if err := json.Unmarshal(out, &d); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestContent(t *testing.T) {
	d := parse(t, Spec16)
	byName := map[string]int{}
	for i, c := range d.Components {
		byName[c.Name] = i
	}

	// Suppressed finding (ECDH P-384) must not appear.
	if _, ok := byName["ECDH (P-384)"]; ok {
		t.Error("suppressed finding leaked into the CBOM")
	}
	// X25519: two code occurrences from Lines, plus the probe's negotiated
	// group merged into the same asset.
	x := d.Components[mustIdx(t, byName, "X25519")]
	if x.Evidence == nil || len(x.Evidence.Occurrences) != 3 ||
		x.Evidence.Occurrences[1].Line != 77 || x.Evidence.Occurrences[2].Location != "tls://example.com:443" {
		t.Errorf("X25519 occurrences = %+v", x.Evidence)
	}
	ap := x.CryptoProperties.AlgorithmProperties
	if ap.Primitive != "key-agree" || ap.Curve != "other/Curve25519" || *ap.NISTQuantumSecurityLevel != 0 {
		t.Errorf("X25519 props = %+v", ap)
	}
	// ML-KEM-768: kem, level 3, parameter set 768, keygen.
	m := d.Components[mustIdx(t, byName, "ML-KEM-768")].CryptoProperties.AlgorithmProperties
	if m.Primitive != "kem" || m.ParameterSetIdentifier != "768" || *m.NISTQuantumSecurityLevel != 3 || m.CryptoFunctions[0] != "keygen" {
		t.Errorf("ML-KEM props = %+v", m)
	}
	// RSA-2048 key pair: classical level 112 (SP 800-57).
	r := d.Components[mustIdx(t, byName, "RSA-2048")].CryptoProperties.AlgorithmProperties
	if r.ClassicalSecurityLevel == nil || *r.ClassicalSecurityLevel != 112 {
		t.Errorf("RSA-2048 classical level = %v", r.ClassicalSecurityLevel)
	}
	// Code-level X.509 is a certificate asset.
	if c := d.Components[mustIdx(t, byName, "X.509")]; c.CryptoProperties.AssetType != "certificate" {
		t.Errorf("X.509 asset type = %s", c.CryptoProperties.AssetType)
	}
	// purls.
	wantPurls := map[string]bool{
		"pkg:golang/github.com/golang-jwt/jwt/v5@v5.2.1": true,
		"pkg:npm/%40noble/curves@1.4.0":                  true,
		"pkg:pypi/cryptography@42.0.5":                   true,
		"pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78": true,
		"pkg:cargo/rustls@0.23.5":                        true,
	}
	for _, c := range d.Components {
		if c.Type == "library" {
			if !wantPurls[c.Purl] {
				t.Errorf("unexpected purl %q", c.Purl)
			}
			delete(wantPurls, c.Purl)
		}
	}
	if len(wantPurls) > 0 {
		t.Errorf("missing purls: %v", wantPurls)
	}
	// golang-jwt provides RSA/ECDSA/Ed25519 assets.
	var prov []string
	for _, dep := range d.Dependencies {
		if strings.Contains(dep.Ref, "golang-jwt") {
			prov = dep.Provides
		}
	}
	if len(prov) < 3 {
		t.Errorf("golang-jwt provides = %v", prov)
	}
	// Probe: protocol + 2 certificates + 2 public keys.
	types := map[string]int{}
	for _, c := range d.Components {
		if c.CryptoProperties != nil {
			types[c.CryptoProperties.AssetType]++
		}
	}
	if types["protocol"] != 1 || types["certificate"] != 3 || types["related-crypto-material"] != 2 {
		t.Errorf("asset types = %v", types)
	}
	if !strings.HasPrefix(d.SerialNumber, "urn:uuid:") {
		t.Errorf("serial = %s", d.SerialNumber)
	}
}

func TestContent17(t *testing.T) {
	d := parse(t, Spec17)
	for _, c := range d.Components {
		if c.CryptoProperties == nil || c.CryptoProperties.AlgorithmProperties == nil {
			continue
		}
		ap := c.CryptoProperties.AlgorithmProperties
		if ap.Curve != "" {
			t.Errorf("%s: 1.7 output uses deprecated curve", c.Name)
		}
		switch c.Name {
		case "X25519":
			if ap.EllipticCurve != "other/Curve25519" || ap.AlgorithmFamily != "ECDH" {
				t.Errorf("X25519 1.7 props = %+v", ap)
			}
		case "ECDSA (P-256)":
			if ap.EllipticCurve != "nist/P-256" || ap.AlgorithmFamily != "ECDSA" {
				t.Errorf("ECDSA 1.7 props = %+v", ap)
			}
		case "RSA (RS256)":
			if ap.AlgorithmFamily != "RSASSA-PKCS1" {
				t.Errorf("RS256 family = %q", ap.AlgorithmFamily)
			}
		}
	}
}

// A library component provides only the algorithms of the findings in its
// own manifest directories: svc-a's x/crypto v0.20.0 (classical) must not
// list svc-b's v0.40.0 ML-KEM support.
func TestProvidesPerDirectory(t *testing.T) {
	dep := func(rule, alg, file, ver string) model.Finding {
		return model.Finding{RuleID: rule, Algorithm: alg, Tier: model.TierDependency, Symbol: "go:golang.org/x/crypto",
			Params: ver, Loc: model.Location{File: file, StartLine: 5}, Context: model.CtxProd}
	}
	r := &model.Result{
		SchemaVersion: model.SchemaVersion,
		Findings: []model.Finding{
			dep("QR401", "X25519/Ed25519", "svc-a/go.mod", "v0.20.0"),
			dep("QR402", "mlkem768x25519-sha256", "svc-b/go.mod", "v0.40.0"),
		},
		Dependencies: []model.Dependency{
			{Ecosystem: "go", Name: "golang.org/x/crypto", Version: "v0.20.0", Manifest: "svc-a/go.mod", Line: 5, Direct: true},
			{Ecosystem: "go", Name: "golang.org/x/crypto", Version: "v0.40.0", Manifest: "svc-b/go.mod", Line: 5, Direct: true},
		},
	}
	out, err := Marshal(r, Spec16)
	if err != nil {
		t.Fatal(err)
	}
	var d doc
	if err := json.Unmarshal(out, &d); err != nil {
		t.Fatal(err)
	}
	refName := map[string]string{}
	for _, c := range d.Components {
		refName[c.BOMRef] = c.Name
	}
	prov := map[string][]string{}
	for _, dep := range d.Dependencies {
		for _, p := range dep.Provides {
			prov[dep.Ref] = append(prov[dep.Ref], refName[p])
		}
	}
	for ref, names := range prov {
		joined := strings.Join(names, ",")
		switch {
		case strings.Contains(ref, "v0.20.0") && strings.Contains(joined, "mlkem"):
			t.Errorf("v0.20.0 provides %v", names)
		case strings.Contains(ref, "v0.40.0") && !strings.Contains(joined, "mlkem"):
			t.Errorf("v0.40.0 provides %v, want the ML-KEM hybrid", names)
		}
	}
	if len(prov) != 2 {
		t.Errorf("provides = %v, want entries for both versions", prov)
	}
}

func mustIdx(t *testing.T, m map[string]int, name string) int {
	t.Helper()
	i, ok := m[name]
	if !ok {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		t.Fatalf("component %q not found; have %v", name, keys)
	}
	return i
}
