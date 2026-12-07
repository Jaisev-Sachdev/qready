package sarif

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/Jaisev-Sachdev/qready/internal/model"
	"github.com/Jaisev-Sachdev/qready/internal/ruleset"
	"github.com/Jaisev-Sachdev/qready/internal/testutil"
)

const schemaID = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"

func schema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	fh, err := os.Open("../../../testdata/schemas/sarif-schema-2.1.0.json")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fh.Close() }()
	doc, err := jsonschema.UnmarshalJSON(fh)
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource(schemaID, doc); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile(schemaID)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSchemaValid(t *testing.T) {
	r := testutil.Result()
	r.Findings[3].Suppressed, r.Findings[3].SuppressReason = true, "accepted risk"
	var buf bytes.Buffer
	if err := Write(&buf, r, ruleset.Default(), Options{Category: "qready-test"}); err != nil {
		t.Fatal(err)
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if err := schema(t).Validate(inst); err != nil {
		t.Fatalf("SARIF does not validate: %v", err)
	}
	var log Log
	if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	run := log.Runs[0]
	if run.AutomationDetails.ID != "qready-test/" {
		t.Errorf("category = %q", run.AutomationDetails.ID)
	}
	levels := map[string]string{}
	for _, res := range run.Results {
		levels[res.RuleID] = res.Level
		if res.PartialFingerprints["qreadyFingerprint/v1"] == "" {
			t.Errorf("%s: missing fingerprint", res.RuleID)
		}
		if strings.Contains(res.Locations[0].PhysicalLocation.ArtifactLocation.URI, "_test.go") {
			t.Error("hidden test finding must not be emitted")
		}
	}
	for rule, want := range map[string]string{"QR301": "error", "QR201": "warning", "QR500": "note", "QR101": "error"} {
		if levels[rule] != want {
			t.Errorf("%s level = %q, want %q", rule, levels[rule], want)
		}
	}
	for _, res := range run.Results {
		if res.RuleID == "QR200" && len(res.Suppressions) != 1 {
			t.Error("suppressed finding should carry a SARIF suppression")
		}
	}
}

func TestTruncation(t *testing.T) {
	r := testutil.Result()
	base := r.Findings[1]
	r.Findings = nil
	for i := 0; i < MaxPerRule+10; i++ {
		f := base
		f.Loc.StartLine = i + 1
		f.Fingerprint = f.ComputeFingerprint() + string(rune('a'+i%26))
		r.Findings = append(r.Findings, f)
	}
	log := Build(r, ruleset.Default(), Options{})
	if got := len(log.Runs[0].Results); got != MaxPerRule {
		t.Fatalf("results = %d, want %d", got, MaxPerRule)
	}
	n := log.Runs[0].Invocations[0].ToolExecutionNotifications
	if len(n) != 1 || !strings.Contains(n[0].Message.Text, "truncated 10") {
		t.Fatalf("expected truncation notice, got %+v", n)
	}
}

func TestProbeFindingsExcluded(t *testing.T) {
	r := testutil.Result()
	f := r.Findings[0]
	f.RuleID, f.Loc = "QR300", model.Location{File: "tls://example.test:443"}
	r.Findings = append(r.Findings, f)
	for _, res := range Build(r, ruleset.Default(), Options{}).Runs[0].Results {
		if strings.HasPrefix(res.Locations[0].PhysicalLocation.ArtifactLocation.URI, "tls://") {
			t.Fatal("probe findings have no source location and must not be in SARIF")
		}
	}
}

// Artifact URIs are relative URI references: each path segment is
// percent-encoded, slashes are kept, the fingerprint is untouched.
func TestArtifactURIEncoded(t *testing.T) {
	for in, want := range map[string]string{
		"src/main.go":                 "src/main.go",
		"my dir/a#b%20c/package.json": "my%20dir/a%23b%2520c/package.json",
		"q?x/über.go":                 "q%3Fx/%C3%BCber.go",
		"a:b/c.go":                    "a%3Ab/c.go",
		"weird;name,x/[1]+@&=$.go":    "weird%3Bname%2Cx/%5B1%5D+@&=$.go",
	} {
		if got := relURI(in); got != want {
			t.Errorf("relURI(%q) = %q, want %q", in, got, want)
		}
	}
	r := testutil.Result()
	f := r.Findings[0]
	f.Loc.File = "my dir/a#b%20c/package.json"
	r.Findings = []model.Finding{f}
	res := Build(r, ruleset.Default(), Options{}).Runs[0].Results
	if len(res) != 1 {
		t.Fatalf("results = %d", len(res))
	}
	if uri := res[0].Locations[0].PhysicalLocation.ArtifactLocation.URI; uri != "my%20dir/a%23b%2520c/package.json" {
		t.Errorf("uri = %q", uri)
	}
	if res[0].PartialFingerprints["qreadyFingerprint/v1"] != f.Fingerprint {
		t.Error("partialFingerprints must stay the finding's fingerprint")
	}
	var buf bytes.Buffer
	if err := Write(&buf, r, ruleset.Default(), Options{}); err != nil {
		t.Fatal(err)
	}
	var doc any
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if err := schema(t).Validate(doc); err != nil {
		t.Errorf("schema: %v", err)
	}
}

// Identifier findings are notes that say which registry and value they
// found, and the log stays schema-valid.
func TestIdentifierProperties(t *testing.T) {
	r := testutil.Result()
	f := model.Finding{RuleID: "QR801", Algorithm: "RSA", Params: "RS256", Role: model.RoleSIG, Tier: model.TierIdentifier,
		Confidence: model.ConfHigh, Context: model.CtxProd, Fingerprint: "abc",
		Loc:        model.Location{File: "jose/Algorithm.java", StartLine: 3, StartCol: 18, Snippet: `String RS256 = "RS256";`},
		Identifier: &model.IdentifierInfo{Namespace: "jose", Value: "RS256", Name: "RS256", Evidence: "registry"}}
	if err := ruleset.Default().Apply(&f); err != nil {
		t.Fatal(err)
	}
	r.Findings = append(r.Findings, f)
	log := Build(r, ruleset.Default(), Options{})
	var got *Result
	for i, res := range log.Runs[0].Results {
		if res.RuleID == "QR801" {
			got = &log.Runs[0].Results[i]
		}
	}
	if got == nil {
		t.Fatal("no QR801 result")
	}
	if got.Level != "note" || got.Properties["identifier"] != "RS256" || got.Properties["identifierNamespace"] != "jose" ||
		got.Properties["identifierEvidence"] != "registry" || got.Properties["tier"] != "identifier" {
		t.Errorf("result: level %s properties %v", got.Level, got.Properties)
	}
	var buf bytes.Buffer
	if err := Write(&buf, r, ruleset.Default(), Options{}); err != nil {
		t.Fatal(err)
	}
	var doc any
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if err := schema(t).Validate(doc); err != nil {
		t.Errorf("SARIF with identifiers is not schema-valid: %v", err)
	}
}
