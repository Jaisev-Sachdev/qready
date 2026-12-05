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
