package precision

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Jaisev-Sachdev/qready/internal/model"
	"github.com/Jaisev-Sachdev/qready/internal/testutil"
)

func fnd(rule, alg, file string, line int, tier model.Tier) model.Finding {
	return testutil.Finding(rule, alg, "", file, line, "go", tier, model.ConfHigh)
}

func TestComputeAndTable(t *testing.T) {
	a := fnd("QR101", "X25519", "a.go", 1, model.TierAST)
	b := fnd("QR100", "RSA", "b.go", 2, model.TierAST)
	c := fnd("QR201", "ECDSA", "c.go", 3, model.TierAST)
	d := fnd("QR201", "ECDSA", "d.c", 4, model.TierLexical)
	e := fnd("QR201", "Ed25519", "e.go", 5, model.TierAST)
	labels := []Label{
		{Fingerprint: a.Fingerprint, Label: "TP"},
		{Fingerprint: b.Fingerprint, Label: "FP"},
		{Fingerprint: c.Fingerprint, Label: "TP"},
		{Fingerprint: d.Fingerprint, Label: "unclear"},
		{Fingerprint: "gone", Label: "TP"},
	}
	// a appears twice (two scans of the same repo): counted once.
	rows := Compute(labels, []model.Finding{a, a, b, c, d, e})
	want := []Row{
		{Family: "QR1xx", Tier: "ast", TP: 1, FP: 1, Precision: 0.5},
		{Family: "QR2xx", Tier: "ast", TP: 1, Unlabeled: 1, Precision: 1},
		{Family: "QR2xx", Tier: "lexical", Unclear: 1, Precision: -1},
	}
	if len(rows) != len(want) {
		t.Fatalf("rows = %+v", rows)
	}
	for i := range want {
		if rows[i] != want[i] {
			t.Errorf("row %d = %+v, want %+v", i, rows[i], want[i])
		}
	}

	var buf bytes.Buffer
	WriteTable(&buf, rows)
	out := buf.String()
	for _, s := range []string{
		"| QR1xx | ast | 1 | 1 | 0 | 0 | 50.0% |",
		"| QR2xx | lexical | 0 | 0 | 1 | 0 | n/a |",
		"| **all** | | 2 | 1 | | | 66.7% |",
	} {
		if !strings.Contains(out, s) {
			t.Errorf("table missing %q:\n%s", s, out)
		}
	}

	um := Unmatched(labels, []model.Finding{a, b, c, d, e})
	if len(um) != 1 || um[0].Fingerprint != "gone" {
		t.Errorf("Unmatched = %+v, want the one stale label", um)
	}
}

func TestEmptyTable(t *testing.T) {
	var buf bytes.Buffer
	WriteTable(&buf, Compute(nil, nil))
	if !strings.Contains(buf.String(), "| **all** | | 0 | 0 | | | n/a |") {
		t.Errorf("empty table:\n%s", buf.String())
	}
}

func TestReadLabels(t *testing.T) {
	p := filepath.Join(t.TempDir(), "labels.jsonl")
	content := "// comment\n\n" +
		`{"fingerprint":"a","label":"tp"}` + "\n" +
		`{"fingerprint":"b","label":"Fp","reason":"name collision"}` + "\n" +
		`{"fingerprint":"c","label":"Unclear"}` + "\n"
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	ls, err := ReadLabels(p)
	if err != nil {
		t.Fatal(err)
	}
	got := []string{ls[0].Label, ls[1].Label, ls[2].Label}
	if strings.Join(got, ",") != "TP,FP,unclear" {
		t.Errorf("labels normalised to %v", got)
	}
	if err := os.WriteFile(p, []byte("{not json\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadLabels(p); err == nil || !strings.Contains(err.Error(), ":1:") {
		t.Errorf("bad line should report its line number, got %v", err)
	}
}

func TestReadFindings(t *testing.T) {
	dir := t.TempDir()
	a := fnd("QR101", "X25519", "a.go", 1, model.TierAST)
	hidden := fnd("QR201", "ECDSA", "a_test.go", 2, model.TierAST)
	hidden.Hidden, hidden.Context = true, model.CtxTest

	r := testutil.Result()
	r.Findings = []model.Finding{a, hidden}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	scanJSON := filepath.Join(dir, "scan.json")
	if err := os.WriteFile(scanJSON, b, 0o644); err != nil {
		t.Fatal(err)
	}
	line, _ := json.Marshal(map[string]any{"repo": "o__r", "findings": []model.Finding{a}})
	dataset := filepath.Join(dir, "data.jsonl")
	if err := os.WriteFile(dataset, append(append(line, '\n'), '\n'), 0o644); err != nil {
		t.Fatal(err)
	}

	fs, err := ReadFindings([]string{scanJSON, dataset})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 2 || fs[0].Fingerprint != a.Fingerprint || fs[1].Fingerprint != a.Fingerprint {
		t.Errorf("want the visible finding from the scan and the dataset line, got %d findings", len(fs))
	}
}
