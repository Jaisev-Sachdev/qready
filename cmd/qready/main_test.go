package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sample = "../../testdata/e2e/sample"

func cli(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(context.Background(), args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestVersionAndHelp(t *testing.T) {
	if code, out, _ := cli(t, "version"); code != 0 || !strings.Contains(out, "detectors:") {
		t.Fatalf("version: %d %q", code, out)
	}
	if code, _, _ := cli(t); code != 2 {
		t.Fatalf("no args should be a usage error, got %d", code)
	}
	if code, _, _ := cli(t, "frobnicate"); code != 2 {
		t.Fatalf("unknown command should exit 2, got %d", code)
	}
}

func TestScanUsageErrors(t *testing.T) {
	cases := [][]string{
		{"scan", sample, "--fail-on", "sometimes"},
		{"scan", sample, "--format", "json", "--format", "sarif"}, // needs --out-dir
		{"scan", sample, "--format", "pdf"},
		{"scan", sample, "--cbom-version", "1.5"},
		{"scan", sample, "--min-confidence", "very"},
		{"scan", "https://github.com/example/repo", "--offline"},
		{"scan", sample, "--offline", "--tls-target", "localhost"},
		{"scan", sample, "other"},
	}
	for _, args := range cases {
		if code, _, _ := cli(t, args...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
}

func TestScanOutputsAndExitCodes(t *testing.T) {
	dir := t.TempDir()
	ghOut := filepath.Join(dir, "gh_output")
	code, stdout, _ := cli(t, "scan", sample, "--format", "text", "--format", "json", "--format", "sarif",
		"--format", "cbom", "--format", "html", "--format", "markdown",
		"--out-dir", dir, "--badge", filepath.Join(dir, "badge.svg"), "--github-output", ghOut, "--no-color")
	if code != 0 {
		t.Fatalf("default --fail-on is none, so exit should be 0, got %d", code)
	}
	if !strings.Contains(stdout, "KEY EXCHANGE") {
		t.Errorf("text summary missing from stdout")
	}
	for _, name := range []string{"qready.json", "qready.sarif", "qready.cdx.json", "qready-report.html", "qready-summary.md", "badge.svg"} {
		if st, err := os.Stat(filepath.Join(dir, name)); err != nil || st.Size() == 0 {
			t.Errorf("%s not written: %v", name, err)
		}
	}
	var r struct {
		SchemaVersion string `json:"schema_version"`
		Score         struct {
			Score int `json:"score"`
		} `json:"score"`
	}
	b, _ := os.ReadFile(filepath.Join(dir, "qready.json"))
	if err := json.Unmarshal(b, &r); err != nil || r.SchemaVersion != "1" {
		t.Fatalf("json: %v %+v", err, r)
	}
	gh, _ := os.ReadFile(ghOut)
	for _, want := range []string{"score=", "new-findings=", "sarif-path=" + filepath.Join(dir, "qready.sarif")} {
		if !strings.Contains(string(gh), want) {
			t.Errorf("github output missing %q:\n%s", want, gh)
		}
	}

	if code, _, _ := cli(t, "scan", sample, "--fail-on", "hndl", "--no-color"); code != 1 {
		t.Errorf("--fail-on hndl: sample has HNDL findings, want exit 1, got %d", code)
	}
	if code, _, _ := cli(t, "scan", sample, "--fail-on", "new", "--baseline", filepath.Join(dir, "qready.json"), "--no-color"); code != 0 {
		t.Errorf("--fail-on new against its own baseline must pass, got %d", code)
	}
	if code, _, _ := cli(t, "scan", sample, "--fail-on", "any", "--no-repo-config", "--no-color"); code != 1 {
		t.Errorf("--fail-on any: want 1, got %d", code)
	}
}

func TestSingleFormatToStdout(t *testing.T) {
	code, stdout, stderr := cli(t, "scan", sample, "--format", "sarif", "--no-color")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	var v map[string]any
	if err := json.Unmarshal([]byte(stdout), &v); err != nil {
		t.Fatalf("stdout must be pure SARIF when it is the only output: %v", err)
	}
	if !strings.Contains(stderr, "KEY EXCHANGE") {
		t.Error("human summary should move to stderr when stdout carries the machine format")
	}
}

func TestDiffAndRules(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a.json")
	if code, _, _ := cli(t, "scan", sample, "--format", "json", "--out", a, "--no-color"); code != 0 {
		t.Fatal("scan failed")
	}
	b := filepath.Join(dir, "b.json")
	if code, _, _ := cli(t, "scan", sample, "--format", "json", "--out", b, "--no-repo-config", "--no-color"); code != 0 {
		t.Fatal("scan failed")
	}
	code, out, _ := cli(t, "diff", a, b)
	if code != 0 || !strings.Contains(out, "new 2") {
		t.Errorf("diff: ignoring repo config un-suppresses 2 findings, got %d %q", code, out)
	}
	code, out, _ = cli(t, "rules", "--format", "markdown")
	if code != 0 || !strings.Contains(out, "QR100") || !strings.Contains(out, "QR602") {
		t.Errorf("rules markdown: %d", code)
	}
	code, out, _ = cli(t, "rules", "--format", "json")
	var doc struct {
		Rules []map[string]any `json:"rules"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &doc) != nil || len(doc.Rules) < 30 {
		t.Errorf("rules json: %d, %d rules", code, len(doc.Rules))
	}
}

// A --tls-target that cannot be measured must not let CI pass silently.
func TestFailedTLSTargetIsAToolError(t *testing.T) {
	cfg := t.TempDir() // keep the first-use marker out of the real config dir
	for _, k := range []string{"XDG_CONFIG_HOME", "AppData", "HOME"} {
		t.Setenv(k, cfg)
	}
	// Port 1 on loopback: refused locally, nothing leaves the machine.
	dir := t.TempDir()
	code, _, errb := cli(t, "scan", sample, "--tls-target", "127.0.0.1:1", "--no-color", "--format", "json", "--out-dir", dir)
	if code != 2 || !strings.Contains(errb, "1 of 1 endpoint probes failed") {
		t.Errorf("scan: exit %d, stderr %q", code, errb)
	}
	b, err := os.ReadFile(filepath.Join(dir, "qready.json"))
	if err != nil || !bytes.Contains(b, []byte("endpoint not measured")) {
		t.Errorf("the report should still be written, with a note: %v", err)
	}
	if code, _, errb := cli(t, "tls", "127.0.0.1:1", "--timeout", "3s"); code != 2 || !strings.Contains(errb, "could not be probed") {
		t.Errorf("tls: exit %d, stderr %q", code, errb)
	}
}

func TestPrecisionReportsUnmatchedLabels(t *testing.T) {
	dir := t.TempDir()
	scanOut := filepath.Join(dir, "scan.json")
	if code, _, errb := cli(t, "scan", sample, "--format", "json", "--out", scanOut); code != 0 {
		t.Fatalf("scan: exit %d: %s", code, errb)
	}
	labels := filepath.Join(dir, "labels.jsonl")
	line := `{"fingerprint":"0000000000000000","label":"TP","reason":"gone","labeller":"test"}` + "\n"
	if err := os.WriteFile(labels, []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errb := cli(t, "precision", "--labels", labels, scanOut)
	if code != 0 {
		t.Fatalf("precision: exit %d: %s", code, errb)
	}
	if !strings.Contains(errb, "1 labels matched no finding") || strings.Contains(out, "matched no finding") {
		t.Errorf("unmatched-label warning belongs on stderr; stdout %q stderr %q", out, errb)
	}
}

// With SOURCE_DATE_EPOCH set, two scans of the same tree give byte-identical
// CBOMs (the timestamp is the only run-dependent field).
func TestSourceDateEpochMakesOutputReproducible(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "1764849600") // 2025-12-04T12:00:00Z
	var outs [2]string
	for i := range outs {
		code, stdout, stderr := cli(t, "scan", sample, "--format", "cbom", "--cbom-version", "1.7", "--workers", []string{"1", "8"}[i])
		if code != 0 {
			t.Fatalf("exit %d: %s", code, stderr)
		}
		outs[i] = stdout
	}
	if outs[0] != outs[1] {
		t.Fatal("CBOM differs between runs with the same SOURCE_DATE_EPOCH")
	}
	if !strings.Contains(outs[0], `"timestamp": "2025-12-04T12:00:00Z"`) {
		t.Error("CBOM timestamp should come from SOURCE_DATE_EPOCH")
	}

	for _, bad := range []string{"yesterday", "-1", "1.5"} {
		t.Setenv("SOURCE_DATE_EPOCH", bad)
		code, _, stderr := cli(t, "scan", sample, "--format", "json")
		if code != 2 || !strings.Contains(stderr, "SOURCE_DATE_EPOCH") {
			t.Errorf("SOURCE_DATE_EPOCH=%q: exit %d, stderr %q; want a usage error", bad, code, stderr)
		}
	}
}

func TestProfilesCommandAndFlag(t *testing.T) {
	for _, f := range []string{"text", "markdown", "json"} {
		code, stdout, stderr := cli(t, "profiles", "--format", f)
		if code != 0 || !strings.Contains(stdout, "cnsa2") {
			t.Errorf("profiles --format %s: exit %d, stderr %q", f, code, stderr)
		}
	}
	code, _, stderr := cli(t, "scan", sample, "--profile", "bogus")
	if code != 2 || !strings.Contains(stderr, "qready profiles") {
		t.Errorf("bad --profile: exit %d, stderr %q", code, stderr)
	}
	code, stdout, stderr := cli(t, "scan", sample, "--profile", "asd", "--format", "json")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	var v struct {
		Profile struct {
			ID string `json:"id"`
		} `json:"profile"`
	}
	if err := json.Unmarshal([]byte(stdout), &v); err != nil || v.Profile.ID != "asd" {
		t.Errorf("JSON profile = %+v (%v)", v.Profile, err)
	}
	if !strings.Contains(stderr, "PROFILE asd") {
		t.Error("text summary should show the profile")
	}
}

// docs/rules.md and docs/profiles.md are generated; they must not drift
// from the embedded data.
func TestGeneratedDocsCurrent(t *testing.T) {
	for cmd, path := range map[string]string{"rules": "../../docs/rules.md", "profiles": "../../docs/profiles.md"} {
		code, stdout, stderr := cli(t, cmd, "--format", "markdown")
		if code != 0 {
			t.Fatalf("%s: exit %d: %s", cmd, code, stderr)
		}
		want, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if strings.ReplaceAll(string(want), "\r\n", "\n") != stdout {
			t.Errorf("%s is stale: run `go run ./cmd/qready %s --format markdown > %s`", path, cmd, strings.TrimPrefix(path, "../../"))
		}
	}
}
