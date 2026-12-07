package suppress

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Jaisev-Sachdev/qready/internal/lineindex"
	"github.com/Jaisev-Sachdev/qready/internal/model"
)

func TestInline(t *testing.T) {
	src := []byte("a := 1\n// qready:ignore QR201 reason=\"release key rotates yearly\"\nsig := ecdsa.Sign()\nk := rsa.Gen() // qready:ignore\nx := ecdh.P256() // qready:ignore QR999\n")
	if ok, r := Inline(lineindex.New(src), 3, "QR201"); !ok || r != "release key rotates yearly" {
		t.Errorf("line above: %v %q", ok, r)
	}
	if ok, _ := Inline(lineindex.New(src), 3, "QR101"); ok {
		t.Error("directive names QR201 only")
	}
	if ok, r := Inline(lineindex.New(src), 4, "QR110"); !ok || r != "inline qready:ignore" {
		t.Errorf("bare directive on same line: %v %q", ok, r)
	}
	if ok, _ := Inline(lineindex.New(src), 5, "QR101"); ok {
		t.Error("wrong rule id must not suppress")
	}
	if ok, _ := Inline(lineindex.New(src), 1, "QR101"); ok {
		t.Error("line 1 has no directive")
	}
	if ok, _ := Inline(lineindex.New(src), 99, "QR101"); ok {
		t.Error("out of range line")
	}
}

func TestConfig(t *testing.T) {
	dir := t.TempDir()
	cfg := "exclude_paths: [\"third_party/**\"]\nignore_rules: [QR203]\nignore:\n  - rule: QR201\n    path: \"tools/**\"\n    reason: dev tooling\n  - rule: \"*\"\n    path: \"examples/**\"\nmin_confidence: MEDIUM\n"
	if err := os.WriteFile(filepath.Join(dir, ".qready.yml"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	c, name, err := LoadConfig(dir)
	if err != nil || name != ".qready.yml" {
		t.Fatalf("load: %v %q", err, name)
	}
	cases := []struct {
		rule, file string
		want       bool
		reason     string
	}{
		{"QR203", "x.go", true, ".qready.yml ignore_rules"},
		{"QR201", "tools/gen/main.go", true, "dev tooling"},
		{"QR201", "cmd/main.go", false, ""},
		{"QR101", "examples/demo/main.go", true, ".qready.yml ignore"},
		{"QR101", "tools/x.go", false, ""},
	}
	for _, tc := range cases {
		f := &model.Finding{RuleID: tc.rule, Loc: model.Location{File: tc.file}}
		got, reason := c.Matches(f)
		if got != tc.want || reason != tc.reason {
			t.Errorf("%s %s: got %v %q, want %v %q", tc.rule, tc.file, got, reason, tc.want, tc.reason)
		}
	}
}

func TestConfigRejectsUnknownKeys(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, ".qready.yml"), []byte("ignore_rule: [QR203]\n"), 0o644)
	if _, _, err := LoadConfig(dir); err == nil {
		t.Fatal("typo'd key should be an error, not silently ignored")
	}
}

func TestConfigEmptyAndMissing(t *testing.T) {
	dir := t.TempDir()
	if c, name, err := LoadConfig(dir); err != nil || name != "" || c == nil {
		t.Fatalf("missing: %v %q", err, name)
	}
	_ = os.WriteFile(filepath.Join(dir, ".qready.yaml"), nil, 0o644)
	if _, name, err := LoadConfig(dir); err != nil || name != ".qready.yaml" {
		t.Fatalf("empty: %v %q", err, name)
	}
}

func FuzzInline(f *testing.F) {
	f.Add([]byte("// qready:ignore QR201 reason=\"x\"\ncode\n"), 2, "QR201")
	f.Add([]byte(""), 0, "")
	f.Add([]byte("\n\n\n"), -3, "QR1")
	f.Fuzz(func(t *testing.T, src []byte, n int, rule string) {
		_, _ = Inline(lineindex.New(src), n, rule)
	})
}

func TestConfigRefusesSymlinksAndHugeFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".qready.yml"), make([]byte, maxConfigBytes+1), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadConfig(dir); err == nil {
		t.Error("an oversized config should be an error")
	}

	dir = t.TempDir()
	target := filepath.Join(t.TempDir(), "cfg.yml")
	if err := os.WriteFile(target, []byte("ignore_rules: [QR203]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, ".qready.yml")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, _, err := LoadConfig(dir); err == nil {
		t.Error("a symlinked config must not be followed")
	}
}

func TestConfigNoLongerAcceptsFailOn(t *testing.T) {
	// fail_on was accepted but never used; --fail-on is a CLI/Action input
	// so that a pull request cannot relax its own gate.
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, ".qready.yml"), []byte("fail_on: none\n"), 0o644)
	if _, _, err := LoadConfig(dir); err == nil {
		t.Error("fail_on in .qready.yml should be rejected as an unknown key")
	}
}

// An XML comment on the line above suppresses, as in source files.
func TestInlineXMLComment(t *testing.T) {
	src := []byte("<md:KeyDescriptor>\n  <!-- qready:ignore QR803 reason=\"legacy IdP, removed in Q3\" -->\n  <md:EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#rsa-1_5\"/>\n</md:KeyDescriptor>\n")
	if ok, r := Inline(lineindex.New(src), 3, "QR803"); !ok || r != "legacy IdP, removed in Q3" {
		t.Errorf("XML comment above: %v %q", ok, r)
	}
	if ok, _ := Inline(lineindex.New(src), 3, "QR804"); ok {
		t.Error("directive names QR803 only")
	}
}
