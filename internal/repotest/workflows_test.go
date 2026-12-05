// Package repotest checks repository-level invariants that are not Go code.
package repotest

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"gopkg.in/yaml.v3"
)

var pinned = regexp.MustCompile(`^[\w.-]+/[\w.-]+(/[\w./-]+)?@[0-9a-f]{40}$`)

// Every third-party action in our workflows and in the composite action is
// pinned to a full commit SHA (spec §12: least privilege, pinned actions).
func TestActionsPinnedBySHA(t *testing.T) {
	files, _ := filepath.Glob("../../.github/workflows/*.yml")
	files = append(files, "../../action/action.yml")
	if len(files) < 2 {
		t.Fatalf("expected workflow files, found %v", files)
	}
	for _, p := range files {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		var doc any
		if err := yaml.Unmarshal(b, &doc); err != nil {
			t.Fatalf("%s: invalid YAML: %v", p, err)
		}
		walk(doc, func(uses string) {
			if len(uses) > 1 && uses[0] == '.' {
				return // local action
			}
			if !pinned.MatchString(uses) {
				t.Errorf("%s: %q is not pinned to a commit SHA", filepath.Base(p), uses)
			}
		})
	}
}

func walk(v any, fn func(string)) {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if s, ok := val.(string); ok && k == "uses" {
				fn(s)
				continue
			}
			walk(val, fn)
		}
	case []any:
		for _, e := range x {
			walk(e, fn)
		}
	}
}

// The workflows grant write scopes only where a job needs them.
func TestDefaultPermissionsReadOnly(t *testing.T) {
	files, _ := filepath.Glob("../../.github/workflows/*.yml")
	for _, p := range files {
		b, _ := os.ReadFile(p)
		var doc struct {
			Permissions map[string]string `yaml:"permissions"`
		}
		if err := yaml.Unmarshal(b, &doc); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if len(doc.Permissions) != 1 || doc.Permissions["contents"] != "read" {
			t.Errorf("%s: top-level permissions should be {contents: read}, got %v", filepath.Base(p), doc.Permissions)
		}
	}
}
