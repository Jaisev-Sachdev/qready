package lexical

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"

	"github.com/Jaisev-Sachdev/qready/internal/detect"
	"github.com/Jaisev-Sachdev/qready/internal/model"
)

const fixtureRoot = "../../../testdata/fixtures"

type expected struct {
	RuleID    string `json:"rule_id"`
	Algorithm string `json:"algorithm"`
	Line      int    `json:"line"`
}

// TestFixtures runs the lexical detector over testdata/fixtures/<lang>/<case>/
// and compares (rule, algorithm, line) with the case's expected.json.
func TestFixtures(t *testing.T) {
	langs := []string{"c", "cpp", "javascript", "typescript"}
	cases := 0
	for _, lang := range langs {
		dirs, err := os.ReadDir(filepath.Join(fixtureRoot, lang))
		if err != nil {
			t.Fatalf("fixtures for %s: %v", lang, err)
		}
		for _, d := range dirs {
			if !d.IsDir() {
				continue
			}
			cases++
			dir := filepath.Join(fixtureRoot, lang, d.Name())
			t.Run(lang+"/"+d.Name(), func(t *testing.T) {
				checkFixture(t, lang, dir)
			})
		}
	}
	if cases < 20 {
		t.Errorf("only %d fixture cases found", cases)
	}
}

func checkFixture(t *testing.T, lang, dir string) {
	raw, err := os.ReadFile(filepath.Join(dir, "expected.json"))
	if err != nil {
		t.Fatal(err)
	}
	var want []expected
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatalf("expected.json: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	d := New(lang)
	var got []model.Finding
	sources := 0
	for _, e := range entries {
		if e.IsDir() || e.Name() == "expected.json" {
			continue
		}
		sources++
		src, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		rel := filepath.ToSlash(filepath.Join(filepath.Base(filepath.Dir(dir)), filepath.Base(dir), e.Name()))
		out, err := d.Detect(detect.Input{Rel: rel, Lang: lang, Src: src, Context: model.CtxProd})
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, out.Findings...)
	}
	if sources == 0 {
		t.Fatal("no source file in fixture")
	}
	g := make([]string, 0, len(got))
	for _, f := range got {
		g = append(g, fmt.Sprintf("%s %s %d", f.RuleID, f.Algorithm, f.Loc.StartLine))
	}
	w := make([]string, 0, len(want))
	for _, e := range want {
		w = append(w, fmt.Sprintf("%s %s %d", e.RuleID, e.Algorithm, e.Line))
	}
	sort.Strings(g)
	sort.Strings(w)
	if len(g) == 0 && len(w) == 0 {
		return
	}
	if !reflect.DeepEqual(g, w) {
		t.Errorf("findings mismatch\n got: %v\nwant: %v", g, w)
	}
}
