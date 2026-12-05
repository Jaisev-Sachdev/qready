// Package detecttest runs fixture cases (testdata/fixtures/<lang>/<case>/)
// against a detector and compares with the case's expected.json.
package detecttest

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/Jaisev-Sachdev/qready/internal/detect"
	"github.com/Jaisev-Sachdev/qready/internal/model"
)

// Expect is one expected finding. Params is compared only when set.
type Expect struct {
	RuleID    string `json:"rule_id"`
	Algorithm string `json:"algorithm"`
	Line      int    `json:"line"`
	Params    string `json:"params,omitempty"`
}

func (e Expect) key(withParams bool) string {
	k := fmt.Sprintf("%s|%s|%d", e.RuleID, e.Algorithm, e.Line)
	if withParams {
		k += "|" + e.Params
	}
	return k
}

// RunFixtures runs every case directory under root/lang.
func RunFixtures(t *testing.T, d detect.Detector, root, lang string, exts ...string) {
	t.Helper()
	base := filepath.Join(root, lang)
	cases, err := os.ReadDir(base)
	if err != nil {
		t.Fatalf("read fixtures: %v", err)
	}
	n := 0
	for _, c := range cases {
		if !c.IsDir() {
			continue
		}
		dir := filepath.Join(base, c.Name())
		t.Run(c.Name(), func(t *testing.T) {
			eb, err := os.ReadFile(filepath.Join(dir, "expected.json"))
			if err != nil {
				t.Fatalf("expected.json: %v", err)
			}
			var want []Expect
			if err := json.Unmarshal(eb, &want); err != nil {
				t.Fatalf("expected.json: %v", err)
			}
			files, _ := os.ReadDir(dir)
			var got []model.Finding
			for _, f := range files {
				ok := false
				for _, e := range exts {
					if strings.HasSuffix(f.Name(), e) {
						ok = true
					}
				}
				if !ok {
					continue
				}
				src, err := os.ReadFile(filepath.Join(dir, f.Name()))
				if err != nil {
					t.Fatal(err)
				}
				out, err := d.Detect(detect.Input{Rel: lang + "/" + c.Name() + "/" + f.Name(), Lang: lang, Src: src, Context: model.CtxProd})
				if err != nil && len(out.Findings) == 0 {
					t.Fatalf("detect %s: %v", f.Name(), err)
				}
				got = append(got, out.Findings...)
			}
			withParams := map[string]bool{}
			var wantKeys []string
			for _, w := range want {
				wantKeys = append(wantKeys, w.key(w.Params != ""))
				withParams[w.key(false)] = w.Params != ""
			}
			var gotKeys []string
			for _, g := range got {
				e := Expect{RuleID: g.RuleID, Algorithm: g.Algorithm, Line: g.Loc.StartLine, Params: g.Params}
				gotKeys = append(gotKeys, e.key(withParams[e.key(false)]))
			}
			sort.Strings(wantKeys)
			sort.Strings(gotKeys)
			if strings.Join(wantKeys, "\n") != strings.Join(gotKeys, "\n") {
				t.Errorf("findings mismatch\nwant:\n  %s\ngot:\n  %s", strings.Join(wantKeys, "\n  "), strings.Join(gotKeys, "\n  "))
			}
		})
		n++
	}
	if n == 0 {
		t.Fatalf("no fixture cases under %s", base)
	}
}
