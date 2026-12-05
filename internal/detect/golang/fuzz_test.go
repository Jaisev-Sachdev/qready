package golang

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Jaisev-Sachdev/qready/internal/detect"
	"github.com/Jaisev-Sachdev/qready/internal/model"
)

// FuzzDetect: arbitrary (often unparseable) Go source must never panic, and
// every finding must point inside the file.
func FuzzDetect(f *testing.F) {
	seeds, _ := filepath.Glob("../../../testdata/fixtures/go/*/*.go")
	for _, s := range seeds {
		if b, err := os.ReadFile(s); err == nil {
			f.Add(b)
		}
	}
	f.Add([]byte("package p\nimport r \"crypto/rsa\"\nvar _ = r.GenerateKey"))
	f.Add([]byte("package p\nimport \"crypto/tls\"\nvar c = tls.Config{CurvePreferences: nil}"))
	f.Fuzz(func(t *testing.T, src []byte) {
		out, _ := Detector{}.Detect(detect.Input{Rel: "f.go", Lang: "go", Src: src, Context: model.CtxProd})
		lines := 1
		for _, c := range src {
			if c == '\n' {
				lines++
			}
		}
		for _, fi := range out.Findings {
			if fi.Loc.StartLine < 1 || fi.Loc.StartLine > lines {
				t.Fatalf("finding %s at line %d outside 1..%d", fi.RuleID, fi.Loc.StartLine, lines)
			}
		}
	})
}
