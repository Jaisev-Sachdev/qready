package lexical

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Jaisev-Sachdev/qready/internal/detect"
	"github.com/Jaisev-Sachdev/qready/internal/model"
)

func seedFixtures(f *testing.F) {
	for _, lang := range []string{"c", "cpp", "javascript", "typescript"} {
		files, _ := filepath.Glob(filepath.Join("../../../testdata/fixtures", lang, "*", "*"))
		for _, p := range files {
			if filepath.Base(p) == "expected.json" {
				continue
			}
			if b, err := os.ReadFile(p); err == nil {
				f.Add(lang, b)
			}
		}
	}
	f.Add("c", []byte("/* unterminated"))
	f.Add("javascript", []byte("const s = `${`nested ${'x'}`}`; // RSA"))
	f.Add("cpp", []byte("R\"x(raw)x\" 1'000'000"))
}

// FuzzStrip: stripping must keep byte offsets (so line numbers stay exact)
// and never panic.
func FuzzStrip(f *testing.F) {
	seedFixtures(f)
	f.Fuzz(func(t *testing.T, lang string, src []byte) {
		out, mask := Strip(src, lang)
		if len(out) != len(src) || len(mask) != len(src) {
			t.Fatalf("Strip changed length: %d -> %d (mask %d)", len(src), len(out), len(mask))
		}
		for i := range src {
			if src[i] == '\n' && out[i] != '\n' {
				t.Fatalf("newline at %d not preserved", i)
			}
		}
	})
}

func FuzzDetect(f *testing.F) {
	seedFixtures(f)
	d := New(Languages...)
	f.Fuzz(func(t *testing.T, lang string, src []byte) {
		out, _ := d.Detect(detect.Input{Rel: "f", Lang: lang, Src: src, Context: model.CtxProd})
		for _, fi := range out.Findings {
			if fi.Loc.StartLine < 1 {
				t.Fatalf("bad line %d", fi.Loc.StartLine)
			}
		}
	})
}
