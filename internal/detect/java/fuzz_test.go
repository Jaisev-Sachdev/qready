//go:build cgo

package java

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Jaisev-Sachdev/qready/internal/detect"
	"github.com/Jaisev-Sachdev/qready/internal/model"
)

func FuzzDetect(f *testing.F) {
	seeds, _ := filepath.Glob("../../../testdata/fixtures/java/*/*.java")
	for _, s := range seeds {
		if b, err := os.ReadFile(s); err == nil {
			f.Add(b)
		}
	}
	f.Add([]byte("class A { void f() { KeyPairGenerator.getInstance( } }"))
	f.Fuzz(func(t *testing.T, src []byte) {
		_, _ = New().Detect(detect.Input{Rel: "A.java", Lang: "java", Src: src, Context: model.CtxProd})
	})
}
