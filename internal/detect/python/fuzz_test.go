//go:build cgo

package python

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Jaisev-Sachdev/qready/internal/detect"
	"github.com/Jaisev-Sachdev/qready/internal/model"
)

func FuzzDetect(f *testing.F) {
	seeds, _ := filepath.Glob("../../../testdata/fixtures/python/*/*.py")
	for _, s := range seeds {
		if b, err := os.ReadFile(s); err == nil {
			f.Add(b)
		}
	}
	f.Add([]byte("from cryptography.hazmat.primitives.asymmetric import rsa as\n"))
	f.Fuzz(func(t *testing.T, src []byte) {
		_, _ = New().Detect(detect.Input{Rel: "f.py", Lang: "python", Src: src, Context: model.CtxProd})
	})
}
