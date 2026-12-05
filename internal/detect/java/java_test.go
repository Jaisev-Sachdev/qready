//go:build cgo

package java

import (
	"testing"

	"github.com/Jaisev-Sachdev/qready/internal/detect/detecttest"
)

func TestFixtures(t *testing.T) {
	detecttest.RunFixtures(t, Detector{}, "../../../testdata/fixtures", "java", ".java")
}
