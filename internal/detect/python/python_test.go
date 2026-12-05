//go:build cgo

package python

import (
	"testing"

	"github.com/Jaisev-Sachdev/qready/internal/detect/detecttest"
)

func TestFixtures(t *testing.T) {
	detecttest.RunFixtures(t, Detector{}, "../../../testdata/fixtures", "python", ".py")
}
