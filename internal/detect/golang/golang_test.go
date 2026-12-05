package golang

import (
	"testing"

	"github.com/Jaisev-Sachdev/qready/internal/detect/detecttest"
)

func TestFixtures(t *testing.T) {
	detecttest.RunFixtures(t, Detector{}, "../../../testdata/fixtures", "go", ".go")
}

func TestDefaultName(t *testing.T) {
	for in, want := range map[string]string{
		"crypto/rsa":                    "rsa",
		"github.com/golang-jwt/jwt/v5":  "jwt",
		"github.com/go-jose/go-jose/v4": "jose",
		"gopkg.in/square/go-jose.v2":    "jose",
		"github.com/dgrijalva/jwt-go":   "jwt",
		"golang.org/x/crypto/ssh":       "ssh",
	} {
		if got := DefaultName(in); got != want {
			t.Errorf("DefaultName(%q) = %q, want %q", in, got, want)
		}
	}
}
