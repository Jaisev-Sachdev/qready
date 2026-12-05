package auth

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

func TestSign(t *testing.T) {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	_ = ed25519.Sign(k, []byte("x"))
}
