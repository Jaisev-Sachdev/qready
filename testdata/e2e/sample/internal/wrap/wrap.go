package wrap

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
)

func WrapKey(pub *rsa.PublicKey, dek []byte) ([]byte, error) {
	return rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, dek, nil)
}

func Legacy() (*ecdh.PrivateKey, error) {
	// qready:ignore QR101 reason="legacy peer protocol, removed in Q2"
	return ecdh.P256().GenerateKey(rand.Reader)
}
