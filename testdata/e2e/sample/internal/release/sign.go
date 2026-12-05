package release

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
)

// SignArtifact signs release artifacts with the long-lived release key.
func SignArtifact(key *ecdsa.PrivateKey, artifact []byte) ([]byte, error) {
	d := sha256.Sum256(artifact)
	return ecdsa.SignASN1(rand.Reader, key, d[:])
}
