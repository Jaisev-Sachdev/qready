// Package negative contains look-alikes that must not produce findings:
// rsa.GenerateKey(rand.Reader, 2048) in a comment, "ecdsa.Sign" in strings.
package negative

import (
	"crypto/rsa"
	"fmt"
)

type keyMaker struct{}

func (keyMaker) GenerateKey(int) error { return nil }

// usesTypesOnly mentions RSA types but performs no operation.
func usesTypesOnly(pub *rsa.PublicKey) int { return pub.Size() }

func shadowed() {
	rsa := keyMaker{} // local variable shadows the import
	_ = rsa.GenerateKey(2048)
	fmt.Println("ecdsa.Sign(rand.Reader, priv, hash) and RSA-2048")
	ECDSA := "not crypto"
	_ = ECDSA
}
