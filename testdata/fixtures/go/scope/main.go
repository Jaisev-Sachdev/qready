// Package scope checks that constant propagation follows Go scoping: a
// local in one function never supplies the value for a same-named local in
// another, and a variable written after its declaration is not resolved.
package scope

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
)

const fileBits = 3072

func small() {
	var bits = 1024
	_ = bits
}

func large() {
	bits := 4096
	rsa.GenerateKey(rand.Reader, bits)
}

func fileLevel() {
	rsa.GenerateKey(rand.Reader, fileBits)
}

func shadowsFileConst() {
	fileBits := 2048
	rsa.GenerateKey(rand.Reader, fileBits)
}

func reassigned(big bool) {
	bits := 1024
	if big {
		bits = 4096
	}
	rsa.GenerateKey(rand.Reader, bits)
}

func curves() {
	curve := elliptic.P384()
	ecdsa.GenerateKey(curve, rand.Reader)
}

func otherCurve() {
	curve := elliptic.P521()
	ecdsa.GenerateKey(curve, rand.Reader)
}
