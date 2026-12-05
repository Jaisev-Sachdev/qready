package main

import (
	"crypto/rand"
	r "crypto/rsa"

	"github.com/go-jose/go-jose/v4"
)

const bits = 3072

func main() {
	k, _ := r.GenerateKey(rand.Reader, bits)
	alg := jose.ES256
	enc := jose.RSA_OAEP_256
	_, _, _ = k, alg, enc
}
