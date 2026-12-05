package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"

	"github.com/golang-jwt/jwt/v5"
)

func main() {
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	ct, _ := rsa.EncryptOAEP(sha256.New(), rand.Reader, &priv.PublicKey, []byte("m"), nil)
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	k, _ := ecdh.X25519().GenerateKey(rand.Reader)
	_, edk, _ := ed25519.GenerateKey(rand.Reader)
	sig := ed25519.Sign(edk, ct)
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{})
	cfg := &tls.Config{
		CurvePreferences: []tls.CurveID{tls.CurveP256},
		MaxVersion:       tls.VersionTLS12,
	}
	_, _, _, _, _, _ = ek, k, sig, tok, cfg, ct
}
