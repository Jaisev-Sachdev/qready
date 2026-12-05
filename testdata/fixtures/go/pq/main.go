package main

import (
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/tls"
)

func main() {
	dk, _ := mlkem.GenerateKey768()
	sk, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	kem := hpke.MLKEM768X25519()
	cfg := &tls.Config{
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	}
	_, _, _, _ = dk, sk, kem, cfg
}
