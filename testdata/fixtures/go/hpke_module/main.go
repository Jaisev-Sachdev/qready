package main

import (
	"crypto/ecdh"
	"crypto/mlkem"

	"filippo.io/hpke"
)

func recipient(pq *mlkem.EncapsulationKey768, t *ecdh.PublicKey) (hpke.PublicKey, error) {
	return hpke.NewHybridPublicKey(pq, t)
}

func kem() hpke.KEM { return hpke.MLKEM768X25519() }

func classic(pub *ecdh.PublicKey) (hpke.PublicKey, error) {
	return hpke.NewDHKEMPublicKey(pub)
}
