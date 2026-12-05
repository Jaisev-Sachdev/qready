// Package elliptic covers the deprecated crypto/elliptic API: key
// generation and raw scalar multiplication are legacy ECDH; point
// encoding is a key inventory item.
package elliptic

import (
	"crypto/elliptic"
	"crypto/rand"
	"math/big"
)

func legacyECDH(peerX, peerY *big.Int) []byte {
	priv, x, y, _ := elliptic.GenerateKey(elliptic.P256(), rand.Reader)
	sx, _ := elliptic.P256().ScalarMult(peerX, peerY, priv)
	curve := elliptic.P384()
	_, _ = curve.ScalarBaseMult(priv)
	_ = elliptic.Marshal(elliptic.P256(), x, y)
	return sx.Bytes()
}

type notACurve struct{}

func (notACurve) ScalarMult(a, b *big.Int, k []byte) (*big.Int, *big.Int) { return a, b }

func lookalike() {
	var c notACurve
	c.ScalarMult(nil, nil, nil)
	_ = elliptic.P256().Params()
}
