//go:debug tlsmlkem=0
package main

import (
	"crypto/tls"
	"os"
)

func main() {
	os.Setenv("GODEBUG", "tlsmlkem=0")
	cfg := &tls.Config{}
	cfg.CurvePreferences = []tls.CurveID{tls.X25519Kyber768Draft00}
	_ = cfg
}
