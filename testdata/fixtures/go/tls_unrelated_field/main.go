// A MaxVersion or CurvePreferences field on a type that is not tls.Config
// is not a TLS pin, even in a file that imports crypto/tls.
package main

import "crypto/tls"

type limits struct {
	MaxVersion       uint16
	CurvePreferences []tls.CurveID
}

func unrelated(cfg *tls.Config) {
	var l limits
	l.MaxVersion = tls.VersionTLS12
	other := &limits{}
	other.CurvePreferences = []tls.CurveID{tls.CurveP256}
	cfg.MaxVersion = tls.VersionTLS12 // a real tls.Config parameter
}
