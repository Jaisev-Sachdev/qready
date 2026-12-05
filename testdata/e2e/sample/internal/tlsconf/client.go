package tlsconf

import "crypto/tls"

// Client pins classical curves, which turns off Go's hybrid default.
func Client() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	}
}
