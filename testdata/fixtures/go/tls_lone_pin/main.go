// A classical pin with no default-groups config beside it (an empty
// literal does not count) is a real override of the hybrid default.
package server

import "crypto/tls"

func newConfigs() (*tls.Config, *tls.Config) {
	base := &tls.Config{}
	pinned := &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	}
	return base, pinned
}

func capped() *tls.Config {
	return &tls.Config{MaxVersion: tls.VersionTLS12}
}

func other() *tls.Config {
	// A default config in a different function does not scope the pins.
	return &tls.Config{MinVersion: tls.VersionTLS13}
}
