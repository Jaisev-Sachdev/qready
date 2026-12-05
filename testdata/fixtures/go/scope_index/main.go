// Package scopeindex checks that a slice written element by element is not
// resolved to its declared literal.
package scopeindex

import "crypto/tls"

func groupsWritten() *tls.Config {
	groups := []tls.CurveID{tls.X25519}
	groups[0] = tls.X25519MLKEM768
	return &tls.Config{CurvePreferences: groups}
}

func groupsKept() *tls.Config {
	groups := []tls.CurveID{tls.X25519}
	return &tls.Config{CurvePreferences: groups}
}
