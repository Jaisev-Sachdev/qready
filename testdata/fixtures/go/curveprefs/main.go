// Package curveprefs checks CurvePreferences resolution: constants and code
// point conversions are resolved, and a list with an element that cannot be
// resolved is never reported as classical-only.
package curveprefs

import "crypto/tls"

const preferred = tls.X25519MLKEM768

const classic = tls.CurveP256

func configs(groups []tls.CurveID, extra tls.CurveID) {
	_ = &tls.Config{CurvePreferences: []tls.CurveID{preferred, tls.X25519}}
	_ = &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveID(0x11ec), tls.X25519}}
	_ = &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveID(0x11ed)}}
	_ = &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveID(0x0202)}}
	_ = &tls.Config{CurvePreferences: []tls.CurveID{extra, tls.X25519}}
	_ = &tls.Config{CurvePreferences: groups}
	_ = &tls.Config{CurvePreferences: []tls.CurveID{}}
}

func pinned() *tls.Config {
	return &tls.Config{CurvePreferences: []tls.CurveID{classic, tls.CurveID(0x001d)}}
}

func viaVariable() *tls.Config {
	prefs := []tls.CurveID{tls.CurveP384}
	return &tls.Config{CurvePreferences: prefs}
}
