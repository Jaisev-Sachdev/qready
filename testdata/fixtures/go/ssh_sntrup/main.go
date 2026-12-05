package main

import "golang.org/x/crypto/ssh"

func configs() {
	// Only sntrup761 is post-quantum here: label it as such, not ML-KEM.
	a := ssh.Config{KeyExchanges: []string{"curve25519-sha256", "sntrup761x25519-sha512@openssh.com"}}
	// ML-KEM present: the ML-KEM entry names the finding.
	b := ssh.Config{KeyExchanges: []string{"sntrup761x25519-sha512@openssh.com", ssh.KeyExchangeMLKEM768X25519}}
	_, _ = a, b
}
