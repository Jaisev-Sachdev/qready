package main

import "golang.org/x/crypto/ssh"

func main() {
	signer, _ := ssh.ParsePrivateKey([]byte("..."))
	cfg := ssh.ClientConfig{
		Config: ssh.Config{KeyExchanges: []string{"curve25519-sha256", "ecdh-sha2-nistp256"}},
	}
	pq := ssh.Config{KeyExchanges: []string{"mlkem768x25519-sha256", "curve25519-sha256"}}
	_, _, _ = signer, cfg, pq
}
