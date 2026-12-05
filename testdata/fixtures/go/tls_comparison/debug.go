// Modelled on tailscale cmd/tailscale/cli/debug.go checkLargeClientHello:
// one function dials with the default groups (hybrid ML-KEM) and again with
// a classical-only list to compare ClientHello sizes. The classical list is
// a comparison, not a program-wide override of Go's hybrid default.
package cli

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
)

func checkLargeClientHello(ctx context.Context, addr string) error {
	conf := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		ServerName:         "example.com",
		InsecureSkipVerify: true,
	}
	if err := hello(ctx, addr, conf); err != nil {
		return fmt.Errorf("with default (post-quantum) key shares: %w", err)
	}
	conf = &tls.Config{
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		ServerName:         "example.com",
		InsecureSkipVerify: true,
		CurvePreferences:   []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
	}
	if err := hello(ctx, addr, conf); err != nil {
		return fmt.Errorf("with classical key shares only: %w", err)
	}
	return nil
}

func hello(ctx context.Context, addr string, conf *tls.Config) error {
	var d tls.Dialer
	d.Config = conf
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	return c.(net.Conn).Close()
}
