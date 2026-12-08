package scan

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/Jaisev-Sachdev/qready/internal/model"
)

// Test keys and certificates kept outside test paths leave the default
// view; production ones next to them stay. The keys are generated at run
// time: nothing secret is committed.
func TestTestMaterialOutsideTestPaths(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p8})
	const kexSrc = "\n\nconst kexAlgoDH1SHA1 = \"diffie-hellman-group1-sha1\"\n\nvar kexAlgoMap = map[string]int{kexAlgoDH1SHA1: 1}\n"
	files := map[string][]byte{
		"go.mod":  []byte("module x\n\ngo 1.25\n"),
		"main.go": []byte("package main\n\nfunc main() {}\n"),
		// Subject or issuer says test, in a file and embedded in Go source.
		"pki/root.pem":             certPEM(t, key, "Test Root CA"),
		"internal/verify/roots.go": []byte("package verify\n\nconst testRoot = `\n" + string(certPEM(t, key, "Go platform verifier testing root")) + "`\n\nconst prodRoot = `\n" + string(certPEM(t, key, "Example Production Root")) + "`\n"),
		// Made by a script next to it.
		"pki/dev/gen.sh":   []byte("#!/bin/sh\nopenssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -subj /CN=dev.internal\n"),
		"pki/dev/cert.pem": certPEM(t, key, "dev.internal"),
		// Production look-alikes stay.
		"certs/ca.pem":            certPEM(t, key, "Example Production Root"),
		"certs/attestation.pem":   certPEM(t, key, "Example Hardware Attestation Root"),
		"deploy/Dockerfile":       []byte("FROM debian:trixie\n"),
		"docker/dev.Dockerfile":   []byte("# Used by the integration tests. Not suitable for production use.\nFROM debian:trixie\n"),
		"vectors/kat/sample.pem":  certPEM(t, key, "kat"),
		"test-ca/rsa/end.pem":     certPEM(t, key, "testserver.com"),
		"ssh/doc.go":              []byte("package ssh\n"),
		"tempfork/sshtest/kex.go": []byte("package sshtest" + kexSrc), // a helper package of ssh/
		// A key and a certificate request made by a script, the
		// certificate issued by a CA: production.
		"deploy/tls/make-csr.sh": []byte("#!/bin/sh\nopenssl genrsa -out server.key 2048\nopenssl req -new -key server.key -out server.csr -subj /CN=api.example.org\n"),
		"deploy/tls/server.key":  keyPEM,
		"deploy/tls/server.crt":  certPEM(t, key, "api.example.org"),
		// A warning with a condition is about a production image.
		"release/Dockerfile": []byte("# Do not use in production without changing the default credentials.\nFROM debian:trixie\n"),
		// FIPS self-tests ship in the binary.
		"fips/selftest/kex.go": []byte("package selftest" + kexSrc),
	}
	run := func(includeTests bool) *model.Result {
		dir := t.TempDir()
		writeFiles(t, dir, files)
		res, err := Run(context.Background(), Options{Root: dir, Workers: 2, ToolVersion: "test", NoRepoConfig: true, IncludeTests: includeTests})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	type key2 struct{ file, symbol string }
	ctxOf := func(res *model.Result) map[key2]model.Context {
		out := map[key2]model.Context{}
		for _, f := range res.Findings {
			if f.Tier == model.TierMaterial || f.Tier == model.TierPosture {
				out[key2{f.Loc.File, f.Symbol}] = f.Context
			}
		}
		return out
	}
	res := run(false)
	got := ctxOf(res)
	want := map[string]model.Context{
		"pki/root.pem":           model.CtxTest,
		"pki/dev/cert.pem":       model.CtxTest,
		"docker/dev.Dockerfile":  model.CtxTest,
		"vectors/kat/sample.pem": model.CtxTest,
		"test-ca/rsa/end.pem":    model.CtxTest,
		"certs/ca.pem":           model.CtxProd,
		"certs/attestation.pem":  model.CtxProd,
		"deploy/Dockerfile":      model.CtxProd,
		"deploy/tls/server.key":  model.CtxProd,
		"deploy/tls/server.crt":  model.CtxProd,
		"release/Dockerfile":     model.CtxProd,
	}
	for file, ctx := range want {
		n := 0
		for k, c := range got {
			if k.file != file {
				continue
			}
			n++
			if c != ctx {
				t.Errorf("%s (%s): context %s, want %s", file, k.symbol, c, ctx)
			}
		}
		if n == 0 {
			t.Errorf("%s: no material or posture finding", file)
		}
	}
	// One Go file, two certificates: each gets its own context.
	embedded := 0
	for k, c := range got {
		if k.file != "internal/verify/roots.go" {
			continue
		}
		embedded++
		want := model.CtxProd
		if strings.HasPrefix(k.symbol, "certificate Go platform verifier testing root") {
			want = model.CtxTest
		}
		if c != want {
			t.Errorf("embedded %q: context %s, want %s", k.symbol, c, want)
		}
	}
	if embedded != 2 {
		t.Errorf("internal/verify/roots.go: %d certificates, want 2", embedded)
	}
	sshtest, selftest, visibleKey := 0, 0, 0
	for _, f := range res.Findings {
		switch f.Loc.File {
		case "tempfork/sshtest/kex.go":
			sshtest++
			if f.Context != model.CtxTest || !f.Hidden {
				t.Errorf("%s %s: context %s hidden %v, want test and hidden", f.RuleID, f.Loc.File, f.Context, f.Hidden)
			}
		case "fips/selftest/kex.go":
			selftest++
			if f.Context != model.CtxProd || f.Hidden {
				t.Errorf("%s %s: context %s hidden %v, want prod and shown", f.RuleID, f.Loc.File, f.Context, f.Hidden)
			}
		case "deploy/tls/server.key":
			if f.RuleID == "QR703" && !f.Hidden {
				visibleKey++
			}
		}
		if f.Context != model.CtxProd && !f.Hidden {
			t.Errorf("%s %s: %s finding in the default view", f.RuleID, f.Loc.File, f.Context)
		}
	}
	if sshtest == 0 || selftest == 0 {
		t.Errorf("findings: %d in sshtest, %d in selftest; want both", sshtest, selftest)
	}
	if visibleKey == 0 {
		t.Error("deploy/tls/server.key: no QR703 (private key in the repository) in the default view")
	}
	// --include-tests shows them, still marked test.
	for _, f := range run(true).Findings {
		if f.Context == model.CtxTest && f.Hidden {
			t.Errorf("%s %s: hidden with --include-tests", f.RuleID, f.Loc.File)
		}
	}
}
