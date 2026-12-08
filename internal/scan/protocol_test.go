package scan

import (
	"context"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/Jaisev-Sachdev/qready/internal/model"
)

func scanFiles(t *testing.T, files map[string][]byte) *model.Result {
	t.Helper()
	dir := t.TempDir()
	writeFiles(t, dir, files)
	res, err := Run(context.Background(), Options{Root: dir, Workers: 2, ToolVersion: "test", Now: time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func findingsIn(res *model.Result, file string) []model.Finding {
	var out []model.Finding
	for _, f := range res.Findings {
		if f.Loc.File == file {
			out = append(out, f)
		}
	}
	return out
}

// A Go SSH package that implements mlkem768x25519-sha256 itself, next to
// its classical curve25519-sha256.
const (
	hybridGo = `package ssh

// mlkem768x25519-sha256: ML-KEM-768 and X25519, both computed here.

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
)

func mlkemClientInit() ([]byte, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return append(dk.EncapsulationKey().Bytes(), x.PublicKey().Bytes()...), nil
}
`
	classicGo = `package ssh

// curve25519-sha256

import (
	"crypto/ecdh"
	"crypto/rand"
)

func curve25519ClientInit() ([]byte, error) {
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return x.PublicKey().Bytes(), nil
}
`
)

// TestHybridHalfNotAMigrationSite: the X25519 inside an in-code hybrid is
// listed as the hybrid's classical half and costs nothing; the classical
// method next to it is still a site to migrate.
func TestHybridHalfNotAMigrationSite(t *testing.T) {
	files := map[string][]byte{
		"go.mod":          []byte("module x\n\ngo 1.25\n"),
		"ssh/mlkem.go":    []byte(hybridGo),
		"ssh/curve255.go": []byte(classicGo),
	}
	res := scanFiles(t, files)

	var half, classic int
	for _, f := range res.Findings {
		switch {
		case f.Loc.File == "ssh/mlkem.go" && f.Algorithm == "X25519":
			half++
			if f.RuleID != "QR604" || f.Status != model.StatusInfo || f.Class != "" || f.Penalisable() || f.Hidden {
				t.Errorf("hybrid half: %s %s class %q penalisable %v hidden %v", f.RuleID, f.Status, f.Class, f.Penalisable(), f.Hidden)
			}
			if !strings.Contains(f.Message, "mlkem768x25519-sha256") {
				t.Errorf("hybrid half message %q should name the hybrid", f.Message)
			}
		case f.Loc.File == "ssh/curve255.go" && f.Algorithm == "X25519":
			classic++
			if f.RuleID != "QR101" || !f.Penalisable() {
				t.Errorf("classical method: %s penalisable %v, want a QR101 site", f.RuleID, f.Penalisable())
			}
		}
	}
	if half != 1 || classic != 1 {
		t.Fatalf("got %d hybrid-half and %d classical X25519 findings, want 1 and 1", half, classic)
	}
	if !strings.HasPrefix(res.Score.KEX.Reason, "1 classical key-exchange site ") {
		t.Errorf("KEX reason %q should count only the classical method", res.Score.KEX.Reason)
	}

	// The half costs what no X25519 call would cost.
	files["ssh/mlkem.go"] = []byte(strings.Replace(hybridGo, "ecdh.X25519().GenerateKey(rand.Reader)", "fakeX25519(rand.Reader)", 1))
	if without := scanFiles(t, files); without.Score.Score != res.Score.Score {
		t.Errorf("score %d with the hybrid half, %d without it: the half should cost nothing", res.Score.Score, without.Score.Score)
	}
}

// paramiko's kex_mlkem.py, cut down.
const hybridPy = `"""mlkem768x25519-sha256 key exchange."""
from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey


class KexMLKEM768X25519:
    name = "mlkem768x25519-sha256"

    def start_kex(self):
        self.mlkem_key = mlkem.MLKEM768PrivateKey.generate()
        self.x25519_key = X25519PrivateKey.generate()

    def parse_reply(self, peer_pub_bytes):
        peer = X25519PublicKey.from_public_bytes(peer_pub_bytes)
        return self.x25519_key.exchange(peer)
`

func TestHybridHalfPython(t *testing.T) {
	res := scanFiles(t, map[string][]byte{"paramiko/kex_mlkem.py": []byte(hybridPy)})
	if res.Stats.LanguageTier["python"] != string(model.TierAST) {
		t.Skip("needs the Python AST tier (build with CGO_ENABLED=1)")
	}
	var halves, pq int
	for _, f := range findingsIn(res, "paramiko/kex_mlkem.py") {
		switch f.RuleID {
		case "QR101":
			t.Errorf("line %d: %s is the hybrid's classical half, reported as a site to migrate", f.Loc.StartLine, f.Algorithm)
		case "QR604":
			halves++
		case "QR600":
			pq++
		}
	}
	if halves == 0 || pq == 0 {
		t.Errorf("got %d QR604 and %d QR600 findings, want both", halves, pq)
	}
	if res.Score.KEX.State == "at risk" {
		t.Errorf("KEX %+v: a hybrid's own halves are not at risk", res.Score.KEX)
	}
}

// cosign's pkg/cosign/git/github/github.go, cut down.
const ghSecretsGo = `package github

import (
	"context"
	"encoding/base64"
	"io"

	"github.com/google/go-github/v88/github"
	"golang.org/x/crypto/nacl/box"
)

func getPublicKey(ctx context.Context, client *github.Client, owner, repo string) (*github.PublicKey, *github.Response, error) {
	return client.Actions.GetRepoPublicKey(ctx, owner, repo)
}

func encrypt(publicKey *github.PublicKey, name string, value []byte) (*github.EncryptedSecret, error) {
	raw, err := base64.StdEncoding.DecodeString(publicKey.GetKey())
	if err != nil {
		return nil, err
	}
	var peer [32]byte
	copy(peer[:], raw)
	var rand io.Reader
	body, err := box.SealAnonymous(nil, value, &peer, rand)
	if err != nil {
		return nil, err
	}
	return &github.EncryptedSecret{Name: name, KeyID: publicKey.GetKeyID(), EncryptedValue: base64.StdEncoding.EncodeToString(body)}, nil
}
`

// TestGitHubSealedBoxProtocolMandated: a sealed box to GitHub's secrets
// public key stays visible as classical key agreement, explained, with no
// fix to apply. The same sealed box to the project's own key is a site.
func TestGitHubSealedBoxProtocolMandated(t *testing.T) {
	sealed := func(res *model.Result) model.Finding {
		t.Helper()
		for _, f := range findingsIn(res, "gh/github.go") {
			if f.Symbol == "box.SealAnonymous" {
				return f
			}
		}
		t.Fatal("no box.SealAnonymous finding")
		return model.Finding{}
	}
	files := map[string][]byte{"go.mod": []byte("module x\n\ngo 1.25\n"), "gh/github.go": []byte(ghSecretsGo)}

	res := scanFiles(t, files)
	f := sealed(res)
	if f.RuleID != "QR101" || f.Status != model.StatusVulnerable || f.Hidden || f.Suppressed {
		t.Errorf("want a visible QR101: %s %s hidden %v", f.RuleID, f.Status, f.Hidden)
	}
	if f.Fix.Availability != model.AvailNoneYet || f.Penalisable() {
		t.Errorf("fix %q penalisable %v, want none-yet and unpenalised", f.Fix.Availability, f.Penalisable())
	}
	if !strings.Contains(f.Message, "GitHub") || !strings.Contains(f.Fix.Target, "GitHub") {
		t.Errorf("message %q / fix %q should say GitHub mandates it", f.Message, f.Fix.Target)
	}
	if res.Score.KEX.State == "at risk" {
		t.Errorf("KEX %+v: nothing here can be fixed today", res.Score.KEX)
	}

	own := strings.NewReplacer("Actions.GetRepoPublicKey", "Keys.Lookup", "github.EncryptedSecret", "sealedValue").Replace(ghSecretsGo)
	files["gh/github.go"] = []byte(own)
	if f := sealed(scanFiles(t, files)); f.Fix.Availability == model.AvailNoneYet || !f.Penalisable() {
		t.Errorf("sealed box to the project's own key: fix %q penalisable %v, want a site to migrate", f.Fix.Availability, f.Penalisable())
	}
}

// keyScheduleGo is shaped like Go's crypto/tls key_schedule.go: one switch
// dispatches the standalone groups and the hybrids built on their curves.
const keyScheduleGo = `package tls

import (
	"crypto/ecdh"
	"crypto/mlkem"
)

type CurveID uint16

const (
	X25519             CurveID = 29
	CurveP256          CurveID = 23
	CurveP384          CurveID = 24
	X25519MLKEM768     CurveID = 4588
	SecP256r1MLKEM768  CurveID = 4587
	SecP384r1MLKEM1024 CurveID = 4589
)

func keyExchangeFor(id CurveID) (any, any) {
	switch id {
	case X25519:
		return ecdh.X25519(), nil
	case CurveP256:
		return ecdh.P256(), nil
	case CurveP384:
		return ecdh.P384(), nil
	case X25519MLKEM768:
		return ecdh.X25519(), mlkem.GenerateKey768
	case SecP256r1MLKEM768:
		return ecdh.P256(), mlkem.GenerateKey768
	case SecP384r1MLKEM1024:
		return ecdh.P384(), mlkem.GenerateKey1024
	}
	return nil, nil
}

func newKEM() { _, _ = mlkem.GenerateKey768() }
`

// TestHybridHalfTLSSwitch: in a file that dispatches standalone TLS groups
// and their hybrids in one switch, the standalone cases stay classical key
// exchange (precision v1 found crypto/tls's CurveP384 case read as a
// hybrid half) and the hybrid arms are halves.
func TestHybridHalfTLSSwitch(t *testing.T) {
	res := scanFiles(t, map[string][]byte{
		"go.mod":              []byte("module x\n\ngo 1.25\n"),
		"tls/key_schedule.go": []byte(keyScheduleGo),
	})
	got := map[int]string{}
	for _, f := range findingsIn(res, "tls/key_schedule.go") {
		if f.RuleID != "QR101" && f.RuleID != "QR604" {
			continue
		}
		lines := f.Lines
		if len(lines) == 0 {
			lines = []int{f.Loc.StartLine}
		}
		for _, l := range lines {
			got[l] = f.RuleID
		}
	}
	want := map[int]string{
		22: "QR101", 24: "QR101", 26: "QR101", // case X25519, CurveP256, CurveP384
		28: "QR604", 30: "QR604", 32: "QR604", // the hybrid arms
	}
	for l, r := range want {
		if got[l] != r {
			t.Errorf("line %d: %q, want %s (all: %v)", l, got[l], r, got)
		}
	}
	if len(got) != len(want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// TestXCryptoPQScope: golang.org/x/crypto adds PQ only through
// golang.org/x/crypto/ssh. A module that imports another package, even
// ssh/terminal (keepassxc in precision v1), gets QR400, not QR402.
func TestXCryptoPQScope(t *testing.T) {
	for _, c := range []struct {
		imp, want string
	}{
		{"golang.org/x/crypto/ssh/terminal", "QR400"},
		{"golang.org/x/crypto/hkdf", "QR400"},
		{"golang.org/x/crypto/ssh", "QR402"},
	} {
		res := scanFiles(t, map[string][]byte{
			"go.mod":  []byte("module x\n\ngo 1.25\n\nrequire golang.org/x/crypto v0.52.0\n"),
			"main.go": []byte("package main\n\nimport _ \"" + c.imp + "\"\n\nfunc main() {}\n"),
		})
		var rules []string
		for _, f := range findingsIn(res, "go.mod") {
			if f.Symbol == "go:golang.org/x/crypto" {
				rules = append(rules, f.RuleID)
			}
		}
		if len(rules) != 1 || rules[0] != c.want {
			t.Errorf("import %s: %v, want [%s]", c.imp, rules, c.want)
		}
	}
}

// ageTagGo is shaped like age's tag package: a classic P-256 recipient
// next to the hybrid mlkem768p256tag one, in one file.
const ageTagGo = `package tag

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
)

// mlkem768p256tag and p256tag recipients.

func NewClassicRecipient() (*ecdh.PrivateKey, error) {
	return ecdh.P256().GenerateKey(rand.Reader)
}

func NewHybridRecipient() (*ecdh.PrivateKey, *mlkem.DecapsulationKey768, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, nil, err
	}
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	return k, dk, err
}
`

// TestHybridHalfByFunction: the function around a call decides when the
// file implements both a classical and a hybrid path.
func TestHybridHalfByFunction(t *testing.T) {
	res := scanFiles(t, map[string][]byte{
		"go.mod":     []byte("module x\n\ngo 1.25\n"),
		"tag/tag.go": []byte(ageTagGo),
	})
	got := map[int]string{}
	for _, f := range findingsIn(res, "tag/tag.go") {
		if f.Algorithm != "ECDH" {
			continue
		}
		lines := f.Lines
		if len(lines) == 0 {
			lines = []int{f.Loc.StartLine}
		}
		for _, l := range lines {
			got[l] = f.RuleID
		}
	}
	if want := map[int]string{12: "QR101", 20: "QR604"}; !maps.Equal(got, want) {
		t.Errorf("got %v, want %v (NewClassicRecipient classical, NewHybridRecipient the half)", got, want)
	}
}
