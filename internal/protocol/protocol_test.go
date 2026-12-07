package protocol

import (
	"strings"
	"testing"

	"github.com/Jaisev-Sachdev/qready/internal/model"
)

func kex(alg, params, symbol string) model.Finding {
	return model.Finding{RuleID: "QR101", Algorithm: alg, Params: params, Symbol: symbol}
}

var mlkem = model.Finding{RuleID: "QR600", Algorithm: "ML-KEM", Params: "ML-KEM-768", Symbol: "mlkem.MLKEM768PrivateKey.generate"}

func TestHybridHalves(t *testing.T) {
	const paramiko = `"""mlkem768x25519-sha256 key exchange"""
from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
`
	cases := []struct {
		name string
		src  string
		in   []model.Finding
		want []string // rule per finding after Refine
	}{
		{"paramiko hybrid", paramiko,
			[]model.Finding{mlkem, kex("X25519", "", "X25519PrivateKey.generate"), kex("X25519", "", "X25519PublicKey.from_public_bytes")},
			[]string{"QR600", RuleHybridHalf, RuleHybridHalf}},
		{"other curve stays", paramiko,
			[]model.Finding{mlkem, kex("ECDH", "P-256", "ec.ECDH")},
			[]string{"QR600", "QR101"}},
		{"no ML-KEM primitive", paramiko,
			[]model.Finding{kex("X25519", "", "X25519PrivateKey.generate")},
			[]string{"QR101"}},
		{"ML-KEM only as a negotiated TLS group", "tls.X25519MLKEM768, tls.MLKEM1024",
			[]model.Finding{{RuleID: "QR600", Algorithm: "ML-KEM", Symbol: "tls.CurveID"}, kex("X25519", "", "ecdh.X25519")},
			[]string{"QR600", "QR101"}},
		{"no hybrid name", "from cryptography.hazmat.primitives.asymmetric import mlkem, x25519",
			[]model.Finding{mlkem, kex("X25519", "", "X25519PrivateKey.generate")},
			[]string{"QR600", "QR101"}},
		{"classical-only method in the same file", paramiko + `CLASSIC = "curve25519-sha256"` + "\n",
			[]model.Finding{mlkem, kex("X25519", "", "X25519PrivateKey.generate")},
			[]string{"QR600", "QR101"}},
		{"P-256 hybrid", `name = "mlkem768nistp256-sha256"`,
			[]model.Finding{mlkem, kex("ECDH", "P-256", "ecdh.P256"), kex("ECDH", "P-384", "ecdh.P384"), kex("X25519", "", "ecdh.X25519")},
			[]string{"QR600", RuleHybridHalf, "QR101", "QR101"}},
		{"TLS group name", `// SecP384r1MLKEM1024, computed here`,
			[]model.Finding{mlkem, kex("ECDH", "P-384", "ecdh.P384")},
			[]string{"QR600", RuleHybridHalf}},
		{"X-Wing", `// X-Wing KEM: ML-KEM-768 + X25519`,
			[]model.Finding{mlkem, kex("X25519", "", "curve25519.X25519")},
			[]string{"QR600", RuleHybridHalf}},
		{"other rules untouched", paramiko,
			[]model.Finding{mlkem, {RuleID: "QR110", Algorithm: "X25519"}},
			[]string{"QR600", "QR110"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			Refine([]byte(c.src), c.in)
			for i, f := range c.in {
				if f.RuleID != c.want[i] {
					t.Errorf("finding %d (%s %s): rule %s, want %s", i, f.Algorithm, f.Params, f.RuleID, c.want[i])
				}
				if f.RuleID == RuleHybridHalf && !strings.Contains(f.Message, "classical half of the hybrid") {
					t.Errorf("finding %d: message %q", i, f.Message)
				}
			}
		})
	}
}

func TestHybridHalfNamesTheHybrid(t *testing.T) {
	fs := []model.Finding{mlkem, kex("X25519", "", "X25519PrivateKey.generate")}
	Refine([]byte(`name = "mlkem768x25519-sha256"`), fs)
	if !strings.Contains(fs[1].Message, "mlkem768x25519-sha256") {
		t.Errorf("message %q should name the hybrid", fs[1].Message)
	}
}

func TestGitHubSecrets(t *testing.T) {
	const cosign = `import "github.com/google/go-github/v88/github"
func getPublicKey(ctx context.Context, client *github.Client, owner, repo string) (*github.PublicKey, *github.Response, error) {
	return client.Actions.GetRepoPublicKey(ctx, owner, repo)
}
`
	const rest = `r = requests.get(f"https://api.github.com/repos/{repo}/actions/secrets/public-key")`
	sealAnon := kex("X25519", "NaCl box", "box.SealAnonymous")
	cases := []struct {
		name  string
		src   string
		in    model.Finding
		fixed bool // protocol-mandated after Refine
	}{
		{"go-github sealed box", cosign, sealAnon, true},
		{"EncryptedSecret type", "var s *github.EncryptedSecret", sealAnon, true},
		{"REST public-key endpoint, PyNaCl", rest, kex("X25519", "NaCl sealed box", "nacl.public.SealedBox"), true},
		{"libsodium crypto_box_seal", `/* GET /orgs/o/dependabot/secrets/public-key */`,
			model.Finding{RuleID: "QR101", Algorithm: "X25519", Params: "crypto_box", Loc: model.Location{Snippet: "crypto_box_seal(out, msg, len, pk);"}}, true},
		{"crypto_box_seal_open is not GitHub's side", rest,
			model.Finding{RuleID: "QR101", Algorithm: "X25519", Params: "crypto_box", Loc: model.Location{Snippet: "crypto_box_seal_open(out, c, len, pk, sk);"}}, false},
		{"authenticated box is the project's choice", cosign, kex("X25519", "NaCl box", "box.Seal"), false},
		{"no GitHub secrets API", "func getUserPublicKey(id string) *[32]byte", sealAnon, false},
		{"not a key agreement finding", cosign, model.Finding{RuleID: "QR110", Algorithm: "X25519", Symbol: "box.SealAnonymous"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fs := []model.Finding{c.in}
			Refine([]byte(c.src), fs)
			f := fs[0]
			got := f.Fix.Availability == model.AvailNoneYet
			if got != c.fixed {
				t.Fatalf("protocol-mandated = %v, want %v (%+v)", got, c.fixed, f)
			}
			if !c.fixed {
				if f.Message != "" || f.Fix.Target != "" {
					t.Errorf("untouched finding was changed: %+v", f)
				}
				return
			}
			if f.RuleID != "QR101" || !strings.Contains(f.Message, "GitHub") || !strings.Contains(f.Fix.Target, "GitHub") {
				t.Errorf("want QR101 kept, explained, with no fix: %+v", f)
			}
		})
	}
}
