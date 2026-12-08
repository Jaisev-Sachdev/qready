package protocol

import (
	"bytes"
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

// at puts a finding on a 1-based line.
func at(f model.Finding, line int) model.Finding {
	f.Loc.StartLine = line
	return f
}

// keySchedule is shaped like Go's crypto/tls key_schedule.go: one switch
// dispatches the standalone groups and the hybrids that reuse their curves.
const keySchedule = `package tls

func keyExchangeForCurveID(id CurveID) (keyExchange, error) {
	newKey := func() (crypto.Decapsulator, error) { return mlkem.GenerateKey768() }
	switch id {
	case X25519:
		return &ecdhKeyExchange{id, ecdh.X25519()}, nil
	case CurveP256:
		return &ecdhKeyExchange{id, ecdh.P256()}, nil
	case CurveP384:
		return &ecdhKeyExchange{id, ecdh.P384()}, nil
	case CurveP521:
		return &ecdhKeyExchange{id, ecdh.P521()}, nil
	case X25519MLKEM768:
		return &hybridKeyExchange{id, ecdhKeyExchange{X25519, ecdh.X25519()},
			32, newKey}, nil
	case SecP256r1MLKEM768:
		return &hybridKeyExchange{id, ecdhKeyExchange{CurveP256, ecdh.P256()},
			65, newKey}, nil
	case SecP384r1MLKEM1024:
		return &hybridKeyExchange{id,
			// the P-384 share comes first
			ecdhKeyExchange{CurveP384, ecdh.P384()},
			97, newKey}, nil
	default:
		return nil, errors.New("tls: unsupported key exchange")
	}
}
`

func TestHybridHalvesTLSGroups(t *testing.T) {
	mlkem := at(mlkem, 4)
	x := func(line int) model.Finding { return at(kex("X25519", "", "ecdh.X25519"), line) }
	p256 := func(line int) model.Finding { return at(kex("ECDH", "P-256", "ecdh.P256"), line) }
	p384 := func(line int) model.Finding { return at(kex("ECDH", "P-384", "ecdh.P384"), line) }
	p521 := func(line int) model.Finding { return at(kex("ECDH", "P-521", "ecdh.P521"), line) }

	cases := []struct {
		name string
		src  string
		in   []model.Finding
		want []string
	}{
		// Precision v1's false positive was line 11 (CurveP384) as QR604.
		{"crypto/tls switch: standalone groups stay, hybrid arms are halves", keySchedule,
			[]model.Finding{mlkem, x(7), p256(9), p384(11), p521(13), x(15), p256(18), p384(23)},
			[]string{"QR600", "QR101", "QR101", "QR101", "QR101", RuleHybridHalf, RuleHybridHalf, RuleHybridHalf}},
		{"tls.X25519 elsewhere in the file", "// X25519MLKEM768 by hand\nvar fallback = tls.X25519\n",
			[]model.Finding{mlkem, x(5)}, []string{"QR600", "QR101"}},
		{"tls.CurveP256 elsewhere in the file", "// SecP256r1MLKEM768 by hand\nprefs := []tls.CurveID{tls.CurveP256}\n",
			[]model.Finding{mlkem, p256(5)}, []string{"QR600", "QR101"}},
		{"IANA secp384r1", `groups = ["SecP384r1MLKEM1024", "secp384r1"]`,
			[]model.Finding{mlkem, p384(1)}, []string{"QR600", "QR101"}},
		{"IANA x25519 as a string", `GROUPS = ("X25519MLKEM768", "x25519")`,
			[]model.Finding{mlkem, x(1)}, []string{"QR600", "QR101"}},
		{"only P-384 named classically: P-256 still a half", "// SecP256r1MLKEM768\nvar g = tls.CurveP384\n",
			[]model.Finding{mlkem, p256(5)}, []string{"QR600", RuleHybridHalf}},
		{"secp256r1 inside a hybrid name does not count", `name = "secp256r1-mlkem768"`,
			[]model.Finding{mlkem, p256(1)}, []string{"QR600", RuleHybridHalf}},
		{"SecP384r1MLKEM1024 does not name secp384r1", `// SecP384r1MLKEM1024`,
			[]model.Finding{mlkem, p384(1)}, []string{"QR600", RuleHybridHalf}},
		// Go's crypto/hpke/pq.go: the call in "case ecdh.X25519():" and prose
		// about "X25519" name the curve, not a standalone group.
		{"ecdh.X25519() as a case value and in prose", "// MLKEM768-X25519 (a.k.a. X-Wing)\n\tswitch curve {\n\tcase ecdh.X25519():\n\t\treturn errors.New(\"invalid PQ KEM for X25519 hybrid\")\n\t}\n",
			[]model.Finding{mlkem, x(3)}, []string{"QR600", RuleHybridHalf}},
		{"bare X25519 outside a case label", "// x25519mlkem768: X25519 then ML-KEM\nx := X25519\n",
			[]model.Finding{mlkem, x(2)}, []string{"QR600", RuleHybridHalf}},
		{"no line: the file's verdict", keySchedule,
			[]model.Finding{mlkem, kex("X25519", "", "ecdh.X25519")}, []string{"QR600", "QR101"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			Refine([]byte(c.src), c.in)
			for i, f := range c.in {
				if f.RuleID != c.want[i] {
					t.Errorf("finding %d (%s %s line %d): rule %s, want %s", i, f.Algorithm, f.Params, f.Loc.StartLine, f.RuleID, c.want[i])
				}
			}
		})
	}
}

func TestHybridHalfInCaseArm(t *testing.T) {
	// One SSH file implementing the hybrid and the classical method it
	// builds on: only the hybrid's arm is a half.
	const ssh = `def shared_secret(self, method):
    match method:
        case "curve25519-sha256":
            return X25519PrivateKey.generate()
        case "mlkem768x25519-sha256":
            k = mlkem.MLKEM768PrivateKey.generate()
            if self.client:
                # client side
                e = X25519PrivateKey.generate()
            return k, e
`
	fs := []model.Finding{at(mlkem, 6), at(kex("X25519", "", "X25519PrivateKey.generate"), 4), at(kex("X25519", "", "X25519PrivateKey.generate"), 9)}
	Refine([]byte(ssh), fs)
	if fs[1].RuleID != "QR101" || fs[2].RuleID != RuleHybridHalf {
		t.Fatalf("classical arm %s (want QR101), hybrid arm %s (want %s)", fs[1].RuleID, fs[2].RuleID, RuleHybridHalf)
	}
	if !strings.Contains(fs[2].Message, "mlkem768x25519-sha256") {
		t.Errorf("message %q should name the arm's hybrid", fs[2].Message)
	}

	for _, label := range []string{
		"case X25519MLKEM768, X25519:", // the arm also serves the classical group
		"default:",
		"case 0x11ec:", // a code point names neither
	} {
		src := "// X25519MLKEM768\n\tswitch id {\n\t" + label + "\n\t\tk := ecdh.X25519()\n\t}\n\tvar g = tls.X25519\n"
		fs := []model.Finding{mlkem, at(kex("X25519", "", "ecdh.X25519"), 4)}
		Refine([]byte(src), fs)
		if fs[1].RuleID != "QR101" {
			t.Errorf("%s: rule %s, want QR101", label, fs[1].RuleID)
		}
	}
}

func TestCaseLabel(t *testing.T) {
	lines := bytes.Split([]byte(keySchedule), []byte("\n"))
	for _, c := range []struct {
		line int
		want string
	}{
		{7, "case X25519:"},
		{15, "case X25519MLKEM768:"},
		{23, "case SecP384r1MLKEM1024:"}, // continuation lines and a comment above
		{26, "default:"},
		{5, ""}, // the switch itself
		{4, ""},
		{0, ""},
		{99, ""},
	} {
		if got := strings.TrimSpace(string(caseLabel(lines, c.line))); got != c.want {
			t.Errorf("line %d: label %q, want %q", c.line, got, c.want)
		}
	}

	// After the switch closes, its last label no longer holds a call.
	after := bytes.Split([]byte("func f() {\n\tswitch id {\n\tcase X25519MLKEM768:\n\t\thybrid()\n\t}\n\tk := ecdh.X25519()\n}\n"), []byte("\n"))
	if l := caseLabel(after, 6); l != nil {
		t.Errorf("call after the switch: label %q, want none", l)
	}
	// A C case arm with preprocessor lines and brace-only lines between.
	c := bytes.Split([]byte("    switch (group) {\n    case GROUP_X25519_MLKEM768:\n    {\n#ifdef HAVE_X25519\n        ret = x25519_gen(key);\n#endif\n    }\n"), []byte("\n"))
	if got := string(caseLabel(c, 5)); !strings.Contains(got, "GROUP_X25519_MLKEM768") {
		t.Errorf("C arm: label %q", got)
	}
}

// The curve's group name is how Java and Python build a hybrid's classical
// half. Inside code that names the hybrid it does not mark the file as
// running the standalone group too.
func TestHybridHalfGroupNameInHybridCode(t *testing.T) {
	const java = `public class X25519MLKEM768KeyAgreement
{
    public byte[] agree(PublicKey peer) throws Exception
    {
        KeyAgreement ka = KeyAgreement.getInstance("X25519");
        ka.init(priv);
        return ka.generateSecret();
    }
}
`
	const python = `class SecP256r1MLKEM768:
    def generate(self):
        self.k = mlkem.MLKEM768PrivateKey.generate()
        self.e = ec.generate_private_key(ec.SECP256R1())
`
	// Shaped like Bouncy Castle's OpenPGP encryptor: the standalone path
	// names "X25519" in a method that says nothing about the hybrid.
	const neutral = `class Encryptor
{
    byte[] encrypt(int alg)
    {
        if (alg == X25519_TAG)
        {
            return encryptWith(new X25519Agreement(), "X25519");
        }
        // ML-KEM-768 + X25519 (mlkem768x25519)
        return encryptHybrid(new X25519Agreement());
    }
}
`
	const pyNeutral = `def standalone():
    return ec.generate_private_key(ec.SECP256R1())

class SecP256r1MLKEM768:
    def generate(self):
        self.e = ec.generate_private_key(ec.SECP256R1())
`
	x := kex("X25519", "", "KeyAgreement.getInstance")
	p256 := kex("ECDH", "P-256", "ec.generate_private_key")
	for _, c := range []struct {
		name string
		src  string
		in   []model.Finding
		want []string
	}{
		{"Java class names the hybrid", java, []model.Finding{at(mlkem, 6), at(x, 5)}, []string{"QR600", RuleHybridHalf}},
		{"Python class names the hybrid", python, []model.Finding{at(mlkem, 3), at(p256, 4)}, []string{"QR600", RuleHybridHalf}},
		{"group name in a neutral method still counts", neutral,
			[]model.Finding{mlkem, at(x, 7), at(x, 10)}, []string{"QR600", "QR101", "QR101"}},
		{"Python: one standalone use is enough", pyNeutral,
			[]model.Finding{mlkem, at(p256, 2), at(p256, 6)}, []string{"QR600", "QR101", "QR101"}},
		// A group list offers the standalone group; the hybrid on the same
		// line does not excuse it.
		{"group list on one line", `GROUPS = ("X25519MLKEM768", "x25519")`,
			[]model.Finding{mlkem, at(x, 1)}, []string{"QR600", "QR101"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			Refine([]byte(c.src), c.in)
			for i, f := range c.in {
				if f.RuleID != c.want[i] {
					t.Errorf("finding %d (line %d): rule %s, want %s", i, f.Loc.StartLine, f.RuleID, c.want[i])
				}
			}
		})
	}
}

// A case label split over lines is read whole.
func TestCaseLabelMultiLine(t *testing.T) {
	const src = "// X25519MLKEM768\n\tswitch id {\n\tcase SecP256r1MLKEM768,\n\t\tX25519MLKEM768:\n\t\tk := ecdh.X25519()\n\t}\n\tvar g = tls.X25519\n"
	lines := bytes.Split([]byte(src), []byte("\n"))
	if got := string(caseLabel(lines, 5)); got != "\tcase SecP256r1MLKEM768, X25519MLKEM768:" {
		t.Errorf("label %q", got)
	}
	fs := []model.Finding{mlkem, at(kex("X25519", "", "ecdh.X25519"), 5)}
	Refine([]byte(src), fs)
	if fs[1].RuleID != RuleHybridHalf {
		t.Errorf("call under a two-line hybrid label: rule %s, want %s", fs[1].RuleID, RuleHybridHalf)
	}
	// "::" is not the end of a label; the colon after the name is.
	cpp := bytes.Split([]byte("  switch (g) {\n  case Group::X25519MLKEM768:\n    f();\n"), []byte("\n"))
	if got := strings.TrimSpace(string(caseLabel(cpp, 3))); got != "case Group::X25519MLKEM768:" {
		t.Errorf("C++ label %q", got)
	}
}
