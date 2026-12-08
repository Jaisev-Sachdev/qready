package protocol

import (
	"bytes"
	"slices"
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

// scopeText shows a scope as the test writes it: "case X25519:" for a
// label, the bare name for a declaration.
func scopeText(ss []scope) []string {
	var out []string
	for _, s := range ss {
		out = append(out, strings.TrimSpace(string(s.text)))
	}
	return out
}

func TestScopes(t *testing.T) {
	lines := bytes.Split([]byte(keySchedule), []byte("\n"))
	for _, c := range []struct {
		line int
		want []string
	}{
		{7, []string{"case X25519:", "keyExchangeForCurveID"}},
		{15, []string{"case X25519MLKEM768:", "keyExchangeForCurveID"}},
		{23, []string{"case SecP384r1MLKEM1024:", "keyExchangeForCurveID"}}, // continuation lines and a comment above
		{26, []string{"default:", "keyExchangeForCurveID"}},
		{5, []string{"keyExchangeForCurveID"}}, // the switch itself
		{3, nil},
		{0, nil},
		{99, nil},
	} {
		if got := scopeText(scopes(lines, c.line)); !slices.Equal(got, c.want) {
			t.Errorf("line %d: scopes %q, want %q", c.line, got, c.want)
		}
	}

	for _, c := range []struct {
		name, src string
		line      int
		want      []string
	}{
		{"after the switch closes, its last label no longer holds a call",
			"func f() {\n\tswitch id {\n\tcase X25519MLKEM768:\n\t\thybrid()\n\t}\n\tk := ecdh.X25519()\n}\n", 6, []string{"f"}},
		{"C arm with preprocessor and brace-only lines",
			"static int\ngen(int group)\n{\n    switch (group) {\n    case GROUP_X25519_MLKEM768:\n    {\n#ifdef HAVE_X25519\n        ret = x25519_gen(key);\n#endif\n    }\n",
			8, []string{"case GROUP_X25519_MLKEM768:", "gen"}},
		{"C function", "static int X25519MakeKey(WOLFSSL* ssl, curve25519_key* key,\n                         ecc_key* peer)\n{\n    int ret;\n    ret = wc_curve25519_make_key(ssl->rng, 32, key);\n",
			5, []string{"X25519MakeKey"}},
		{"Java method in a class, Allman braces, throws clause",
			"public class Gen\n{\n    @Override\n    public byte[] decrypt(int alg, AsymmetricKeyParameter peer)\n        throws PGPException\n    {\n        switch (alg)\n        {\n            case PublicKeyAlgorithmTags.X25519:\n                return BcUtil.getSecret(new X25519Agreement(), priv, peer);\n",
			10, []string{"case PublicKeyAlgorithmTags.X25519:", "decrypt", "Gen"}},
		{"Python method in a class", "class KexMLKEM768X25519:\n    def _x25519_exchange(self, peer):\n        if peer:\n            k = X25519PrivateKey.generate()\n",
			4, []string{"_x25519_exchange", "KexMLKEM768X25519"}},
		{"Go method and package-level var", "var mlkem768X25519 = &hybridKEM{\n\tcurve: ecdh.X25519(),\n}\nfunc (k *kem) Gen() {\n\tif err != nil {\n\t\treturn nil, err\n\t}\n\tx := ecdh.X25519()\n}\n",
			8, []string{"Gen", "kem"}}, // the receiver type is a scope outside the method
		{"Go var", "var mlkem768X25519 = &hybridKEM{\n\tcurve: ecdh.X25519(),\n}\n", 2, []string{"mlkem768X25519"}},
		{"Go generic receiver", "func (k *hybrid[T]) share() {\n\tx := ecdh.X25519()\n}\n", 2, []string{"share", "hybrid"}},
		{"Go signature over several lines", "func x25519Share(\n\tpeer []byte,\n) []byte {\n\treturn ecdh.X25519()\n}\n",
			4, []string{"x25519Share"}},
		{"Python signature over several lines", "class KexMLKEM768X25519:\n    def _x25519_exchange(\n        self, peer\n    ):\n        k = X25519PrivateKey.generate()\n",
			5, []string{"_x25519_exchange", "KexMLKEM768X25519"}},
		{"Rust pub(crate) mod and const fn", "pub(crate) mod kex {\n    pub const fn x25519_len() -> usize {\n        32\n", 3, []string{"x25519_len", "kex"}},
		{"Rust impl block", "impl X25519MLKEM768 {\n    fn x25519_share(&self) -> [u8; 32] {\n        x25519(self.sk, self.peer)\n", 3, []string{"x25519_share", "X25519MLKEM768"}},
		{"Rust pub(crate) fn", "pub(crate) fn x25519_share(peer: &[u8]) -> [u8; 32] {\n    x25519(secret, peer)\n", 2, []string{"x25519_share"}},
		{"JavaScript class method", "class Kex {\n  async x25519Share(peer) {\n    return x25519.getSharedSecret(priv, peer)\n", 3, []string{"x25519Share", "Kex"}},
		{"TypeScript method with a return type", "export class Kex {\n  private deriveX25519(peer: Uint8Array): Uint8Array {\n    return x25519.getSharedSecret(priv, peer)\n",
			3, []string{"deriveX25519", "Kex"}},
		{"a call with a callback is not a method", "class Kex {\n  run(function () {\n    x25519.getSharedSecret(priv, peer)\n", 3, []string{"Kex"}},
		{"Java annotation on the method's line", "public class Gen\n{\n    @Override public byte[] x25519Agree(byte[] peer)\n    {\n        return agree(new X25519Agreement(), peer);\n",
			5, []string{"x25519Agree", "Gen"}},
		{"Java arrow label", "    switch (alg) {\n        case X25519 -> {\n            k = new X25519Agreement();\n", 3, []string{"case X25519 -> {"}},
		{"statements are not declarations", "func f() {\n\tfor i := range xs {\n\t\tdefer close(i)\n\t\treturn encrypt(pub,\n\t\t\tecdh.X25519())\n",
			5, []string{"f"}},
	} {
		lines := bytes.Split([]byte(c.src), []byte("\n"))
		if got := scopeText(scopes(lines, c.line)); !slices.Equal(got, c.want) {
			t.Errorf("%s: scopes %q, want %q", c.name, got, c.want)
		}
	}
}

// lineOf returns the 1-based line of the first line containing s.
func lineOf(t *testing.T, src, s string) int {
	t.Helper()
	for i, l := range strings.Split(src, "\n") {
		if strings.Contains(l, s) {
			return i + 1
		}
	}
	t.Fatalf("%q not in source", s)
	return 0
}

func TestHybridHalfScopes(t *testing.T) {
	// age's tag package: a classic P-256 recipient next to the hybrid one.
	const ageTag = `package tag

// mlkem768p256tag recipients.

func NewClassicRecipient(publicKey []byte) (*Recipient, error) {
	k, err := hpke.DHKEM(ecdh.P256()).NewPublicKey(publicKey)
	return &Recipient{k}, err
}

func NewHybridRecipient(publicKey []byte) (*Recipient, error) {
	c := ecdh.P256()
	k, err := hpke.MLKEM768P256().NewPublicKey(publicKey)
	return &Recipient{k}, err
}
`
	// age's plugin package: a native X25519 recipient next to the hybrid.
	const agePlugin = `package plugin

// EncodeHybridRecipient encodes a native MLKEM768-X25519 recipient.

func EncodeX25519Recipient(pk *ecdh.PublicKey) (string, error) {
	if pk.Curve() != ecdh.X25519() {
		return "", errWrongCurve
	}
	return bech32.Encode("age", pk.Bytes())
}

func EncodeHybridRecipient(pq *mlkem.EncapsulationKey768, t *ecdh.PublicKey) (string, error) {
	if t.Curve() != ecdh.X25519() {
		return "", errWrongCurve
	}
	return bech32.Encode("age1pq", pk.Bytes())
}
`
	// Bouncy Castle's OpenPGP key pair generator.
	const bcGen = `public class BcPGPKeyPairGeneratorProvider
{
    public PGPKeyPair generateX25519KeyPair()
    {
        X25519KeyPairGenerator gen = new X25519KeyPairGenerator();
        return new BcPGPKeyPair(version, PublicKeyAlgorithmTags.X25519, gen.generateKeyPair(), creationTime);
    }

    public PGPKeyPair generateMLKEM768X25519KeyPair()
    {
        return generateMLKEMCompositeKeyPair(PublicKeyAlgorithmTags.MLKEM768_X25519);
    }

    private PGPKeyPair generateMLKEMCompositeKeyPair(int algorithm)
    {
        MLKEMKeyPairGenerator mlkemGen = new MLKEMKeyPairGenerator();
        if (algorithm == PublicKeyAlgorithmTags.MLKEM768_X25519)
        {
            X25519KeyPairGenerator gen = new X25519KeyPairGenerator();
        }
    }

    public PGPKeyPair generateLegacyX25519KeyPair()
    {
        X25519KeyPairGenerator gen = new X25519KeyPairGenerator();
    }
}
`
	// Bouncy Castle's decryptor callback: one switch, the hybrid and the
	// standalone X25519 algorithm.
	const bcDecrypt = `class Callback
{
    public byte[] decapsulate(int keyAlgorithm, byte[] ct)
    {
        switch (keyAlgorithm)
        {
            case PublicKeyAlgorithmTags.MLKEM768_X25519:
                return combine(mlkem.decapsulate(ct), BcUtil.getSecret(new X25519Agreement(), priv, peer));
            case PublicKeyAlgorithmTags.X25519:
                return BcUtil.getSecret(new X25519Agreement(), priv, peer);
        }
    }
}
`
	// wolfSSL: one X25519 key-share function serves the standalone group
	// and the hybrids.
	const wolf = `static int TLSX_KeyShare_GenX25519Key(WOLFSSL *ssl, KeyShareEntry* kse)
{
    int ret;
#ifdef HAVE_CURVE25519
    ret = wc_curve25519_make_key(ssl->rng, CURVE25519_KEYSIZE, key);
#endif
    return ret;
}

int TLSX_KeyShare_Use(int group)
{
    switch (group) {
        case WOLFSSL_ECC_X25519:
            return TLSX_KeyShare_GenX25519Key(ssl, kse);
        case WOLFSSL_X25519MLKEM768:
            return TLSX_KeyShare_GenPqcHybridKey(ssl, kse);
    }
}
`
	// paramiko: a helper named after the curve inside the hybrid's class.
	const paramiko = `class KexMLKEM768X25519:
    name = "mlkem768x25519-sha256"

    def _x25519_exchange(self, peer_pub_bytes):
        priv = X25519PrivateKey.generate()
        return priv.exchange(X25519PublicKey.from_public_bytes(peer_pub_bytes))
`
	// A top-level helper named after the curve: it may serve a standalone
	// exchange too, so it stays classical.
	const helper = `package kex

// mlkem768x25519-sha256

func x25519Share() []byte {
	k, _ := ecdh.X25519().GenerateKey(rand.Reader)
	return k.PublicKey().Bytes()
}
`
	// Classic McEliece is post-quantum, not "classic".
	const mceliece = `# mlkem768x25519 and Classic McEliece hybrids
def classic_mceliece_x_wing(pk):
    e = X25519PrivateKey.generate()
`

	x := func(src, at, sym string) model.Finding {
		return model.Finding{RuleID: "QR101", Algorithm: "X25519", Symbol: sym, Loc: model.Location{StartLine: lineOf(t, src, at)}}
	}
	bcX := kex("X25519", "", "new X25519KeyPairGenerator")
	p256 := func(src, at string) model.Finding {
		return model.Finding{RuleID: "QR101", Algorithm: "ECDH", Params: "P-256", Symbol: "ecdh.P256", Loc: model.Location{StartLine: lineOf(t, src, at)}}
	}
	cases := []struct {
		name string
		src  string
		in   []model.Finding
		want []string
	}{
		{"age NewClassicRecipient / NewHybridRecipient", ageTag,
			[]model.Finding{mlkem, p256(ageTag, "hpke.DHKEM(ecdh.P256())"), p256(ageTag, "c := ecdh.P256()")},
			[]string{"QR600", "QR101", RuleHybridHalf}},
		{"age EncodeX25519Recipient / EncodeHybridRecipient", agePlugin,
			[]model.Finding{mlkem, x(agePlugin, "pk.Curve() != ecdh.X25519()", "ecdh.X25519"), x(agePlugin, "t.Curve() != ecdh.X25519()", "ecdh.X25519")},
			[]string{"QR600", "QR101", RuleHybridHalf}},
		{"Bouncy Castle key pair generator", bcGen,
			// generateX25519KeyPair, the composite's if-arm, generateLegacyX25519KeyPair
			[]model.Finding{mlkem, at(bcX, 5), at(bcX, 19), at(bcX, 25)},
			[]string{"QR600", "QR101", RuleHybridHalf, "QR101"}},
		{"Bouncy Castle decryptor switch", bcDecrypt,
			[]model.Finding{mlkem, x(bcDecrypt, "return combine(", "new X25519Agreement"), x(bcDecrypt, "                return BcUtil.getSecret", "new X25519Agreement")},
			[]string{"QR600", RuleHybridHalf, "QR101"}},
		{"wolfSSL shared key-share function", wolf,
			[]model.Finding{mlkem, x(wolf, "wc_curve25519_make_key", "wc_curve25519_make_key")},
			[]string{"QR600", "QR101"}},
		{"paramiko helper inside the hybrid's class", paramiko,
			[]model.Finding{mlkem, x(paramiko, "X25519PrivateKey.generate", "X25519PrivateKey.generate"), x(paramiko, "from_public_bytes", "X25519PublicKey.from_public_bytes")},
			[]string{"QR600", RuleHybridHalf, RuleHybridHalf}},
		{"top-level helper named after the curve", helper,
			[]model.Finding{mlkem, x(helper, "ecdh.X25519().GenerateKey", "ecdh.X25519")},
			[]string{"QR600", "QR101"}},
		{"Classic McEliece is not classical", mceliece,
			[]model.Finding{mlkem, x(mceliece, "X25519PrivateKey.generate", "X25519PrivateKey.generate")},
			[]string{"QR600", RuleHybridHalf}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			Refine([]byte(c.src), c.in)
			for i, f := range c.in {
				if f.RuleID != c.want[i] {
					t.Errorf("finding %d (%s line %d): rule %s, want %s", i, f.Symbol, f.Loc.StartLine, f.RuleID, c.want[i])
				}
			}
		})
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
		// The class names the hybrid, so its call is the half even though the
		// file also runs the standalone group.
		{"Python: standalone use and the hybrid's class", pyNeutral,
			[]model.Finding{mlkem, at(p256, 2), at(p256, 6)}, []string{"QR600", "QR101", RuleHybridHalf}},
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
	if got := scopeText(scopes(lines, 5)); !slices.Equal(got, []string{"case SecP256r1MLKEM768, X25519MLKEM768:"}) {
		t.Errorf("scopes %q", got)
	}
	fs := []model.Finding{mlkem, at(kex("X25519", "", "ecdh.X25519"), 5)}
	Refine([]byte(src), fs)
	if fs[1].RuleID != RuleHybridHalf {
		t.Errorf("call under a two-line hybrid label: rule %s, want %s", fs[1].RuleID, RuleHybridHalf)
	}
	// "::" is not the end of a label; the colon after the name is.
	cpp := bytes.Split([]byte("  switch (g) {\n  case Group::X25519MLKEM768:\n    f();\n"), []byte("\n"))
	if got := scopeText(scopes(cpp, 3)); !slices.Equal(got, []string{"case Group::X25519MLKEM768:"}) {
		t.Errorf("C++ label %q", got)
	}
}

// TestHybridHalfReview covers the review of round 2: each case was a wrong
// rule before its fix.
func TestHybridHalfReview(t *testing.T) {
	x := func(sym string) model.Finding { return kex("X25519", "", sym) }
	for _, c := range []struct {
		name string
		src  string
		at   []string // a line holding each X25519 call
		want []string
	}{
		// 1. An outer hybrid scope wins over an inner classic-named helper.
		{"classic-named helper in the hybrid's class", `class KexMLKEM768X25519:
    def _classical_share(self):
        return X25519PrivateKey.generate()
`, []string{"X25519PrivateKey.generate"}, []string{RuleHybridHalf}},

		// 2. "Hybrid" alone is also classical hybrid encryption (ECIES, HPKE).
		{"hybrid without a PQ word", `// X25519MLKEM768 next to classical HPKE
var suites = []tls.CurveID{tls.X25519}

func eciesHybridEncrypt(pub []byte) {
	k := ecdh.X25519()
}

func mlkemHybridEncrypt(pub []byte) {
	h := ecdh.X25519()
}
`, []string{"k := ecdh.X25519()", "h := ecdh.X25519()"}, []string{"QR101", RuleHybridHalf}},

		// 3. A default arm takes what the hybrid's label does not.
		{"default arm in a hybrid-named function", `// x25519mlkem768
func x25519MLKEM768Share(group CurveID) {
	switch group {
	case X25519MLKEM768:
		h := ecdh.X25519()
	case 1:
		n := ecdh.X25519()
	default:
		s := ecdh.X25519()
	}
}
`, []string{"h := ecdh.X25519()", "n := ecdh.X25519()", "s := ecdh.X25519()"}, []string{RuleHybridHalf, RuleHybridHalf, "QR101"}},
		{"Python wildcard arm", `def share_mlkem768x25519(self, kind):
    match kind:
        case _:
            return X25519PrivateKey.generate()
`, []string{"X25519PrivateKey.generate"}, []string{"QR101"}},

		// 4. A Go method's receiver type is a scope outside the method.
		{"curve-named method on the hybrid's type", `// X25519MLKEM768
func (k *X25519MLKEM768) x25519Share() []byte {
	return ecdh.X25519()
}
`, []string{"return ecdh.X25519()"}, []string{RuleHybridHalf}},

		// 5. A signature over several lines is read from its first line.
		{"curve-named function, parameters on later lines", `// mlkem768x25519
func x25519Share(
	peer []byte,
) []byte {
	return ecdh.X25519()
}
`, []string{"return ecdh.X25519()"}, []string{"QR101"}},

		// 6. Java's arrow labels name the classical group too.
		{"Java case X25519 ->", `class Agree
{
    byte[] agree(int alg)
    {
        switch (alg)
        {
            case X25519 -> {
                k = new X25519Agreement();
            }
            case MLKEM768_X25519 -> {
                h = new X25519Agreement();
            }
        }
    }
}
`, []string{"k = new X25519Agreement()", "h = new X25519Agreement()"}, []string{"QR101", RuleHybridHalf}},

		// 7. Declarations in Rust, JavaScript and annotated Java.
		{"Rust pub(crate) fn", `// mlkem768x25519
pub(crate) fn x25519_share(peer: &[u8]) -> [u8; 32] {
    x25519(secret, peer)
}
`, []string{"x25519(secret"}, []string{"QR101"}},
		{"JavaScript class method", `// X25519MLKEM768
class Kex {
  x25519Share(peer) {
    return x25519.getSharedSecret(priv, peer)
  }
}
`, []string{"getSharedSecret"}, []string{"QR101"}},
		{"Java annotation on the method's line", `// X25519MLKEM768
public class Kex
{
    @Override public byte[] x25519Agree(byte[] peer)
    {
        return agree(new X25519Agreement(), peer);
    }
}
`, []string{"new X25519Agreement()"}, []string{"QR101"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			fs := []model.Finding{mlkem}
			for _, s := range c.at {
				fs = append(fs, at(x(s), lineOf(t, c.src, s)))
			}
			Refine([]byte(c.src), fs)
			for i, f := range fs[1:] {
				if f.RuleID != c.want[i] {
					t.Errorf("%q (line %d): rule %s, want %s", c.at[i], f.Loc.StartLine, f.RuleID, c.want[i])
				}
			}
		})
	}
}
