package deps

import (
	"strings"
	"testing"

	"github.com/Jaisev-Sachdev/qready/internal/model"
	"github.com/Jaisev-Sachdev/qready/internal/ruleset"
)

func TestDefaultDBIntegrity(t *testing.T) {
	db := DefaultDB()
	if db.AsOf() == "" {
		t.Fatal("libs.yaml: missing as_of")
	}
	if n := len(db.Libs()); n < 50 {
		t.Errorf("libs.yaml: %d entries, want >= 50", n)
	}
	algs := ruleset.Default().Algorithms
	for _, l := range db.Libs() {
		// Honesty rule: a pq_since version must have been checked.
		if l.PQSince != "" && !l.Verified {
			t.Errorf("%s: pq_since %q set but verified: false", l.Name, l.PQSince)
		}
		if l.URL == "" {
			t.Errorf("%s: no citation url", l.Name)
		}
		if l.PQ != PQNone && len(l.PQAlgorithms) == 0 {
			t.Errorf("%s: pq %s but no pq_algorithms", l.Name, l.PQ)
		}
		for _, a := range append(append([]string{}, l.Classical...), l.PQAlgorithms...) {
			if _, ok := algs[a]; !ok {
				t.Errorf("%s: algorithm %q not in rules/algorithms.yaml", l.Name, a)
			}
		}
	}
	for _, id := range []string{"QR400", "QR401", "QR402", "QR403"} {
		if ruleset.Default().Rule(id) == nil {
			t.Errorf("rule %s missing from rules.yaml", id)
		}
	}
}

func TestLoadDBValidation(t *testing.T) {
	bad := []string{
		"as_of: x\nlibs:\n  - {ecosystem: rubygems, name: a, pq: none, url: u}\n",
		"as_of: x\nlibs:\n  - {ecosystem: npm, name: a, pq: maybe, url: u}\n",
		"as_of: x\nlibs:\n  - {ecosystem: npm, name: a, pq: none, pq_since: '1.0', url: u}\n",
		"as_of: x\nlibs:\n  - {ecosystem: npm, name: a, pq: none, url: u}\n  - {ecosystem: npm, name: A, pq: none, url: u}\n",
		"as_of: x\nlibs:\n  - {ecosystem: npm, name: a, pq: none, url: u, typo: 1}\n",
	}
	for _, b := range bad {
		if _, err := LoadDB([]byte(b)); err == nil {
			t.Errorf("LoadDB accepted invalid input:\n%s", b)
		}
	}
}

func TestLookup(t *testing.T) {
	db := DefaultDB()
	for _, c := range []struct{ eco, name, want string }{
		{EcoGo, "github.com/golang-jwt/jwt/v4", "github.com/golang-jwt/jwt/v5"},
		{EcoPyPI, "PyNaCl", "pynacl"},
		{EcoPyPI, "pycryptodomex", "pycryptodome"},
		{EcoCargo, "pqcrypto-mlkem", "pqcrypto"},
		{EcoCargo, "aws_lc_rs", "aws-lc-rs"},
		{EcoMaven, "org.bouncycastle:bcprov-jdk15on", "org.bouncycastle:bcprov-jdk18on"},
		{EcoNPM, "@noble/post-quantum", "@noble/post-quantum"},
	} {
		l := db.Lookup(c.eco, c.name)
		if l == nil || l.Name != c.want {
			t.Errorf("Lookup(%s, %s) = %v, want %s", c.eco, c.name, l, c.want)
		}
	}
	if db.Lookup(EcoNPM, "left-pad") != nil {
		t.Error("left-pad should not match")
	}
}

type wantF struct {
	rule string
	conf model.Confidence
	ctx  model.Context
	file string
	line int
}

func findingsFor(t *testing.T, rels ...string) map[string]model.Finding {
	t.Helper()
	var all []model.Dependency
	for _, r := range rels {
		all = append(all, parseFixture(t, r)...)
	}
	out := map[string]model.Finding{}
	for _, f := range Findings(all, nil) {
		if _, dup := out[f.Symbol]; dup {
			t.Errorf("duplicate finding for %s", f.Symbol)
		}
		out[f.Symbol] = f
		if f.Tier != model.TierDependency {
			t.Errorf("%s: tier %s", f.Symbol, f.Tier)
		}
		if f.Message == "" || f.Algorithm == "" {
			t.Errorf("%s: empty message/algorithm: %+v", f.Symbol, f)
		}
	}
	return out
}

func expect(t *testing.T, got map[string]model.Finding, want map[string]wantF) {
	t.Helper()
	for sym, w := range want {
		f, ok := got[sym]
		if !ok {
			t.Errorf("missing finding for %s", sym)
			continue
		}
		if f.RuleID != w.rule || f.Confidence != w.conf || f.Context != w.ctx {
			t.Errorf("%s: got %s/%s/ctx=%q, want %s/%s/ctx=%q (%s)", sym, f.RuleID, f.Confidence, f.Context, w.rule, w.conf, w.ctx, f.Message)
		}
		if w.file != "" && (f.Loc.File != w.file || f.Loc.StartLine != w.line) {
			t.Errorf("%s: at %s:%d, want %s:%d", sym, f.Loc.File, f.Loc.StartLine, w.file, w.line)
		}
	}
	if len(got) != len(want) {
		t.Errorf("got %d findings, want %d", len(got), len(want))
	}
}

func TestFindingsGo(t *testing.T) {
	got := findingsFor(t, "gomod/go.mod")
	expect(t, got, map[string]wantF{
		"go:github.com/golang-jwt/jwt/v5": {"QR400", model.ConfHigh, "", "gomod/go.mod", 6},
		"go:golang.org/x/crypto":          {"QR401", model.ConfHigh, "", "gomod/go.mod", 7},
		"go:github.com/cloudflare/circl":  {"QR402", model.ConfHigh, "", "gomod/go.mod", 8},
		"go:filippo.io/age":               {"QR401", model.ConfHigh, "", "gomod/go.mod", 11},
	})
	if f := got["go:golang.org/x/crypto"]; f.Fix.Library != "golang.org/x/crypto >= v0.38.0" {
		t.Errorf("x/crypto fix library = %q", f.Fix.Library)
	}
	if !strings.Contains(got["go:github.com/cloudflare/circl"].Message, "[transitive]") {
		t.Errorf("circl should be marked transitive: %s", got["go:github.com/cloudflare/circl"].Message)
	}
}

// package.json + package-lock.json in one directory: one finding per
// library, located on the lockfile's hoisted entry.
func TestFindingsNPMLockfilePreferred(t *testing.T) {
	got := findingsFor(t, "npm/package.json", "npm/package-lock.json")
	expect(t, got, map[string]wantF{
		"npm:jose":                {"QR401", model.ConfHigh, "", "npm/package-lock.json", 18},
		"npm:jsonwebtoken":        {"QR400", model.ConfHigh, "", "npm/package-lock.json", 22},
		"npm:tweetnacl":           {"QR400", model.ConfHigh, model.CtxTest, "npm/package-lock.json", 28},
		"npm:@noble/post-quantum": {"QR403", model.ConfHigh, "", "npm/package-lock.json", 32},
	})
	if p := got["npm:jose"].Params; p != "5.9.6" {
		t.Errorf("jose version %q, want hoisted 5.9.6", p)
	}
}

func TestFindingsManifestOnlyRange(t *testing.T) {
	got := findingsFor(t, "npm/package.json")
	// ^5.9.0 floor is below jose 6.1.0 (first ML-DSA release): not locked, so MEDIUM.
	if f := got["npm:jose"]; f.RuleID != "QR401" || f.Confidence != model.ConfMedium {
		t.Errorf("jose range: %s/%s %s", f.RuleID, f.Confidence, f.Message)
	}
	deps := []model.Dependency{{Ecosystem: EcoNPM, Name: "jose", Version: "^6.2.0", Manifest: "package.json", Direct: true}}
	if f := Findings(deps, nil)[0]; f.RuleID != "QR402" || f.Confidence != model.ConfMedium {
		t.Errorf("jose ^6.2.0: %s/%s", f.RuleID, f.Confidence)
	}
}

// Upper bounds are not floors, "||" takes the lowest alternative, and an npm
// partial version is a range (review inputs).
func TestFindingsRanges(t *testing.T) {
	for _, c := range []struct {
		file, src string
		rule      string
		conf      model.Confidence
		msg       string
	}{
		{"requirements.txt", "cryptography<49\n", "QR401", model.ConfLow, "no lower bound"},
		{"requirements.txt", "cryptography<=50\n", "QR401", model.ConfLow, "no lower bound"},
		{"requirements.txt", "cryptography>=48,<50\n", "QR402", model.ConfMedium, "only PQ-capable"},
		{"requirements.txt", "cryptography~=46.0\n", "QR401", model.ConfMedium, "may resolve below"},
		{"requirements.txt", "cryptography==48.*\n", "QR402", model.ConfMedium, "only PQ-capable"},
		{"requirements.txt", "cryptography==1!1.0\n", "QR402", model.ConfHigh, "available in this version"}, // epoch 1 > any epoch-0 release
		{"package.json", `{"dependencies":{"jose":"<7"}}`, "QR401", model.ConfLow, "no lower bound"},
		{"package.json", `{"dependencies":{"jose":"^7 || ^5"}}`, "QR401", model.ConfMedium, "may resolve below"},
		{"package.json", `{"dependencies":{"jose":"^5 || ^7"}}`, "QR401", model.ConfMedium, "may resolve below"},
		{"package.json", `{"dependencies":{"jose":"^6.1.0 || ^7"}}`, "QR402", model.ConfMedium, "only PQ-capable"},
		{"package.json", `{"dependencies":{"jose":"6"}}`, "QR401", model.ConfMedium, "may resolve below"},
		{"package.json", `{"dependencies":{"jose":"6.x"}}`, "QR401", model.ConfMedium, "may resolve below"},
		{"package.json", `{"dependencies":{"jose":"7"}}`, "QR402", model.ConfMedium, "only PQ-capable"},
		{"package.json", `{"dependencies":{"jose":"6.1.0"}}`, "QR402", model.ConfHigh, "available in this version"},
		{"package.json", `{"dependencies":{"jose":"*"}}`, "QR401", model.ConfLow, "no lower bound"},
		{"package.json", `{"dependencies":{"jose":"latest"}}`, "QR402", model.ConfLow, "not a range"},
		{"package.json", `{"dependencies":{"jose":"github:panva/jose#v6.1.0"}}`, "QR402", model.ConfLow, "not a range"},
		{"pom.xml", "<project><dependencies><dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId><version>(,1.80]</version></dependency></dependencies></project>",
			"QR401", model.ConfLow, "no lower bound"},
		{"pom.xml", "<project><dependencies><dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId><version>[1.79,)</version></dependency></dependencies></project>",
			"QR402", model.ConfMedium, "only PQ-capable"},
		{"pom.xml", "<project><dependencies><dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId><version>[1.70,1.75],[1.80,)</version></dependency></dependencies></project>",
			"QR401", model.ConfMedium, "may resolve below"},
	} {
		ds, err := Parse(c.file, []byte(c.src))
		if err != nil || len(ds) != 1 {
			t.Fatalf("%s %s: %v %+v", c.file, c.src, err, ds)
		}
		fs := Findings(ds, nil)
		if len(fs) != 1 {
			t.Fatalf("%s %q: %d findings", c.file, ds[0].Version, len(fs))
		}
		f := fs[0]
		if f.RuleID != c.rule || f.Confidence != c.conf || !strings.Contains(f.Message, c.msg) {
			t.Errorf("%s %q: got %s/%s %q, want %s/%s containing %q", c.file, ds[0].Version, f.RuleID, f.Confidence, f.Message, c.rule, c.conf, c.msg)
		}
	}
}

func TestFindingsPython(t *testing.T) {
	got := findingsFor(t, "py/requirements.txt")
	expect(t, got, map[string]wantF{
		"pypi:cryptography": {"QR401", model.ConfHigh, "", "py/requirements.txt", 2},
		"pypi:pyjwt":        {"QR400", model.ConfMedium, "", "py/requirements.txt", 3},
		"pypi:paramiko":     {"QR402", model.ConfHigh, "", "py/requirements.txt", 4},
		"pypi:pynacl":       {"QR400", model.ConfMedium, "", "py/requirements.txt", 8},
		"pypi:jwcrypto":     {"QR402", model.ConfHigh, "", "py/requirements.txt", 9},
	})
	got = findingsFor(t, "poetry/poetry.lock", "uv/uv.lock")
	expect(t, got, map[string]wantF{
		"pypi:cryptography": {"QR402", model.ConfHigh, "", "poetry/poetry.lock", 3},
		"pypi:pynacl":       {"QR400", model.ConfHigh, model.CtxTest, "poetry/poetry.lock", 16},
		"pypi:asyncssh":     {"QR401", model.ConfHigh, "", "uv/uv.lock", 13},
	})
}

func TestFindingsMaven(t *testing.T) {
	got := findingsFor(t, "maven/pom.xml")
	expect(t, got, map[string]wantF{
		"maven:org.bouncycastle:bcprov-jdk18on": {"QR401", model.ConfHigh, "", "maven/pom.xml", 23},
		"maven:io.jsonwebtoken:jjwt-api":        {"QR400", model.ConfHigh, "", "maven/pom.xml", 28},
		"maven:com.nimbusds:nimbus-jose-jwt":    {"QR400", model.ConfHigh, "", "maven/pom.xml", 15},
		"maven:org.bouncycastle:bctls-jdk18on":  {"QR402", model.ConfLow, model.CtxTest, "maven/pom.xml", 37},
	})
	got = findingsFor(t, "gradle/gradle.lockfile")
	expect(t, got, map[string]wantF{
		"maven:com.github.mwiede:jsch":          {"QR401", model.ConfHigh, "", "gradle/gradle.lockfile", 4},
		"maven:org.bouncycastle:bcprov-jdk18on": {"QR402", model.ConfHigh, "", "gradle/gradle.lockfile", 5},
	})
}

func TestFindingsCargo(t *testing.T) {
	got := findingsFor(t, "cargo/Cargo.lock")
	expect(t, got, map[string]wantF{
		"cargo:aws-lc-rs":      {"QR402", model.ConfHigh, "", "cargo/Cargo.lock", 5},
		"cargo:ring":           {"QR400", model.ConfHigh, "", "cargo/Cargo.lock", 14},
		"cargo:rustls":         {"QR402", model.ConfHigh, "", "cargo/Cargo.lock", 19},
		"cargo:pqcrypto-mlkem": {"QR403", model.ConfHigh, "", "cargo/Cargo.lock", 28},
	})
}

// The same library in two directories (monorepo) gives two findings; the
// same library twice in one lockfile gives one.
func TestFindingsDedupe(t *testing.T) {
	deps := []model.Dependency{
		{Ecosystem: EcoNPM, Name: "elliptic", Version: "6.5.4", Manifest: "a/package-lock.json", Line: 3},
		{Ecosystem: EcoNPM, Name: "elliptic", Version: "6.6.1", Manifest: "a/package-lock.json", Line: 9, Direct: true},
		{Ecosystem: EcoNPM, Name: "elliptic", Version: "6.5.4", Manifest: "b/package-lock.json", Line: 3},
	}
	fs := Findings(deps, nil)
	if len(fs) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(fs), fs)
	}
	if fs[0].Loc.File != "a/package-lock.json" || fs[0].Params != "6.6.1" || fs[0].Loc.StartLine != 9 {
		t.Errorf("a/: want the direct 6.6.1 entry, got %+v", fs[0])
	}
	if fs[1].Loc.File != "b/package-lock.json" {
		t.Errorf("b/: got %+v", fs[1])
	}
}

func TestFindingsRuleMetadataApplies(t *testing.T) {
	rs := ruleset.Default()
	for _, f := range findingsFor(t, "gomod/go.mod", "cargo/Cargo.lock", "maven/pom.xml") {
		f := f
		if err := rs.Apply(&f); err != nil {
			t.Errorf("%s: %v", f.Symbol, err)
		}
		if f.RuleID == "QR401" && !f.Penalisable() {
			t.Errorf("%s: QR401 should be penalisable after Apply: %+v", f.Symbol, f)
		}
		if f.RuleID != "QR401" && f.Penalisable() {
			t.Errorf("%s: %s should not be penalisable", f.Symbol, f.RuleID)
		}
	}
}

func TestApplyImportScope(t *testing.T) {
	xcrypto := func(ver, manifest string, line int) model.Dependency {
		return model.Dependency{Ecosystem: EcoGo, Name: "golang.org/x/crypto", Version: ver, Manifest: manifest, Line: line, Direct: true}
	}
	cases := []struct {
		name    string
		dep     model.Dependency
		imports []string
		want    string
		msg     string // substring of the rewritten message
	}{
		// QR401: below v0.38.0, the first release with ssh's ML-KEM hybrid.
		{"upgrade, no ssh import", xcrypto("v0.37.0", "go.mod", 6),
			[]string{"golang.org/x/crypto/curve25519", "golang.org/x/crypto/chacha20poly1305"}, "QR400", "so upgrading adds no PQ"},
		{"upgrade, ssh imported", xcrypto("v0.37.0", "go.mod", 6), []string{"golang.org/x/crypto/ssh"}, "QR401", ""},
		// QR401 is scored (dependency-classical), so these three lose a
		// penalty: the exact match moves scores up, never down.
		{"upgrade, only ssh/agent", xcrypto("v0.37.0", "go.mod", 6), []string{"golang.org/x/crypto/ssh/agent"}, "QR400", "so upgrading adds no PQ"},
		{"upgrade, only ssh/terminal", xcrypto("v0.37.0", "go.mod", 6), []string{"golang.org/x/crypto/ssh/terminal"}, "QR400", "so upgrading adds no PQ"},
		{"upgrade, only ssh/knownhosts", xcrypto("v0.37.0", "go.mod", 6), []string{"golang.org/x/crypto/ssh/knownhosts"}, "QR400", "so upgrading adds no PQ"},
		{"upgrade, no Go source analysed", xcrypto("v0.37.0", "go.mod", 6), nil, "QR401", ""},

		// QR402: already PQ-capable, but the PQ is in a package never imported.
		// The labelled false positives of precision v1, with their real imports.
		{"circl", xcrypto("v0.54.0", "go.mod", 7),
			[]string{"golang.org/x/crypto/cryptobyte", "golang.org/x/crypto/blake2b", "golang.org/x/crypto/hkdf", "golang.org/x/crypto/sha3", "golang.org/x/crypto/nacl/box"},
			"QR400", "so this dependency adds no PQ"},
		{"go-ethereum", xcrypto("v0.55.0", "go.mod", 72),
			[]string{"golang.org/x/crypto/pbkdf2", "golang.org/x/crypto/scrypt", "golang.org/x/crypto/ripemd160"}, "QR400", "so this dependency adds no PQ"},
		{"go-ethereum cmd/keeper, indirect", model.Dependency{Ecosystem: EcoGo, Name: "golang.org/x/crypto", Version: "v0.55.0", Manifest: "cmd/keeper/go.mod", Line: 35},
			[]string{"golang.org/x/crypto/pbkdf2"}, "QR400", "so this dependency adds no PQ"},
		{"Go's src/go.mod, pseudo-version", xcrypto("v0.59.1-0.20261123192653-4dc4fb521066", "src/go.mod", 6),
			[]string{"golang.org/x/crypto/cryptobyte", "golang.org/x/crypto/chacha20poly1305"}, "QR400", "so this dependency adds no PQ"},
		{"keepassxc: ssh/terminal is not ssh", xcrypto("v0.52.0", "utils/keepassxc-cr-recovery/go.mod", 5),
			[]string{"golang.org/x/crypto/ssh/terminal"}, "QR400", "so this dependency adds no PQ"},
		{"sigstore-go", xcrypto("v0.59.0", "go.mod", 22),
			[]string{"golang.org/x/crypto/cryptobyte", "golang.org/x/crypto/ed25519"}, "QR400", "so this dependency adds no PQ"},
		{"capable, ssh imported", xcrypto("v0.59.0", "go.mod", 22),
			[]string{"golang.org/x/crypto/ssh", "golang.org/x/crypto/ssh/agent"}, "QR402", ""},
		{"capable, version unresolved, no ssh import", xcrypto("", "go.mod", 3), []string{"golang.org/x/crypto/hkdf"}, "QR400", "so this dependency adds no PQ"},
		{"capable, no Go source analysed", xcrypto("v0.59.0", "go.mod", 22), nil, "QR402", ""},
		{"library without pq_scope", model.Dependency{Ecosystem: EcoGo, Name: "github.com/cloudflare/circl", Version: "v1.6.1", Manifest: "go.mod", Line: 5, Direct: true},
			[]string{"golang.org/x/crypto/hkdf"}, "QR402", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fs := Findings([]model.Dependency{c.dep}, DefaultDB())
			if len(fs) != 1 {
				t.Fatalf("want 1 finding, got %d", len(fs))
			}
			before := fs[0]
			m := map[string]bool{}
			for _, i := range c.imports {
				m[i] = true
			}
			ApplyImportScope(fs, DefaultDB(), m)
			f := fs[0]
			if f.RuleID != c.want {
				t.Fatalf("rule %s, want %s (%q)", f.RuleID, c.want, f.Message)
			}
			if c.msg == "" {
				if f.Message != before.Message {
					t.Errorf("finding left as %s should be unchanged, message %q", f.RuleID, f.Message)
				}
				return
			}
			if !strings.Contains(f.Message, c.msg) || !strings.Contains(f.Message, "golang.org/x/crypto/ssh") {
				t.Errorf("message %q, want %q and the scope", f.Message, c.msg)
			}
			if f.Fix.Library != "" || f.Fix.Availability != model.AvailNoneYet || !strings.Contains(f.Fix.Target, "which this repository does not import") {
				t.Errorf("fix %+v, want no library, none-yet and a target saying why", f.Fix)
			}
			if f.Algorithm != "X25519/Ed25519/SSH-key/ECDH" {
				t.Errorf("algorithm %q, want the classical ones", f.Algorithm)
			}
			if f.Confidence != before.Confidence {
				t.Errorf("confidence %s, want %s kept", f.Confidence, before.Confidence)
			}
		})
	}
}
