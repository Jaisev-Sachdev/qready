package model

import "testing"

// A version bump that keeps the verdict must keep the fingerprint (baseline
// --fail-on new, SARIF alert identity); code findings still use Params.
func TestFingerprintIgnoresVersionParams(t *testing.T) {
	dep := func(ver string) Finding {
		return Finding{RuleID: "QR401", Algorithm: "ECDH/Ed25519", Symbol: "go:golang.org/x/crypto",
			Params: ver, Tier: TierDependency, Loc: Location{File: "go.mod", StartLine: 7}}
	}
	a, b := dep("v0.20.0"), dep("v0.21.0")
	if a.ComputeFingerprint() != b.ComputeFingerprint() {
		t.Error("dependency fingerprint changed with the version")
	}
	c := dep("v0.40.0")
	c.RuleID, c.Algorithm = "QR402", "ML-KEM"
	if c.ComputeFingerprint() == a.ComputeFingerprint() {
		t.Error("a bump that changes the verdict must change the fingerprint")
	}
	other := dep("v0.20.0")
	other.Loc.File = "svc/go.mod"
	if other.ComputeFingerprint() == a.ComputeFingerprint() {
		t.Error("the same library in another manifest is another finding")
	}

	posture := func(goLine string) Finding {
		return Finding{RuleID: "QR500", Algorithm: "X25519MLKEM768", Symbol: "go directive", Params: goLine,
			Tier: TierPosture, Loc: Location{File: "go.mod", StartLine: 3}}
	}
	if p, q := posture("go 1.24"), posture("go 1.25.1"); p.ComputeFingerprint() != q.ComputeFingerprint() {
		t.Error("posture fingerprint changed with the go directive")
	}

	code := func(params string) Finding {
		return Finding{RuleID: "QR100", Algorithm: "RSA", Symbol: "rsa.GenerateKey", Params: params,
			Tier: TierAST, Loc: Location{File: "a.go", StartLine: 3}}
	}
	if x, y := code("2048"), code("4096"); x.ComputeFingerprint() == y.ComputeFingerprint() {
		t.Error("code findings must keep Params in the fingerprint")
	}
}
