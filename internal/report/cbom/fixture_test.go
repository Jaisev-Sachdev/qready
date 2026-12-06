package cbom

// Synthetic, realistic scan result shared by this package's tests. The same
// fixture is copied into the html and badge packages (each package keeps its
// own copy so the renderers stay independent).

import (
	"time"

	"github.com/Jaisev-Sachdev/qready/internal/model"
)

func fixtureResult() *model.Result {
	ts := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	f := func(rule, title, alg, params, sym string, role model.Role, exp model.Exposure, st model.Status,
		class string, avail model.Availability, fix, file string, line int, snippet string,
		tier model.Tier, conf model.Confidence, lang string) model.Finding {
		x := model.Finding{
			RuleID: rule, Title: title, Message: title, Algorithm: alg, Params: params, Symbol: sym,
			Role: role, Exposure: exp, Status: st, Class: class, Confidence: conf, Tier: tier,
			Fix:      model.FixInfo{Availability: avail, Target: fix},
			Loc:      model.Location{File: file, StartLine: line, StartCol: 2, EndLine: line, Snippet: snippet},
			Context:  model.CtxProd,
			Language: lang,
		}
		x.Fingerprint = x.ComputeFingerprint()
		return x
	}
	findings := []model.Finding{
		f("QR101", "Classical key agreement (ECDH / DH / X25519 / X448)", "X25519", "", "ecdh.X25519",
			model.RoleKEX, model.ExposureHNDL, model.StatusVulnerable, model.ClassKEXClassical, model.AvailNow,
			"Combine with crypto/mlkem (Go 1.24+), or use crypto/hpke MLKEM768X25519.",
			"internal/handshake/kex.go", 42, "priv, err := ecdh.X25519().GenerateKey(rand.Reader)",
			model.TierAST, model.ConfHigh, "go"),
		f("QR201", "Classical signature (ECDSA / RSA / EdDSA / DSA)", "ECDSA", "P-256", "ecdsa.GenerateKey",
			model.RoleSIG, model.ExposureForgery, model.StatusVulnerable, model.ClassSIGLongLived, model.AvailLibraryUpgrade,
			"crypto/mldsa (Go 1.27+) provides ML-DSA-44/65/87.",
			"release/sign.go", 27, "key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)",
			model.TierAST, model.ConfHigh, "go"),
		f("QR200", "JWT / JOSE classical signature algorithm (short-lived)", "RSA", "RS256", "jwt.SigningMethodRS256",
			model.RoleSIG, model.ExposureForgery, model.StatusVulnerable, model.ClassSIGShortLived, model.AvailNoneYet,
			"No standardised ML-DSA JOSE algorithm is broadly supported yet.",
			"auth/jwt.go", 88, "tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)",
			model.TierAST, model.ConfHigh, "go"),
		f("QR301", "TLS key-exchange groups pinned to classical-only", "TLS-groups", "CurveP256", "tls.Config.CurvePreferences",
			model.RoleKEX, model.ExposureHNDL, model.StatusVulnerable, model.ClassTLSConfigDisables, model.AvailNow,
			"Remove CurvePreferences (nil = Go's default, hybrid since 1.24) or add tls.X25519MLKEM768.",
			"internal/tlsconf/tls.go", 41, "CurvePreferences: []tls.CurveID{tls.CurveP256},",
			model.TierAST, model.ConfHigh, "go"),
		f("QR500", "Go toolchain default offers hybrid ML-KEM", "X25519MLKEM768", "go 1.24", "go directive",
			model.RoleKEX, model.ExposureNone, model.StatusHybrid, "", model.AvailNow, "",
			"go.mod", 3, "go 1.24", model.TierPosture, model.ConfHigh, "go"),
		f("QR600", "Post-quantum / hybrid key exchange in use", "ML-KEM", "ML-KEM-768", "mlkem.GenerateKey768",
			model.RoleKEX, model.ExposureNone, model.StatusPQReady, "", model.AvailNow, "",
			"internal/pq/kem.go", 12, "dk, err := mlkem.GenerateKey768()",
			model.TierAST, model.ConfHigh, "go"),
		f("QR110", "Classical key pair (RSA / EC), use not resolved", "RSA", "2048", "RSA_generate_key_ex",
			model.RoleIdentity, model.ExposureForgery, model.StatusVulnerable, "", model.AvailLibraryUpgrade,
			"Inventory item: decide whether this key encrypts (move to ML-KEM) or signs (plan ML-DSA).",
			"native/keys.c", 19, "RSA_generate_key_ex(rsa, 2048, e, NULL);",
			model.TierLexical, model.ConfMedium, "c"),
		f("QR203", "X.509 certificate issuance / parsing with classical keys", "X.509", "", "x509.CreateCertificate",
			model.RoleCert, model.ExposureForgery, model.StatusInfo, "", model.AvailNoneYet,
			"PQ X.509 is not deployable on the public web yet; inventory only.",
			"internal/pki/issue.go", 55, "der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, pub, caKey)",
			model.TierAST, model.ConfHigh, "go"),
		f("QR401", "Crypto dependency below its first PQ-capable version", "RSA/ECDSA/Ed25519", "v5.2.1", "go:github.com/golang-jwt/jwt/v5",
			model.RoleIdentity, model.ExposureNone, model.StatusVulnerable, model.ClassDependencyClassic, model.AvailLibraryUpgrade,
			"Upgrade the dependency to a PQ-capable release.",
			"go.mod", 9, "github.com/golang-jwt/jwt/v5 v5.2.1", model.TierDependency, model.ConfHigh, ""),
		f("QR602", "TLS endpoint negotiates hybrid ML-KEM", "X25519MLKEM768", "", "tls handshake",
			model.RoleKEX, model.ExposureNone, model.StatusHybrid, "", model.AvailNow, "",
			"tls://example.com:443", 0, "", model.TierProbe, model.ConfHigh, ""),
		f("QR310", "TLS certificate chain uses classical keys/signatures", "ECDSA", "P-256", "certificate chain",
			model.RoleCert, model.ExposureForgery, model.StatusInfo, "", model.AvailNoneYet,
			"Nothing to do yet: PQ certificates are not deployable on the public web.",
			"tls://example.com:443", 0, "", model.TierProbe, model.ConfHigh, ""),
	}
	// Second occurrence of the X25519 site (deduped with Lines).
	findings[0].Lines = []int{42, 77}
	// The Go hybrid default is overridden by the CurvePreferences pin.
	findings[4].Overridden = true

	hidden := f("QR201", "Classical signature (ECDSA / RSA / EdDSA / DSA)", "RSA", "", "rsa.SignPKCS1v15",
		model.RoleSIG, model.ExposureForgery, model.StatusVulnerable, model.ClassSIGShortLived, model.AvailLibraryUpgrade,
		"crypto/mldsa (Go 1.27+) provides ML-DSA-44/65/87.",
		"auth/jwt_test.go", 14, "sig, _ := rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, h)",
		model.TierAST, model.ConfHigh, "go")
	hidden.Context, hidden.Hidden, hidden.HiddenReason = model.CtxTest, true, "test"

	suppressed := f("QR101", "Classical key agreement (ECDH / DH / X25519 / X448)", "ECDH", "P-384", "ecdh.P384",
		model.RoleKEX, model.ExposureHNDL, model.StatusVulnerable, model.ClassKEXClassical, model.AvailNow, "",
		"legacy/compat.go", 9, "c := ecdh.P384()", model.TierAST, model.ConfHigh, "go")
	suppressed.Suppressed, suppressed.SuppressReason = true, "legacy peer, removed in v3"

	findings = append(findings, hidden, suppressed)

	return &model.Result{
		SchemaVersion:  model.SchemaVersion,
		Tool:           model.ToolInfo{Name: "qready", Version: "0.1.0-test", Commit: "fedcba9876543210fedcba9876543210fedcba98"},
		ScoringVersion: "v1",
		RulesAsOf:      "2026-12-04",
		LibsAsOf:       "2026-12-04",
		ScanTime:       ts,
		Target:         model.Target{Path: "./myservice", Name: "myservice", GitURL: "git@github.com:example/myservice.git", GitSHA: "0123456789abcdef0123456789abcdef01234567"},
		Score: model.ScoreResult{
			Version:    "v1",
			Score:      71,
			KEX:        model.Verdict{State: "at risk", Reason: "hybrid default overridden by CurvePreferences", Level: "bad"},
			SIG:        model.Verdict{State: "plan", Reason: "2 classical signing paths; no PQ path for JWT yet", Level: "warn"},
			Visibility: model.Verdict{State: "AST 90%", Reason: "Go AST (9 files), C lexical (1 file); Rust via deps only", Level: "neutral"},
			Headline:   "Recorded traffic: at risk (hybrid default overridden in internal/tlsconf/tls.go). Signatures: 2 classical signing paths, one long-lived.",
			Penalties: []model.PenaltyLine{
				{Class: model.ClassTLSConfigDisables, Weight: 15, Sites: 1, Multiplier: 1, Penalty: 15},
				{Class: model.ClassKEXClassical, Weight: 10, Sites: 1, Multiplier: 1, Penalty: 10},
				{Class: model.ClassSIGLongLived, Weight: 6, Sites: 1, Multiplier: 1, Penalty: 6},
				{Class: model.ClassDependencyClassic, Weight: 2, Sites: 1, Multiplier: 1, Penalty: 2},
			},
			Credits: []model.CreditLine{{Reason: "hybrid/PQ key exchange in use", Points: 10}},
		},
		Findings: findings,
		Dependencies: []model.Dependency{
			{Ecosystem: "go", Name: "github.com/golang-jwt/jwt/v5", Version: "v5.2.1", Manifest: "go.mod", Line: 9, Direct: true},
			{Ecosystem: "npm", Name: "@noble/curves", Version: "1.4.0", Manifest: "web/package-lock.json", Line: 120, Direct: true},
			{Ecosystem: "pypi", Name: "cryptography", Version: "42.0.5", Manifest: "tools/requirements.txt", Line: 3, Direct: true},
			{Ecosystem: "maven", Name: "org.bouncycastle:bcprov-jdk18on", Version: "1.78", Manifest: "java/pom.xml", Line: 40, Direct: true},
			{Ecosystem: "cargo", Name: "rustls", Version: "0.23.5", Manifest: "rs/Cargo.lock", Line: 210, Direct: false, Dev: true},
		},
		Probes: []model.ProbeResult{{
			Target: "example.com:443", ServerName: "example.com", Address: "192.0.2.10:443",
			Attempts: []model.ProbeAttempt{
				{Name: "x25519mlkem768-only", Offered: []string{"X25519MLKEM768"}, MaxVersion: "TLS1.3", OK: true, Version: "TLS1.3", Group: "X25519MLKEM768", Cipher: "TLS_AES_128_GCM_SHA256", Millis: 41},
				{Name: "x25519-only", Offered: []string{"X25519"}, MaxVersion: "TLS1.3", OK: true, Version: "TLS1.3", Group: "X25519", Cipher: "TLS_AES_128_GCM_SHA256", Millis: 38},
				{Name: "p256-only", Offered: []string{"CurveP256"}, MaxVersion: "TLS1.3", OK: true, Version: "TLS1.3", Group: "CurveP256", Cipher: "TLS_AES_128_GCM_SHA256", Millis: 39},
				{Name: "secp256r1mlkem768-only", Offered: []string{"SecP256r1MLKEM768"}, MaxVersion: "TLS1.3", OK: false, Error: "remote error: tls: handshake failure", Millis: 35},
				{Name: "tls12-only", Offered: []string{"X25519", "CurveP256"}, MaxVersion: "TLS1.2", OK: true, Version: "TLS1.2", Group: "X25519", Cipher: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", Millis: 44},
			},
			TLS13: true, TLS12: true, HybridPQ: true,
			AcceptedPQ: []string{"X25519MLKEM768"}, RejectedPQ: []string{"SecP256r1MLKEM768"},
			Preferred: "X25519MLKEM768",
			Chain: []model.ProbeCert{
				{Subject: "CN=example.com", Issuer: "CN=Example Issuing CA,O=Example Trust", KeyAlgorithm: "ECDSA", KeyParams: "P-256",
					SigAlgorithm: "SHA256-RSA", NotBefore: time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2026, 12, 30, 23, 59, 59, 0, time.UTC)},
				{Subject: "CN=Example Issuing CA,O=Example Trust", Issuer: "CN=Example Root CA,O=Example Trust", KeyAlgorithm: "RSA", KeyParams: "2048",
					SigAlgorithm: "SHA384-RSA", NotBefore: time.Date(2024, 3, 13, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2027, 3, 12, 23, 59, 59, 0, time.UTC), IsCA: true},
			},
			ChainTrusted: true,
			CDN:          "Cloudflare", CDNEvidence: "issuer/Server header (heuristic)",
			Scope:       "edge",
			Connections: 5,
			Notes:       []string{"CDN-fronted: this measures the edge, not the origin."},
		}},
		Stats: model.Stats{
			FilesSeen: 120, FilesAnalysed: 10,
			ByLanguage:   map[string]int{"go": 9, "c": 1},
			TierFiles:    map[string]int{"ast": 9, "lexical": 1},
			LanguageTier: map[string]string{"go": "ast", "c": "lexical"},
			Uncovered:    map[string]int{"rust": 4},
			Omitted:      map[string]int{"test": 1},
			Suppressed:   1,
			Skipped:      map[string]int{"binary": 2},
		},
		Notices: []string{"Rust sources are covered through Cargo.lock only in v0.1."},
	}
}
