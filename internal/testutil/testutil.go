// Package testutil builds a realistic synthetic scan result for renderer
// and scoring tests.
package testutil

import (
	"time"

	"github.com/Jaisev-Sachdev/qready/internal/model"
	"github.com/Jaisev-Sachdev/qready/internal/ruleset"
)

// Finding builds a finding with rule metadata applied.
func Finding(rule, alg, params, file string, line int, lang string, tier model.Tier, conf model.Confidence) model.Finding {
	f := model.Finding{
		RuleID: rule, Algorithm: alg, Params: params, Language: lang, Tier: tier, Confidence: conf,
		Context: model.CtxProd, Symbol: rule + "-sym",
		Loc: model.Location{File: file, StartLine: line, StartCol: 2, EndLine: line, Snippet: "snippet for " + rule},
	}
	if err := ruleset.Default().Apply(&f); err != nil {
		panic(err)
	}
	f.Fingerprint = f.ComputeFingerprint()
	return f
}

// Result returns a deterministic result with a mix of findings.
func Result() *model.Result {
	rs := ruleset.Default()
	fs := []model.Finding{
		Finding("QR500", "X25519MLKEM768", "go 1.24", "go.mod", 3, "go", model.TierPosture, model.ConfHigh),
		Finding("QR301", "TLS-groups", "CurveP256", "internal/tlsconf/tls.go", 41, "go", model.TierAST, model.ConfHigh),
		Finding("QR201", "ECDSA", "P-256", "release/sign.go", 27, "go", model.TierAST, model.ConfHigh),
		Finding("QR200", "RSA", "RS256", "auth/jwt.go", 88, "go", model.TierAST, model.ConfHigh),
		Finding("QR101", "X25519", "", "native/kx.c", 12, "c", model.TierLexical, model.ConfMedium),
		Finding("QR110", "RSA", "2048", "cmd/keygen/main.go", 10, "go", model.TierAST, model.ConfHigh),
	}
	fs[0].Overridden = true
	test := Finding("QR201", "Ed25519", "", "auth/jwt_test.go", 5, "go", model.TierAST, model.ConfHigh)
	test.Context, test.Hidden, test.HiddenReason = model.CtxTest, true, "context:test"
	fs = append(fs, test)
	r := &model.Result{
		SchemaVersion: model.SchemaVersion, Tool: model.ToolInfo{Name: "qready", Version: "v0.1.0-test"},
		ScoringVersion: rs.Scoring.Version, RulesAsOf: rs.AsOf,
		ScanTime:     time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC),
		Target:       model.Target{Name: "myservice", Path: "/src/myservice"},
		Findings:     fs,
		Dependencies: []model.Dependency{{Ecosystem: "go", Name: "github.com/golang-jwt/jwt/v5", Version: "v5.2.1", Manifest: "go.mod", Line: 7, Direct: true}},
		Stats: model.Stats{
			FilesSeen: 160, FilesAnalysed: 150,
			ByLanguage: map[string]int{"go": 142, "c": 8},
			TierFiles:  map[string]int{"ast": 142, "lexical": 8},
			Uncovered:  map[string]int{}, Omitted: map[string]int{"test": 1}, Skipped: map[string]int{},
		},
	}
	// Score is left to the caller (score imports would cycle in score tests).
	_ = rs
	return r
}
