package profile_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Jaisev-Sachdev/qready/internal/model"
	"github.com/Jaisev-Sachdev/qready/internal/scan"
)

func scanSample(t *testing.T, prof string) (*model.Result, error) {
	t.Helper()
	return scan.Run(context.Background(), scan.Options{
		Root: "../../testdata/e2e/sample", Workers: 2, ToolVersion: "test", Profile: prof,
		Now: time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC), Target: model.Target{Name: "sample"},
	})
}

// A profile adds a judgement; it never moves the score.
func TestProfileLeavesScoreAlone(t *testing.T) {
	plain, err := scanSample(t, "")
	if err != nil {
		t.Fatal(err)
	}
	if plain.Profile != nil {
		t.Fatal("no --profile, no profile section")
	}
	for _, id := range []string{"us-federal", "nist-ir8547", "cnsa2", "eu", "ncsc", "asd"} {
		res, err := scanSample(t, id)
		if err != nil {
			t.Fatal(err)
		}
		if res.Profile == nil || res.Profile.ID != id {
			t.Fatalf("%s: profile section missing", id)
		}
		if res.Score.Score != plain.Score.Score || res.Score.KEX != plain.Score.KEX {
			t.Errorf("%s changed the score: %d vs %d", id, res.Score.Score, plain.Score.Score)
		}
		if res.Profile.KEX.State == "" || res.Profile.SIG.State == "" || len(res.Profile.Milestones) == 0 {
			t.Errorf("%s: incomplete profile result %+v", id, res.Profile)
		}
	}
}

// A Go module on go 1.25 gets the toolchain's X25519MLKEM768 default: fine
// for the US federal profile, short of CNSA 2.0 on both counts.
func TestProfileCNSAFlagsX25519MLKEM768(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"go.mod":  "module x\n\ngo 1.25\n",
		"main.go": "package main\n\nimport \"crypto/tls\"\n\nfunc main() { _, _ = tls.Dial(\"tcp\", \"example.com:443\", &tls.Config{}) }\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	run := func(prof string) *model.ProfileResult {
		res, err := scan.Run(context.Background(), scan.Options{Root: dir, Workers: 1, ToolVersion: "test", Profile: prof})
		if err != nil {
			t.Fatal(err)
		}
		if res.Score.KEX.State != "protected" {
			t.Fatalf("fixture should be protected by the Go default, got %+v", res.Score.KEX)
		}
		return res.Profile
	}
	fed := run("us-federal")
	if fed.KEX.State != "meets" || len(fed.Advisories) != 0 {
		t.Errorf("us-federal should accept X25519MLKEM768: %+v %+v", fed.KEX, fed.Advisories)
	}
	cnsa := run("cnsa2")
	kinds := map[string]bool{}
	for _, a := range cnsa.Advisories {
		if strings.Contains(a.Message, "X25519MLKEM768") {
			kinds[a.Kind] = true
		}
	}
	if !kinds["parameter-set"] || !kinds["classical-curve"] || cnsa.KEX.State != "review" {
		t.Errorf("cnsa2: KEX %+v, advisories %v; want review with parameter-set and classical-curve", cnsa.KEX, kinds)
	}
	asd := run("asd")
	kinds = map[string]bool{}
	for _, a := range asd.Advisories {
		kinds[a.Kind] = true
	}
	if !kinds["hybrid"] || !kinds["parameter-set"] {
		t.Errorf("asd advisories = %v, want hybrid and parameter-set", kinds)
	}
}

func TestUnknownProfile(t *testing.T) {
	if _, err := scanSample(t, "nope"); err == nil || !strings.Contains(err.Error(), "us-federal") {
		t.Errorf("unknown profile error = %v", err)
	}
}
