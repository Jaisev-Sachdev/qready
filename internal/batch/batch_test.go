package batch

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Jaisev-Sachdev/qready/internal/model"
)

func TestSlug(t *testing.T) {
	for in, want := range map[string]string{
		"https://github.com/WireGuard/wireguard-go":     "WireGuard__wireguard-go",
		"https://github.com/WireGuard/wireguard-go.git": "WireGuard__wireguard-go",
		"https://github.com/o/r/":                       "o__r",
		"git@github.com:o/r.git":                        "o__r",
		"..":                                            "_",
		"":                                              "_",
		"https://example.com/a b/c?d":                   "a_b__c_d",
	} {
		if got := Slug(in); got != want {
			t.Errorf("Slug(%q) = %q, want %q", in, got, want)
		}
	}
	// A slug becomes a directory and a file name: no separators, no dot-dot.
	for _, in := range []string{"https://x/../..", "https://x/a/..", "https://x/..\\..\\evil"} {
		s := Slug(in)
		if strings.ContainsAny(s, `/\`) || s == ".." || s == "." {
			t.Errorf("Slug(%q) = %q escapes its directory", in, s)
		}
	}
}

func TestLoadSaveFreeze(t *testing.T) {
	p := filepath.Join(t.TempDir(), "list.yaml")
	l := &List{Name: "t", Repos: []Repo{{URL: "https://github.com/o/r", SHA: strings.Repeat("a", 40), Category: "vpn", Group: "seed"}}}
	// Every entry already has a SHA, so Freeze only stamps the date (no network).
	if err := Freeze(context.Background(), l, time.Date(2026, 12, 5, 23, 0, 0, 0, time.FixedZone("SGT", 8*3600))); err != nil {
		t.Fatal(err)
	}
	if l.Frozen != "2026-12-05" {
		t.Errorf("Frozen = %q, want the UTC date 2026-12-05", l.Frozen)
	}
	if err := Save(p, l); err != nil {
		t.Fatal(err)
	}
	got, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "t" || got.Frozen != "2026-12-05" || len(got.Repos) != 1 || got.Repos[0] != l.Repos[0] {
		t.Errorf("round trip: %+v", got)
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Error("missing file should error")
	}
}

func TestRunRefusesWithoutCloning(t *testing.T) {
	l := &List{Repos: []Repo{
		{URL: "https://github.com/o/unfrozen", Category: "vpn"},
		{URL: "/local/path", SHA: strings.Repeat("b", 40), Category: "ssh"},
	}}
	var out, log bytes.Buffer
	if err := Run(context.Background(), l, &out, Options{WorkDir: t.TempDir(), Log: &log}); err != nil {
		t.Fatal(err)
	}
	var lines []Line
	for _, s := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var ln Line
		if err := json.Unmarshal([]byte(s), &ln); err != nil {
			t.Fatalf("bad JSONL %q: %v", s, err)
		}
		lines = append(lines, ln)
	}
	if len(lines) != 2 {
		t.Fatalf("want one line per repo, got %d", len(lines))
	}
	if !strings.Contains(lines[0].Error, "no frozen sha") {
		t.Errorf("unfrozen entry: error = %q", lines[0].Error)
	}
	if !strings.Contains(lines[1].Error, "not a git URL") {
		t.Errorf("local path must be refused before git runs: error = %q", lines[1].Error)
	}
	if !strings.Contains(log.String(), "[2/2] /local/path") {
		t.Errorf("progress log: %q", log.String())
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := Run(ctx, l, &out, Options{WorkDir: t.TempDir()}); err == nil {
		t.Error("a cancelled context should stop the run")
	}
}

func TestSummary(t *testing.T) {
	sc := func(n int) *model.ScoreResult { return &model.ScoreResult{Score: n} }
	s := Summary([]Line{
		{Category: "vpn", Score: sc(80)},
		{Category: "vpn", Score: sc(90)},
		{Category: "ssh", Score: sc(70)},
		{Category: "ssh", Error: "clone failed"},
	})
	if s["repos"] != 4 || s["errors"] != 1 {
		t.Errorf("counts: %v", s)
	}
	vpn, _ := s["category:vpn"].(map[string]any)
	if vpn["n"] != 2 || vpn["mean_score"] != 85.0 {
		t.Errorf("vpn: %v", vpn)
	}
}

// A malformed entry must never reach RemoveAll: ".." used to resolve the
// clone dir to the work dir's parent, and "" to the work dir itself.
func TestRunNeverRemovesOutsideItsDir(t *testing.T) {
	parent := t.TempDir()
	work := filepath.Join(parent, "work")
	sentinel := filepath.Join(parent, "keep.txt")
	kept := filepath.Join(work, "o__r", "keep.txt")
	for _, p := range []string{sentinel, kept} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	l := &List{Repos: []Repo{{URL: ".."}, {URL: ""}, {URL: "."}, {URL: "-oops"}}}
	var out bytes.Buffer
	if err := Run(context.Background(), l, &out, Options{WorkDir: work, AllowLatest: true, Keep: true}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{sentinel, kept} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s was removed: %v", p, err)
		}
	}
	if n := strings.Count(out.String(), "not a git URL"); n != 4 {
		t.Errorf("want 4 refused entries, got %d:\n%s", n, out.String())
	}
}

func TestRepoTimeout(t *testing.T) {
	l := &List{Repos: []Repo{{URL: "https://example.invalid/o/r", SHA: strings.Repeat("a", 40)}}}
	var out bytes.Buffer
	// A 1ns budget expires before git can start, so no network is touched.
	if err := Run(context.Background(), l, &out, Options{WorkDir: t.TempDir(), RepoTimeout: time.Nanosecond}); err != nil {
		t.Fatal(err)
	}
	var ln Line
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &ln); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ln.Error, "timed out after 1ns") {
		t.Errorf("error = %q, want a timeout", ln.Error)
	}
}
