package term

import (
	"strings"
	"testing"

	"github.com/Jaisev-Sachdev/qready/internal/model"
	"github.com/Jaisev-Sachdev/qready/internal/ruleset"
	"github.com/Jaisev-Sachdev/qready/internal/score"
	"github.com/Jaisev-Sachdev/qready/internal/testutil"
)

func TestWrite(t *testing.T) {
	r := testutil.Result()
	r.Score = score.Compute(r.Findings, r.Stats, nil, ruleset.Default())
	var b strings.Builder
	if err := Write(&b, r, Options{}); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{"KEY EXCHANGE", "SIGNATURES", "Score "} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b") {
		t.Error("colour off must emit no escape sequences")
	}
}

// Paths, snippets, notices and certificate names come from the scanned tree
// or a remote server: none may reach the terminal as control sequences or
// start a new line (a CI log would read "::error::…" as a workflow command).
func TestWriteNeutralisesControlSequences(t *testing.T) {
	r := testutil.Result()
	r.Score = score.Compute(r.Findings, r.Stats, nil, ruleset.Default())
	r.Target.Name = "repo\x1b]0;pwned\x07"
	r.Notices = append(r.Notices, "parse error in x.go: bad\n::error::injected")
	r.Score.Headline = "head\rline\x1b[2J"
	for i := range r.Findings {
		r.Findings[i].Loc.File = "dir/\x1b[31mevil\u202e.go"
		r.Findings[i].Loc.Snippet = "rsa.GenerateKey()\x1b[8m hidden"
		r.Findings[i].Message = "msg\x9b31m"
		r.Findings[i].Fix.Target = "upgrade\n::warning::x"
	}
	r.Probes = []model.ProbeResult{{
		Target: "example.test:443\x1b[1m",
		Chain:  []model.ProbeCert{{Issuer: "CN=evil\x1b]8;;https://e\x07"}},
	}}
	for _, color := range []bool{false, true} {
		var b strings.Builder
		if err := Write(&b, r, Options{Color: color, Verbose: true}); err != nil {
			t.Fatal(err)
		}
		out := b.String()
		if color {
			// Only the painter's own SGR sequences may remain.
			for _, code := range []string{"\x1b[0m", "\x1b[1m", "\x1b[2m", "\x1b[31m", "\x1b[32m", "\x1b[33m"} {
				out = strings.ReplaceAll(out, code, "")
			}
		}
		for _, bad := range []string{"\x1b", "\x07", "\r", "\x9b", "\u202e"} {
			if strings.Contains(out, bad) {
				t.Errorf("color=%v: %q reached the terminal:\n%q", color, bad, out)
			}
		}
		for _, ln := range strings.Split(out, "\n") {
			if strings.HasPrefix(ln, "::") {
				t.Errorf("color=%v: untrusted text started a line: %q", color, ln)
			}
		}
	}
}
