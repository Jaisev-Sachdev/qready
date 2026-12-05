package badge

import (
	"bytes"
	"encoding/xml"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Jaisev-Sachdev/qready/internal/model"
)

var update = flag.Bool("update", false, "rewrite golden files")

func TestGolden(t *testing.T) {
	got := SVG(fixtureResult().Score)
	path := filepath.Join("testdata", "badge.svg")
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("missing golden (run go test -update): %v", err)
	}
	want = bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n"))
	if !bytes.Equal(got, want) {
		t.Errorf("badge differs from golden; run `go test ./internal/report/badge/ -update` and review")
	}
}

func TestWellFormedAndAccessible(t *testing.T) {
	svg := SVG(fixtureResult().Score)
	dec := xml.NewDecoder(bytes.NewReader(svg))
	for {
		_, err := dec.Token()
		if err != nil {
			if err.Error() == "EOF" {
				break
			}
			t.Fatalf("badge is not well-formed XML: %v", err)
		}
	}
	s := string(svg)
	for _, want := range []string{`role="img"`, `aria-label="quantum: KEX ✗ SIG ~ 71"`, "<title>qready scoring v1", ">quantum<", ">KEX ✗ SIG ~ 71<"} {
		if !strings.Contains(s, want) {
			t.Errorf("badge missing %q", want)
		}
	}
	if !strings.Contains(s, colBad) {
		t.Error("worst verdict (KEX bad) should colour the badge red")
	}
}

func TestColourAndMarks(t *testing.T) {
	v := func(l string) model.Verdict { return model.Verdict{State: l, Level: l} }
	cases := []struct {
		kex, sig, col, text string
	}{
		{"good", "good", colGood, "KEX ✓ SIG ✓ 90"},
		{"good", "warn", colWarn, "KEX ✓ SIG ~ 90"},
		{"warn", "bad", colBad, "KEX ~ SIG ✗ 90"},
		{"neutral", "neutral", colNeutral, "KEX – SIG – 90"},
		{"good", "neutral", colGood, "KEX ✓ SIG – 90"},
	}
	for _, c := range cases {
		s := model.ScoreResult{Version: "v1", Score: 90, KEX: v(c.kex), SIG: v(c.sig)}
		if got := Colour(s); got != c.col {
			t.Errorf("%s/%s colour = %s, want %s", c.kex, c.sig, got, c.col)
		}
		if got := Text(s); got != c.text {
			t.Errorf("text = %q, want %q", got, c.text)
		}
	}
}

func TestWidthGrowsWithText(t *testing.T) {
	short := model.ScoreResult{Score: 7}
	long := model.ScoreResult{Score: 100}
	if segWidth(Text(long)) <= segWidth(Text(short)) {
		t.Error("wider score text should widen the badge")
	}
	if TextWidth("quantum") < 40 || TextWidth("quantum") > 60 {
		t.Errorf("Verdana estimate for 'quantum' = %.1f, expected ~50px", TextWidth("quantum"))
	}
}

func TestEscaping(t *testing.T) {
	s := model.ScoreResult{Version: "v1<x>", KEX: model.Verdict{State: `a"b`, Reason: "c&d", Level: "bad"}}
	out := string(SVG(s))
	if strings.Contains(out, `a"b`) || strings.Contains(out, "c&d") || strings.Contains(out, "v1<x>") {
		t.Errorf("unescaped text in badge: %s", out)
	}
}
