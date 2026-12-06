package detect

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestSnippetOf(t *testing.T) {
	long := strings.Repeat("a", MaxSnippet-1) + "é" + strings.Repeat("b", 1<<20)
	cases := []struct {
		name, line, want string
	}{
		{"trimmed", "  x := 1\t", "x := 1"},
		{"exact", strings.Repeat("a", MaxSnippet), strings.Repeat("a", MaxSnippet)},
		{"rune at the cap", long, strings.Repeat("a", MaxSnippet-1) + "…"},
		{"invalid UTF-8", "\xff\xfe" + strings.Repeat("c", 2*MaxSnippet), ""}, // only checked to be capped
	}
	for _, c := range cases {
		got := snippetOf([]byte(c.line))
		if !utf8.ValidString(got) {
			t.Errorf("%s: snippet is not valid UTF-8", c.name)
		}
		if c.want != "" && got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
		if c.want == "" && (!strings.HasSuffix(got, "…") || len(got) > MaxSnippet+len("…")) {
			t.Errorf("%s: got %d bytes %q, want a capped snippet", c.name, len(got), got)
		}
	}
}
