package textsafe

import "testing"

func TestLine(t *testing.T) {
	cases := map[string]string{
		"plain ML-KEM-768":            "plain ML-KEM-768",
		"a\x1b[31mred\x1b[0m":         "a\ufffd[31mred\ufffd[0m",
		"x\n::error::pwned":           "x ::error::pwned",
		"over\rwrite":                 "over write",
		"osc\x1b]8;;http://e\x07link": "osc\ufffd]8;;http://e\ufffdlink",
		"c1\u009b31m":                 "c1\ufffd31m",
		"bidi\u202egnp.exe":           "bidi\ufffdgnp.exe",
		"isolate\u2066x\u2069":        "isolate\ufffdx\ufffd",
		"bad\xffutf8":                 "bad\ufffdutf8",
		"tab\there":                   "tab here",
		"sep\u2028line":               "sep line",
		"caf\u00e9 \u4e2d\u6587":      "caf\u00e9 \u4e2d\u6587",
	}
	for in, want := range cases {
		if got := Line(in); got != want {
			t.Errorf("Line(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMarkdown(t *testing.T) {
	in := "<img src=x onerror=alert(1)> [x](https://e) @octocat #12 a|b *em* &amp;\n## h www.evil.example/x"
	want := `\<img src=x onerror=alert(1)\> \[x\](https:\/\/e) \@octocat \#12 a\|b \*em\* \&amp; \#\# h www\.evil.example/x`
	if got := Markdown(in); got != want {
		t.Errorf("Markdown =\n%s\nwant\n%s", got, want)
	}
	if Markdown("RSA 2048 (ML-KEM-768)") != "RSA 2048 (ML-KEM-768)" {
		t.Error("ordinary text must pass through")
	}
}

func TestCode(t *testing.T) {
	if got := Code("a`b|c\n"); got != `a'b\|c ` {
		t.Errorf("Code = %q", got)
	}
}

func FuzzLine(f *testing.F) {
	f.Add("a\x1b[0m\n")
	f.Fuzz(func(t *testing.T, s string) {
		for _, r := range Line(s) {
			if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || isBidiControl(r) {
				t.Fatalf("control %U survived in %q", r, Line(s))
			}
		}
	})
}
