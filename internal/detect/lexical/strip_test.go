package lexical

import (
	"bytes"
	"strings"
	"testing"
)

func TestStripPreservesLayout(t *testing.T) {
	cases := map[string]string{
		"c":          "int a; /* multi\nline\ncomment */ int b; // tail\nint c;\n",
		"javascript": "const u = `x ${a /* c */} y\n z`; // end\nfoo();\n",
		"python":     "x = 1  # comment\ns = '''doc\n# not comment\n'''\n",
	}
	for lang, src := range cases {
		out, inStr := Strip([]byte(src), lang)
		if len(out) != len(src) || len(inStr) != len(src) {
			t.Fatalf("%s: length changed", lang)
		}
		if bytes.Count(out, []byte("\n")) != strings.Count(src, "\n") {
			t.Fatalf("%s: newline count changed:\n%q", lang, out)
		}
	}
}

func TestStripCases(t *testing.T) {
	cases := []struct {
		name, lang, src string
		keep            []string // substrings that must survive
		gone            []string // substrings that must be blanked
	}{
		{"url in string is not a comment", "javascript",
			`const u = "https://example.com"; x(); // real comment`,
			[]string{`"https://example.com"`, "x();"}, []string{"real comment"}},
		{"single-quoted url", "typescript",
			`const u = 'http://a/b'; /* gone */ y();`,
			[]string{`'http://a/b'`, "y();"}, []string{"gone"}},
		{"template literal with // and ${} comment", "javascript",
			"const t = `see //not-a-comment ${ v /* blanked */ } done`; z();",
			[]string{"//not-a-comment", "done`", "z();"}, []string{"blanked"}},
		{"nested template", "javascript",
			"const t = `a ${ `b ${c} // keep` } d`; // gone\n",
			[]string{"// keep", " d`"}, []string{"gone"}},
		{"nested-looking block comment", "c",
			"/* outer /* inner */ int x = 1; */",
			[]string{"int x = 1;"}, []string{"outer", "inner"}},
		{"escaped quote", "c",
			`char *s = "a \" // still string"; int y; // gone`,
			[]string{`// still string`, "int y;"}, []string{"gone"}},
		{"char literal quote", "c",
			`char q = '"'; int z; // gone`,
			[]string{"int z;"}, []string{"gone"}},
		{"cpp digit separator", "cpp",
			"long n = 1'000'000; // gone\nint w;",
			[]string{"1'000'000;", "int w;"}, []string{"gone"}},
		{"cpp raw string", "cpp",
			`auto r = R"x(// not comment "quote" )x"; int v; // gone`,
			[]string{"// not comment", "int v;"}, []string{"gone"}},
		{"cpp raw string with the longest delimiter", "cpp",
			`auto r = R"abcdefghijklmnop(// in ")abcdefghijklmnop"; int v; // gone`,
			[]string{"// in", "int v;"}, []string{"gone"}},
		{"cpp prefixed raw strings", "cpp",
			"auto a = u8R\"(// in a \" b)\"; auto c = LR\"y(// x)y\"; int v; // gone",
			[]string{"// in a", "// x", "int v;"}, []string{"gone"}},
		{"c line comment continued by backslash", "c",
			"int a; // old code \\\nRSA_public_encrypt(x);\nint b;",
			[]string{"int a;", "int b;"}, []string{"RSA_public_encrypt", "old code"}},
		{"c line comment continued with CRLF", "cpp",
			"int a; // old \\\r\nRSA_sign(x);\r\nint b;",
			[]string{"int b;"}, []string{"RSA_sign"}},
		{"js line comment is not continued", "javascript",
			"x(); // trailing \\\ny();",
			[]string{"y();"}, []string{"trailing"}},
		{"macro before string is not a raw prefix", "cpp",
			"puts(PROG_HDR\"(c) 2024\"); int z; // gone\nint w;",
			[]string{"int z;", "int w;"}, []string{"gone"}},
		{"c has no raw strings", "c",
			"puts(R\"(x\"); int z; // gone\nint w;",
			[]string{"int z;", "int w;"}, []string{"gone"}},
		{"java text block", "java",
			"String s = \"\"\"\n  // text\n  \"\"\"; int k; // gone",
			[]string{"// text", "int k;"}, []string{"gone"}},
		{"python hash in string", "python",
			"u = 'a#b'  # gone\nv = \"c#d\"\n",
			[]string{"'a#b'", `"c#d"`}, []string{"gone"}},
		{"python triple quoted", "python",
			"d = \"\"\"\n# not a comment\n\"\"\"  # gone\n",
			[]string{"# not a comment"}, []string{"gone"}},
	}
	for _, c := range cases {
		out, _ := Strip([]byte(c.src), c.lang)
		s := string(out)
		for _, k := range c.keep {
			if !strings.Contains(s, k) {
				t.Errorf("%s: %q was removed:\n%s", c.name, k, s)
			}
		}
		for _, g := range c.gone {
			if strings.Contains(s, g) {
				t.Errorf("%s: %q survived:\n%s", c.name, g, s)
			}
		}
	}
}

func TestStripInStringMask(t *testing.T) {
	src := `f("RSA_sign(") ; g('x')`
	_, in := Strip([]byte(src), "c")
	open := strings.Index(src, `"`)
	if in[open] {
		t.Error("opening quote must not be marked")
	}
	if !in[open+1] || !in[strings.Index(src, "RSA")] {
		t.Error("string content must be marked")
	}
	if in[strings.Index(src, "g(")] {
		t.Error("code after string must not be marked")
	}
}
