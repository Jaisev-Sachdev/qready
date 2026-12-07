package lexical

import (
	"bytes"
	"strings"
	"testing"
	"time"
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
		{"js regex with // is not a comment", "javascript",
			`u = s.replace(/\/\//g, "/"); crypto.createSign("RSA-SHA256"); // gone`,
			[]string{`/\/\//g`, `crypto.createSign("RSA-SHA256");`}, []string{"gone"}},
		{"js regex after return with a slash in a class", "javascript",
			"function f(){ return /[/]+$/.test(x) } generateKeyPairSync('rsa') // gone",
			[]string{"generateKeyPairSync('rsa')"}, []string{"gone"}},
		{"js regex quote does not open a string", "typescript",
			`const q = /["']/; ecdh.computeSecret(k); // gone`,
			[]string{"ecdh.computeSecret(k);"}, []string{"gone"}},
		{"js division is not a regex", "javascript",
			"const r = a / b; const s = c / 2; // gone\nnext();",
			[]string{"a / b;", "c / 2;", "next();"}, []string{"gone"}},
		{"js division after call and index", "javascript",
			"x = f(a) / g[1] / 2; // gone\n",
			[]string{"x = f(a) / g[1] / 2;"}, []string{"gone"}},
		{"js unclosed slash on a line stays code", "javascript",
			"if (a) /x\nRSA(); // gone",
			[]string{"RSA();"}, []string{"gone"}},
		{"js regex on the line after a failed regex search", "javascript",
			"q = (/[ /x\nu = s.replace(/\\/\\//g, \"/\"); RSA(); // gone",
			[]string{`/\/\//g`, "RSA();"}, []string{"gone"}},
		{"c #if 0 block", "c",
			"int a;\n#if 0\nRSA_public_encrypt(x);\n#  ifdef FOO\nRSA_sign(y);\n#  endif\n#endif\nint b;",
			[]string{"int a;", "int b;", "#endif"}, []string{"RSA_public_encrypt", "RSA_sign"}},
		{"c #if 0 with comment and #else", "c",
			"#if 0 /* disabled */\nold_rsa();\n#else\nnew_kem();\n#endif\n",
			[]string{"new_kem();"}, []string{"old_rsa", "disabled"}},
		{"c #if 1 drops the #else", "cpp",
			"#if 1\nlive();\n#else\nECDSA_sign(z);\n#endif\n",
			[]string{"live();"}, []string{"ECDSA_sign"}},
		{"c #elif chain", "c",
			"#if 0\na0();\n#elif 1\na1();\n#elif defined(X)\na2();\n#else\na3();\n#endif\n",
			[]string{"a1();"}, []string{"a0();", "a2();", "a3();"}},
		{"c unknown condition keeps both branches", "c",
			"#if defined(OPENSSL)\nRSA_sign(a);\n#else\nECDSA_sign(b);\n#endif\n",
			[]string{"RSA_sign(a);", "ECDSA_sign(b);"}, nil},
		{"c #if 0 inside a string is not a directive", "cpp",
			"auto s = R\"(\n#if 0\n)\";\nRSA_sign(a);\n",
			[]string{"RSA_sign(a);"}, nil},
		{"c unterminated #if 0 runs to the end", "c",
			"int a;\n#if 0\nRSA_sign(a);\n",
			[]string{"int a;"}, []string{"RSA_sign"}},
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

// Strings in a branch that is never compiled are blanked and no longer
// marked, so nothing reads their value back from the source.
func TestStripDeadBranchClearsInString(t *testing.T) {
	src := `#if 0
const char *a = "old";
#endif
const char *b = "new";
`
	_, in := Strip([]byte(src), "c")
	if in[strings.Index(src, "old")] {
		t.Error("string in #if 0 is still marked")
	}
	if !in[strings.Index(src, "new")] {
		t.Error("live string is not marked")
	}
}

// Hostile input must strip in linear time: lines of unclosed "/[" (each
// '/' may start a regex) and deeply nested #if groups.
func TestStripPathologicalLinear(t *testing.T) {
	for name, c := range map[string]struct {
		lang string
		src  []byte
	}{
		"regex-classes":  {"javascript", append([]byte("("), bytes.Repeat([]byte("/["), 1<<19)...)},
		"regex-slashes":  {"typescript", bytes.Repeat([]byte("(/"), 1<<19)},
		"nested-if":      {"c", bytes.Repeat([]byte("#if 0\n"), 1<<17)},
		"nested-unknown": {"c", append(bytes.Repeat([]byte("#ifdef X\n"), 1<<17), bytes.Repeat([]byte("#else\n"), 1<<17)...)},
		"if-else":        {"cpp", bytes.Repeat([]byte("#if 1\n#else\n#endif\n"), 1<<16)},
	} {
		start := time.Now()
		out, _ := Strip(c.src, c.lang)
		if len(out) != len(c.src) {
			t.Errorf("%s: length changed", name)
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("%s: %v for %d bytes", name, d, len(c.src))
		}
	}
}
