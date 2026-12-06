package lexical

import (
	"strings"
	"testing"
)

func graph(files map[string]string) *IncludeGraph {
	g := NewIncludeGraph()
	for rel, src := range files {
		g.Add(rel, []byte(src))
	}
	return g
}

func TestInheritedFollowsProjectHeaders(t *testing.T) {
	// libssh2's shape: src/kex.c -> "libssh2_priv.h" -> "crypto.h" ->
	// "openssl.h" -> <openssl/evp.h>.
	g := graph(map[string]string{
		"src/kex.c":          "#include \"libssh2_priv.h\"\nint f(void);\n",
		"src/libssh2_priv.h": "#include <stdio.h>\n#include \"crypto.h\"\n",
		"src/crypto.h":       "  #  include \"openssl.h\"\n",
		"src/openssl.h":      "#include <openssl/evp.h>\n// #include <openssl/commented.h>\n/*\n#include <openssl/block_commented.h>\n*/\n#if 0\n#include <openssl/disabled.h>\n#endif\n",
	})
	got := string(g.Inherited("src/kex.c"))
	for _, want := range []string{"#include <openssl/evp.h>", "#include <stdio.h>", `#include "openssl.h"`} {
		if !strings.Contains(got, want) {
			t.Errorf("Inherited missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "commented") || strings.Contains(got, "disabled") {
		t.Errorf("a commented-out or #if 0 include was inherited:\n%s", got)
	}
	if strings.Contains(got, "libssh2_priv.h") {
		t.Errorf("the file's own includes are not inherited:\n%s", got)
	}
}

func TestInheritedResolution(t *testing.T) {
	g := graph(map[string]string{
		// resolved by path suffix from another directory
		"app/main.c":              "#include \"oqs/prov.h\"\n",
		"include/oqs/prov.h":      "#include <oqs/oqs.h>\n",
		"lib/a/x.c":               "#include \"config.h\"\n",
		"lib/a/sub/config.h":      "#include <near.h>\n",
		"other/config.h":          "#include <far.h>\n",
		"tie/x.c":                 "#include \"cfg.h\"\n",
		"one/cfg.h":               "#include <one.h>\n",
		"two/cfg.h":               "#include <two.h>\n",
		"cycle/a.h":               "#include \"b.h\"\n#include <a_lib.h>\n",
		"cycle/b.h":               "#include \"a.h\"\n#include <b_lib.h>\n",
		"esc/x.c":                 "#include \"../up.h\"\n",
		"up.h":                    "#include <up_lib.h>\n",
		"missing/x.c":             "#include \"nowhere.h\"\n",
		"self/x.c":                "#include \"x.c\"\n",
		"winpath/x.c":             "#include \"sub\\\\w.h\"\n",
		"winpath/sub/w.h":         "#include <w_lib.h>\n",
		"lib/a/sub/deeper/only.c": "",
	})
	cases := []struct {
		rel, want, notWant string
	}{
		{"app/main.c", "<oqs/oqs.h>", ""},
		{"lib/a/x.c", "<near.h>", "<far.h>"}, // the closest directory wins
		{"tie/x.c", "", "<one.h>"},           // equally close: ambiguous, nothing
		{"cycle/a.h", "<b_lib.h>", ""},       // cycles terminate
		{"esc/x.c", "<up_lib.h>", ""},
		{"winpath/x.c", "<w_lib.h>", ""},
	}
	for _, c := range cases {
		got := string(g.Inherited(c.rel))
		if c.want != "" && !strings.Contains(got, c.want) {
			t.Errorf("%s: want %s in\n%s", c.rel, c.want, got)
		}
		if c.notWant != "" && strings.Contains(got, c.notWant) {
			t.Errorf("%s: did not want %s in\n%s", c.rel, c.notWant, got)
		}
	}
	for _, rel := range []string{"missing/x.c", "self/x.c", "not/in/graph.c", "lib/a/sub/deeper/only.c"} {
		if got := g.Inherited(rel); got != nil {
			t.Errorf("%s: want nil, got %q", rel, got)
		}
	}
	var nilGraph *IncludeGraph
	if nilGraph.Inherited("x.c") != nil {
		t.Error("a nil graph inherits nothing")
	}
}

func TestInheritedIncludeOpensGate(t *testing.T) {
	src := "int f(void) { return RSA_generate_key_ex(r, 2048, e, 0); }\n"
	d := New(Languages...)
	in := inp("c", "src/kex.c", src)
	out, err := d.Detect(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Findings) != 0 {
		t.Fatalf("no include, no gate: got %v", keys(out.Findings))
	}
	in.Inherited = []byte("#include <openssl/rsa.h>\n")
	if out, err = d.Detect(in); err != nil {
		t.Fatal(err)
	}
	if got := keys(out.Findings); len(got) != 1 || got[0] != "QR110:RSA:1" {
		t.Errorf("inherited include should gate the openssl group: %v", got)
	}
	if !strings.Contains(strings.Join(out.Facts.Imports, ","), "openssl/rsa.h") {
		t.Errorf("inherited include should count as an import: %v", out.Facts.Imports)
	}
	// Inherited text is gate-only: a pattern in it is never reported.
	in.Src = []byte("int x;\n")
	in.Inherited = []byte("#include <openssl/rsa.h>\nRSA_generate_key_ex(r, 2048, e, 0);\n")
	if out, _ = d.Detect(in); len(out.Findings) != 0 {
		t.Errorf("patterns must not match inherited text: %v", keys(out.Findings))
	}
}
