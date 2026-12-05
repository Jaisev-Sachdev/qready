//go:build cgo

package python

import (
	"testing"

	"github.com/Jaisev-Sachdev/qready/internal/detect"
	"github.com/Jaisev-Sachdev/qready/internal/model"
)

func detectSrc(t *testing.T, src string) []model.Finding {
	t.Helper()
	out, err := Detector{}.Detect(detect.Input{Rel: "a.py", Lang: "python", Src: []byte(src), Context: model.CtxProd})
	if err != nil {
		t.Fatal(err)
	}
	return out.Findings
}

// A name that cannot be resolved with certainty leaves params empty rather
// than borrowing a value from another scope or an earlier binding.
func TestUnresolvedNamesLeaveParamsEmpty(t *testing.T) {
	const pre = "from cryptography.hazmat.primitives.asymmetric import rsa\n"
	cases := map[string]string{
		"rebound module name":  pre + "N = 1024\nN = 4096\nrsa.generate_private_key(65537, N)\n",
		"class attribute":      pre + "class K:\n    n = 1024\n    def f(self):\n        return rsa.generate_private_key(65537, n)\n",
		"other function local": pre + "def a():\n    n = 1024\ndef b():\n    return rsa.generate_private_key(65537, n)\n",
		"parameter":            pre + "n = 1024\ndef f(n):\n    return rsa.generate_private_key(65537, n)\n",
		"global rebinding":     pre + "n = 1024\ndef g():\n    global n\n    n = 4096\ndef f():\n    return rsa.generate_private_key(65537, n)\n",
		"loop variable":        pre + "for n in (1024, 4096):\n    rsa.generate_private_key(65537, n)\n",
	}
	for name, src := range cases {
		fs := detectSrc(t, src)
		if len(fs) != 1 || fs[0].RuleID != "QR110" {
			t.Errorf("%s: findings %+v, want one QR110", name, fs)
			continue
		}
		if fs[0].Params != "" {
			t.Errorf("%s: params = %q, want unresolved", name, fs[0].Params)
		}
	}
}

func TestResolvedNames(t *testing.T) {
	const pre = "from cryptography.hazmat.primitives.asymmetric import rsa\n"
	cases := map[string]string{
		"module constant": pre + "N = 3072\ndef f():\n    return rsa.generate_private_key(65537, N)\n",
		"closure":         pre + "def outer():\n    n = 3072\n    def inner():\n        return rsa.generate_private_key(65537, n)\n",
		"chain":           pre + "BASE = 3072\nN = BASE\nrsa.generate_private_key(65537, N)\n",
		"walrus":          pre + "if (n := 3072):\n    rsa.generate_private_key(65537, n)\n",
	}
	for name, src := range cases {
		fs := detectSrc(t, src)
		if len(fs) != 1 || fs[0].Params != "3072" {
			t.Errorf("%s: findings %+v, want one with params 3072", name, fs)
		}
	}
}

// Parameters, loop variables and other local bindings shadow an import.
func TestLocalNameShadowsImport(t *testing.T) {
	const pre = "from cryptography.hazmat.primitives.asymmetric import rsa\n"
	for name, src := range map[string]string{
		"parameter":     pre + "def f(rsa):\n    rsa.generate_private_key(65537, 2048)\n",
		"lambda":        pre + "g = lambda rsa: rsa.generate_private_key(65537, 2048)\n",
		"local":         pre + "def f():\n    rsa = make()\n    rsa.generate_private_key(65537, 2048)\n",
		"comprehension": pre + "ks = [rsa.generate_private_key(65537, 2048) for rsa in makers]\n",
	} {
		if fs := detectSrc(t, src); len(fs) != 0 {
			t.Errorf("%s: findings %+v, want none", name, fs)
		}
	}
	// A function-level import is still the import.
	fs := detectSrc(t, "def f():\n    from cryptography.hazmat.primitives.asymmetric import rsa\n    rsa.generate_private_key(65537, 2048)\n")
	if len(fs) != 1 {
		t.Errorf("function-level import: findings %+v, want one", fs)
	}
}
