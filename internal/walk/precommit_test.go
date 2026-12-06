package walk

import (
	"os"
	"path"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/Jaisev-Sachdev/qready/internal/material"
)

// The pre-commit hook runs only when a file matching its `files` pattern
// changes. Every file kind qready reads must match, or a commit that changes
// only that file skips the scan.
func TestPreCommitHookCoversScannedFiles(t *testing.T) {
	b, err := os.ReadFile("../../.pre-commit-hooks.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var hooks []struct {
		ID    string `yaml:"id"`
		Files string `yaml:"files"`
	}
	if err := yaml.Unmarshal(b, &hooks); err != nil {
		t.Fatal(err)
	}
	if len(hooks) != 1 || hooks[0].ID != "qready" {
		t.Fatalf("want one hook with id qready, got %+v", hooks)
	}
	re := regexp.MustCompile(hooks[0].Files)

	var want []string
	for ext := range sourceExt {
		want = append(want, "src/x"+ext)
	}
	for name := range manifestNames {
		want = append(want, "svc/"+name)
	}
	want = append(want, "requirements-dev.txt", "runtimeClasspath.lockfile",
		"Dockerfile", "deploy/Dockerfile.prod", "Containerfile", "app.dockerfile", ".qready.yml",
		"certs/server.crt", "certs/root.PEM", "ca.cer", "a.cert", "b.der", "deploy/id_ed25519.pub", "tls.key", "req.csr",
		"client.p12", "client.pfx", "conf/trust.jks", "a.jceks", "app.keystore", "app.truststore",
		"home/.ssh/id_rsa", "id_ecdsa_sk", ".ssh/authorized_keys", ".ssh/authorized_keys2", ".ssh/known_hosts",
		"saml/idp-metadata.xml", "conf/Signature.XML")
	for _, name := range want {
		base := path.Base(name)
		if _, src := sourceExt[path.Ext(base)]; !src && !IsManifest(base) && !IsDockerfile(base) && !material.IsCandidate(base) && !strings.EqualFold(path.Ext(base), ".xml") && base != ".qready.yml" {
			t.Fatalf("test list is wrong: qready does not read %s", name)
		}
		if !re.MatchString(name) {
			t.Errorf("pre-commit files pattern misses %s", name)
		}
	}
	for _, name := range []string{"README.md", "go.sum", "docs/notes.txt", "image.png", "x.rs"} {
		if re.MatchString(name) {
			t.Errorf("pre-commit files pattern matches %s, which qready does not read", name)
		}
	}
}
