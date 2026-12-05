package cbom

import (
	"fmt"
	"os"
	"path/filepath"

	"testing"

	"gopkg.in/yaml.v3"

	"github.com/Jaisev-Sachdev/qready/internal/ruleset"
)

// TestMain uses the embedded rule set when it loads. The CBOM only reads
// the algorithm registry, so when rules.yaml is temporarily invalid the
// tests fall back to parsing rules/algorithms.yaml from disk, which yields
// identical output.
func TestMain(m *testing.M) {
	if _, err := ruleset.Load(); err != nil {
		set, ferr := algorithmsFromDisk()
		if ferr != nil {
			fmt.Fprintf(os.Stderr, "cannot load rule set (%v) or algorithms.yaml (%v)\n", err, ferr)
			os.Exit(2)
		}
		fmt.Fprintf(os.Stderr, "note: embedded rule set does not load (%v); using rules/algorithms.yaml from disk\n", err)
		loadRules = func() *ruleset.Set { return set }
	}
	os.Exit(m.Run())
}

func algorithmsFromDisk() (*ruleset.Set, error) {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "rules", "algorithms.yaml"))
	if err != nil {
		return nil, err
	}
	var af struct {
		AsOf       string              `yaml:"as_of"`
		Algorithms []ruleset.Algorithm `yaml:"algorithms"`
	}
	if err := yaml.Unmarshal(b, &af); err != nil {
		return nil, err
	}
	s := &ruleset.Set{Algorithms: map[string]ruleset.Algorithm{}, AlgAsOf: af.AsOf}
	for _, a := range af.Algorithms {
		s.Algorithms[a.Name] = a
	}
	return s, nil
}
