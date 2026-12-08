package deps

import (
	"fmt"
	"strings"
	"sync"

	"github.com/Jaisev-Sachdev/qready/data"
	"gopkg.in/yaml.v3"
)

// PQ support levels in libs.yaml.
const (
	PQNone    = "none"
	PQCapable = "capable"
	PQLibrary = "library"
)

// Lib is one entry of data/libs.yaml.
type Lib struct {
	Ecosystem    string   `yaml:"ecosystem"`
	Name         string   `yaml:"name"`
	Aliases      []string `yaml:"aliases"`
	Match        string   `yaml:"match"` // exact (default) | prefix
	Classical    []string `yaml:"classical"`
	PQ           string   `yaml:"pq"`
	PQAlgorithms []string `yaml:"pq_algorithms"`
	PQSince      string   `yaml:"pq_since"`
	PQNote       string   `yaml:"pq_note"`
	// PQScope lists import paths (Go) where the PQ support lives, when it is
	// confined to one part of the library (x/crypto: only ssh). Each path is
	// matched exactly; its subpackages do not count.
	PQScope  []string `yaml:"pq_scope"`
	URL      string   `yaml:"url"`
	Verified bool     `yaml:"verified"`
}

// DB is the curated library database.
type DB struct {
	asOf   string
	libs   []Lib
	exact  map[string]*Lib // ecosystem + "\x00" + normalised name
	prefix []*Lib
}

var (
	dbOnce sync.Once
	dbDef  *DB
	dbErr  error
)

// DefaultDB returns the embedded database. The embedded file is validated
// by tests; a failure is a build defect and panics.
func DefaultDB() *DB {
	dbOnce.Do(func() {
		b, err := data.FS.ReadFile("libs.yaml")
		if err != nil {
			dbErr = err
			return
		}
		dbDef, dbErr = LoadDB(b)
	})
	if dbErr != nil {
		panic(dbErr)
	}
	return dbDef
}

// LoadDB parses a libs.yaml document.
func LoadDB(b []byte) (*DB, error) {
	var f struct {
		AsOf string `yaml:"as_of"`
		Libs []Lib  `yaml:"libs"`
	}
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("libs.yaml: %w", err)
	}
	db := &DB{asOf: f.AsOf, libs: f.Libs, exact: map[string]*Lib{}}
	for i := range db.libs {
		l := &db.libs[i]
		switch l.Ecosystem {
		case EcoGo, EcoNPM, EcoPyPI, EcoMaven, EcoCargo:
		default:
			return nil, fmt.Errorf("libs.yaml: %s: unknown ecosystem %q", l.Name, l.Ecosystem)
		}
		switch l.PQ {
		case PQNone, PQCapable, PQLibrary:
		default:
			return nil, fmt.Errorf("libs.yaml: %s: pq must be none|capable|library, got %q", l.Name, l.PQ)
		}
		if l.PQSince != "" && l.PQ != PQCapable {
			return nil, fmt.Errorf("libs.yaml: %s: pq_since only applies to pq: capable", l.Name)
		}
		if l.Match == "prefix" {
			db.prefix = append(db.prefix, l)
			continue
		}
		for _, n := range append([]string{l.Name}, l.Aliases...) {
			k := l.Ecosystem + "\x00" + normName(l.Ecosystem, n)
			if _, dup := db.exact[k]; dup {
				return nil, fmt.Errorf("libs.yaml: duplicate entry %s %s", l.Ecosystem, n)
			}
			db.exact[k] = l
		}
	}
	return db, nil
}

// AsOf is the date the database facts were last checked.
func (db *DB) AsOf() string { return db.asOf }

// Libs returns all entries (read-only).
func (db *DB) Libs() []Lib { return db.libs }

// Lookup finds the library entry for a dependency name.
func (db *DB) Lookup(eco, name string) *Lib {
	n := normName(eco, name)
	if l, ok := db.exact[eco+"\x00"+n]; ok {
		return l
	}
	for _, l := range db.prefix {
		if l.Ecosystem == eco && strings.HasPrefix(n, normName(eco, l.Name)) {
			return l
		}
	}
	return nil
}

// SymbolKey normalises a dependency symbol ("ecosystem:name") the way
// Findings groups dependencies, so a row spelled "PyJWT" matches the
// finding for "pyjwt".
func SymbolKey(symbol string) string {
	eco, name, ok := strings.Cut(symbol, ":")
	if !ok {
		return symbol
	}
	return eco + ":" + normName(eco, name)
}

func normName(eco, name string) string {
	switch eco {
	case EcoPyPI:
		return NormalizePyPI(name)
	case EcoCargo:
		return strings.ToLower(strings.ReplaceAll(name, "_", "-"))
	case EcoNPM, EcoMaven:
		return strings.ToLower(name)
	}
	return name
}
