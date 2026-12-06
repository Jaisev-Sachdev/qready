package main

import (
	"fmt"
	"math"
	"os"
	"slices"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// truthFile is the part of BF-CBOM's experiments/corpus/micro/ground_truth.yaml
// this tool reads. Its header states the rules that score() implements.
type truthFile struct {
	Version  string                  `yaml:"version"`
	Assets   []truthAsset            `yaml:"assets"`
	Projects map[string]truthProject `yaml:"projects"`
}

type truthAsset struct {
	ID       string   `yaml:"id"`
	Group    string   `yaml:"group"`
	Families []string `yaml:"families"` // groups a record may have to count; default: Group alone
	Keygen   bool     `yaml:"keygen"`   // a key record of the group counts too
}

type truthProject struct {
	Path     string           `yaml:"path"`
	Language string           `yaml:"language"`
	File     string           `yaml:"file"`
	Lines    map[string][]int `yaml:"lines"`
	Related  map[int]string   `yaml:"related"`
	Accepted map[int][]string `yaml:"accepted"`
	Decoys   map[string]struct {
		Lines []int `yaml:"lines"`
	} `yaml:"decoys"`
}

// item is one expected call of a project.
type item struct {
	id       string
	group    string
	families map[string]bool
	keygen   bool
	lines    []int
}

// project is one micro project, ready to score.
type project struct {
	name     string
	path     string
	language string
	file     string
	items    []item
	related  map[int]bool
	accepted map[int]map[string]bool
	decoys   map[string][]int
}

func loadTruth(path string) (version string, projects []project, err error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", nil, err
	}
	var tf truthFile
	if err := yaml.Unmarshal(b, &tf); err != nil {
		return "", nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(tf.Projects) == 0 {
		return "", nil, fmt.Errorf("%s: no projects", path)
	}
	for name, p := range tf.Projects {
		pr := project{
			name: name, path: p.Path, language: p.Language, file: p.File,
			related:  map[int]bool{},
			accepted: map[int]map[string]bool{},
			decoys:   map[string][]int{},
		}
		known := map[string]bool{}
		// The catalog's order, not the map's: output stays stable.
		for _, a := range tf.Assets {
			known[a.ID] = true
			lines, ok := p.Lines[a.ID]
			if !ok {
				continue
			}
			fams := a.Families
			if len(fams) == 0 {
				fams = []string{a.Group}
			}
			pr.items = append(pr.items, item{id: a.ID, group: a.Group, families: set(fams), keygen: a.Keygen, lines: lines})
		}
		for id := range p.Lines {
			if !known[id] {
				return "", nil, fmt.Errorf("%s: project %s lists unknown item %q", path, name, id)
			}
		}
		for ln := range p.Related {
			pr.related[ln] = true
		}
		for ln, groups := range p.Accepted {
			pr.accepted[ln] = set(groups)
		}
		for id, d := range p.Decoys {
			pr.decoys[id] = d.Lines
		}
		projects = append(projects, pr)
	}
	sort.Slice(projects, func(i, j int) bool { return projects[i].name < projects[j].name })
	return tf.Version, projects, nil
}

// record is one located report of the tool: a CBOM component at one
// occurrence.
type record struct {
	file      string
	line      int
	group     string // "" = unknown family
	assetType string // CycloneDX cryptoProperties.assetType
}

// spot gathers the records at one place. qready's occurrences carry a single
// line, so a place is a (file, line) pair.
type spot struct {
	line   int
	groups map[string]bool
}

func (s spot) unknown() bool { return len(s.groups) == 0 }

func (s spot) any(groups map[string]bool) bool {
	for g := range s.groups {
		if groups[g] {
			return true
		}
	}
	return false
}

// spots groups the records in file by line.
func spots(recs []record, file string, keep func(record) bool) []spot {
	at := map[int]map[string]bool{}
	for _, r := range recs {
		if r.file != file || r.line <= 0 || !keep(r) {
			continue
		}
		g, ok := at[r.line]
		if !ok {
			g = map[string]bool{}
			at[r.line] = g
		}
		if r.group != "" {
			g[r.group] = true
		}
	}
	out := make([]spot, 0, len(at))
	for ln, g := range at {
		out = append(out, spot{line: ln, groups: g})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].line < out[j].line })
	return out
}

// score is one project's result. The JSON form is the baseline.
type score struct {
	Tier         string      `json:"tier"`
	Items        int         `json:"items"`
	HitsStrict   []string    `json:"hits_strict"`
	HitsLenient  []string    `json:"hits_lenient"`
	InScope      int         `json:"in_scope"`
	InScopeHits  int         `json:"in_scope_hits"`
	SitesInFile  int         `json:"sites_in_file"`
	SitesCorrect int         `json:"sites_correct"`
	FalseSites   []falseSite `json:"false_sites"`
	Decoys       int         `json:"decoys"`
	DecoysHit    []string    `json:"decoys_hit"`
}

type falseSite struct {
	Line   int      `json:"line"`
	Groups []string `json:"groups"`
}

// bar is BF-CBOM's bar: half of a project's calls, rounded up (7 of 14).
func (s score) bar() int { return int(math.Ceil(0.5 * float64(s.Items))) }

func (s score) passes() bool { return len(s.HitsLenient) >= s.bar() }

// precision is correct places over places reported in the project's file;
// -1 without any.
func (s score) precision() float64 {
	if s.SitesInFile == 0 {
		return -1
	}
	return float64(s.SitesCorrect) / float64(s.SitesInFile)
}

// publicKey are the groups qready's rules cover: the public-key algorithms a
// quantum computer breaks. Symmetric ciphers, hashes, MACs and KDFs are out of
// scope by design.
var publicKey = map[string]bool{"RSA": true, "EC": true, "DSA": true, "DH": true}

// scoreProject applies the rules of BF-CBOM's analysis/groundtruth.py
// (score_records) to records:
//   - an item is found, strict, when a record of its group sits on one of
//     its lines (for a keygen item a key record of its group counts too), and
//     leniently also when a record of unknown family sits there;
//   - a place in the project's file is correct when it is on an item's line
//     with a compatible or unknown group, on a line the ground truth accepts
//     for that group, or on a related line; precision is correct places over
//     all places in the file;
//   - a decoy is hit when any cryptographic record sits on its lines.
func scoreProject(p project, recs []record) score {
	own := spots(recs, p.file, func(r record) bool { return r.assetType == "algorithm" || r.assetType == "" })
	keys := spots(recs, p.file, func(r record) bool { return r.assetType == "related-crypto-material" })
	all := spots(recs, p.file, func(record) bool { return true })

	s := score{Items: len(p.items), Decoys: len(p.decoys), HitsStrict: []string{}, HitsLenient: []string{}, FalseSites: []falseSite{}, DecoysHit: []string{}}
	for _, it := range p.items {
		if publicKey[it.group] {
			s.InScope++
		}
		var at []spot
		for _, sp := range own {
			if slices.Contains(it.lines, sp.line) {
				at = append(at, sp)
			}
		}
		if it.keygen {
			for _, sp := range keys {
				if slices.Contains(it.lines, sp.line) && sp.any(it.families) {
					at = append(at, sp)
				}
			}
		}
		strict := slices.ContainsFunc(at, func(sp spot) bool { return sp.any(it.families) })
		lenient := strict || slices.ContainsFunc(at, spot.unknown)
		if strict {
			s.HitsStrict = append(s.HitsStrict, it.id)
		}
		if lenient {
			s.HitsLenient = append(s.HitsLenient, it.id)
			if publicKey[it.group] {
				s.InScopeHits++
			}
		}
	}

	s.SitesInFile = len(own)
	for _, sp := range own {
		if p.correctAt(sp.line, sp) {
			s.SitesCorrect++
			continue
		}
		s.FalseSites = append(s.FalseSites, falseSite{Line: sp.line, Groups: sorted(sp.groups)})
	}

	ids := make([]string, 0, len(p.decoys))
	for id := range p.decoys {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if slices.ContainsFunc(all, func(sp spot) bool { return slices.Contains(p.decoys[id], sp.line) }) {
			s.DecoysHit = append(s.DecoysHit, id)
		}
	}
	return s
}

// correctAt is groundtruth.py's TruthProject.correct_at.
func (p project) correctAt(line int, sp spot) bool {
	if p.related[line] {
		return true
	}
	expected := map[string]bool{}
	for _, it := range p.items {
		if slices.Contains(it.lines, line) {
			for g := range it.families {
				expected[g] = true
			}
		}
	}
	for g := range p.accepted[line] {
		expected[g] = true
	}
	return len(expected) > 0 && (sp.unknown() || sp.any(expected))
}

// groupOf maps a qready CBOM component name ("RSA-2048", "ECDSA
// (SHA256withECDSA)", "Ed25519", or a JCA transformation such as
// "RSA/ECB/OAEPWithSHA-256AndMGF1Padding") to a BF-CBOM group. A name it does
// not know keeps its own name, so it counts as a wrong group, never as an
// unknown family, which would earn lenient hits.
func groupOf(name string) string {
	base, _, _ := strings.Cut(name, " (")
	family, _, _ := strings.Cut(base, "/")
	family, _, _ = strings.Cut(family, "-")
	switch family {
	case "RSA":
		return "RSA"
	case "EC", "ECDSA", "ECDH", "EdDSA", "Ed25519", "Ed448", "X25519", "X448":
		return "EC"
	case "DSA":
		return "DSA"
	case "DH", "FFDH":
		return "DH"
	}
	return base
}

func set(xs []string) map[string]bool {
	m := make(map[string]bool, len(xs))
	for _, x := range xs {
		m[x] = true
	}
	return m
}

func sorted(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
