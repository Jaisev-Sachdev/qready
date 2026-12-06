package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// A made-up ground truth in BF-CBOM's format (no BF-CBOM data): two items
// in scope, one out of scope, one decoy.
const truthYAML = `version: test.1
assets:
- {id: rsa-keygen, group: RSA, keygen: true}
- {id: ecdsa-sign, group: EC}
- {id: aes-gcm, group: AES}
- {id: md5, group: MD5}
projects:
  micro-x:
    path: corpus/x
    language: go
    file: main.go
    lines:
      rsa-keygen: [10, 11]
      ecdsa-sign: [20, 21, 22]
      aes-gcm: [30, 31]
    related: {20: 'the algorithm in a variable'}
    accepted:
      3: [EC, RSA]
      22: [SHA-2]
    decoys:
      comment:
        lines: [40, 41]
      url:
        lines: [50]
`

func loadTest(t *testing.T) project {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ground_truth.yaml")
	if err := os.WriteFile(p, []byte(truthYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	v, ps, err := loadTruth(p)
	if err != nil {
		t.Fatal(err)
	}
	if v != "test.1" || len(ps) != 1 {
		t.Fatalf("version %q, %d projects", v, len(ps))
	}
	return ps[0]
}

func TestLoadTruthKeepsCatalogOrder(t *testing.T) {
	p := loadTest(t)
	var ids []string
	for _, it := range p.items {
		ids = append(ids, it.id)
	}
	// md5 is in the catalog but not in this project.
	if want := []string{"rsa-keygen", "ecdsa-sign", "aes-gcm"}; !reflect.DeepEqual(ids, want) {
		t.Errorf("items %v, want %v", ids, want)
	}
}

func TestLoadTruthRejectsUnknownItem(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ground_truth.yaml")
	bad := "version: x\nassets: []\nprojects:\n  p:\n    file: a.go\n    lines: {nope: [1]}\n"
	if err := os.WriteFile(p, []byte(bad), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadTruth(p); err == nil {
		t.Fatal("want an error for an item missing from the catalog")
	}
}

func TestScoreRules(t *testing.T) {
	p := loadTest(t)
	rec := func(line int, group, at string) record {
		return record{file: "main.go", line: line, group: group, assetType: at}
	}
	tests := []struct {
		name string
		recs []record
		want score
	}{{
		name: "strict hits, correct places",
		recs: []record{rec(10, "RSA", "algorithm"), rec(21, "EC", "algorithm"), rec(3, "RSA", "algorithm")},
		want: score{HitsStrict: []string{"rsa-keygen", "ecdsa-sign"}, HitsLenient: []string{"rsa-keygen", "ecdsa-sign"},
			InScopeHits: 2, SitesInFile: 3, SitesCorrect: 3},
	}, {
		name: "unknown family is a lenient hit only",
		recs: []record{rec(21, "", "algorithm")},
		want: score{HitsStrict: []string{}, HitsLenient: []string{"ecdsa-sign"}, InScopeHits: 1, SitesInFile: 1, SitesCorrect: 1},
	}, {
		name: "wrong group is no hit and a false place",
		recs: []record{rec(21, "RSA", "algorithm")},
		want: score{HitsStrict: []string{}, HitsLenient: []string{}, SitesInFile: 1,
			FalseSites: []falseSite{{Line: 21, Groups: []string{"RSA"}}}},
	}, {
		name: "related line is correct whatever the group",
		recs: []record{rec(20, "MD5", "algorithm")},
		want: score{HitsStrict: []string{}, HitsLenient: []string{}, SitesInFile: 1, SitesCorrect: 1},
	}, {
		name: "accepted group on an item line is correct but no hit",
		recs: []record{rec(22, "SHA-2", "algorithm")},
		want: score{HitsStrict: []string{}, HitsLenient: []string{}, SitesInFile: 1, SitesCorrect: 1},
	}, {
		name: "key record counts for a keygen item, not as a place",
		recs: []record{rec(11, "RSA", "related-crypto-material")},
		want: score{HitsStrict: []string{"rsa-keygen"}, HitsLenient: []string{"rsa-keygen"}, InScopeHits: 1},
	}, {
		name: "any crypto record on a decoy hits it",
		recs: []record{rec(41, "EC", "certificate"), rec(50, "RSA", "algorithm")},
		want: score{HitsStrict: []string{}, HitsLenient: []string{}, SitesInFile: 1,
			FalseSites: []falseSite{{Line: 50, Groups: []string{"RSA"}}}, DecoysHit: []string{"comment", "url"}},
	}, {
		name: "records in other files are ignored",
		recs: []record{{file: "other.go", line: 10, group: "RSA", assetType: "algorithm"}},
		want: score{HitsStrict: []string{}, HitsLenient: []string{}},
	}}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.want.Items, tc.want.InScope, tc.want.Decoys = 3, 2, 2
			if tc.want.FalseSites == nil {
				tc.want.FalseSites = []falseSite{}
			}
			if tc.want.DecoysHit == nil {
				tc.want.DecoysHit = []string{}
			}
			got := scoreProject(p, tc.recs)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got  %+v\nwant %+v", got, tc.want)
			}
		})
	}
}

func TestBarAndPrecision(t *testing.T) {
	s := score{Items: 14, HitsLenient: make([]string, 6)}
	if s.bar() != 7 || s.passes() {
		t.Errorf("bar %d, passes %v with 6 of 14", s.bar(), s.passes())
	}
	s.HitsLenient = make([]string, 7)
	if !s.passes() {
		t.Error("7 of 14 should pass")
	}
	if s.precision() != -1 {
		t.Error("precision without places should be -1")
	}
	s.SitesInFile, s.SitesCorrect = 8, 7
	if s.precision() != 0.875 {
		t.Errorf("precision %v", s.precision())
	}
}

func TestGroupOf(t *testing.T) {
	for name, want := range map[string]string{
		"RSA":                                   "RSA",
		"RSA-2048":                              "RSA",
		"RSA (OAEP)":                            "RSA",
		"RSA/ECB/OAEPWithSHA-256AndMGF1Padding": "RSA",
		"ECDSA (P-256)":                         "EC",
		"EC (P-256)":                            "EC",
		"Ed25519":                               "EC",
		"X25519":                                "EC",
		"DSA":                                   "DSA",
		"DH":                                    "DH",
		"X25519MLKEM768":                        "X25519MLKEM768",
		"TLS-groups (X25519, CurveP256)":        "TLS-groups",
	} {
		if got := groupOf(name); got != want {
			t.Errorf("groupOf(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestCBOMRecords(t *testing.T) {
	doc := `{"components":[
	  {"type":"cryptographic-asset","name":"RSA-2048","cryptoProperties":{"assetType":"algorithm"},
	   "evidence":{"occurrences":[{"location":"main.go","line":24},{"location":"main.go","line":132}]}},
	  {"type":"cryptographic-asset","name":"X25519","cryptoProperties":{"assetType":"algorithm"}},
	  {"type":"library","name":"golang.org/x/crypto","evidence":{"occurrences":[{"location":"go.mod","line":3}]}}]}`
	got, err := cbomRecords([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	want := []record{{"main.go", 24, "RSA", "algorithm"}, {"main.go", 132, "RSA", "algorithm"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}
