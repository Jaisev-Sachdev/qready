package main

import (
	"fmt"
	"reflect"
	"testing"

	"github.com/Jaisev-Sachdev/qready/internal/batch"
	"github.com/Jaisev-Sachdev/qready/internal/model"
)

func dataset() []batch.Line {
	mk := func(repo string, n int, tiers ...model.Tier) batch.Line {
		l := batch.Line{Repo: repo}
		for i := range n {
			l.Findings = append(l.Findings, model.Finding{Fingerprint: fmt.Sprintf("%s-%03d", repo, i), Tier: tiers[i%len(tiers)]})
		}
		return l
	}
	return []batch.Line{
		mk("big", 400, model.TierAST, model.TierLexical),
		mk("small", 3, model.TierAST),
		mk("mid", 20, model.TierAST, model.TierDependency),
		{Repo: "broken", Error: "clone failed"},
	}
}

func TestSampleCapsEveryRepoAndTier(t *testing.T) {
	items, c := Sample(dataset(), 10)
	if c != 4 {
		t.Fatalf("cap %d, want the floor of 4", c)
	}
	per := map[string]int{}
	for _, it := range items {
		per[it.Repo+"/"+it.Tier]++
	}
	want := map[string]int{"big/ast": 4, "big/lexical": 4, "small/ast": 3, "mid/ast": 4, "mid/dependency": 4}
	if !reflect.DeepEqual(per, want) {
		t.Errorf("per group %v, want %v", per, want)
	}
}

func TestSampleRaisesCapToReachMinimum(t *testing.T) {
	items, c := Sample(dataset(), 100)
	if len(items) < 100 {
		t.Fatalf("%d items, want at least 100", len(items))
	}
	if smaller, _ := Sample(dataset(), 0); len(smaller) >= len(items) {
		t.Errorf("cap %d should sample more than the floor", c)
	}
	// More than the dataset holds: everything, once.
	all, _ := Sample(dataset(), 10000)
	if len(all) != 423 {
		t.Errorf("%d items, want all 423 findings", len(all))
	}
}

func TestSampleSkipsFailedScansAndRepeatedFingerprints(t *testing.T) {
	lines := []batch.Line{
		{Repo: "broken", Error: "clone failed", Findings: []model.Finding{{Fingerprint: "b-1", Tier: model.TierAST}}},
		{Repo: "twice", Findings: []model.Finding{
			{Fingerprint: "t-1", Tier: model.TierAST},
			{Fingerprint: "t-1", Tier: model.TierAST},
			{Fingerprint: "t-2", Tier: model.TierAST},
		}},
	}
	items, _ := Sample(lines, 0)
	got := map[string]int{}
	for _, it := range items {
		got[it.Repo+"/"+it.Fingerprint]++
	}
	if want := map[string]int{"twice/t-1": 1, "twice/t-2": 1}; !reflect.DeepEqual(got, want) {
		t.Errorf("sampled %v, want %v", got, want)
	}
}

func TestUniqueReposRejectsARepeatedRepository(t *testing.T) {
	if err := uniqueRepos(dataset()); err != nil {
		t.Fatalf("distinct repositories rejected: %v", err)
	}
	if err := uniqueRepos(append(dataset(), batch.Line{Repo: "mid"})); err == nil {
		t.Error("a repository listed twice was accepted")
	}
}

func TestSampleIsDeterministic(t *testing.T) {
	a, _ := Sample(dataset(), 50)
	d := dataset()
	for i := range d {
		f := d[i].Findings
		for l, r := 0, len(f)-1; l < r; l, r = l+1, r-1 {
			f[l], f[r] = f[r], f[l]
		}
	}
	b, _ := Sample(d, 50)
	if !reflect.DeepEqual(a, b) {
		t.Error("the sample depends on the dataset's finding order")
	}
}
