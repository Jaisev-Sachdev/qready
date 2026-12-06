// Package sarif writes SARIF 2.1.0 for GitHub code scanning.
//
// Design constraints from GitHub's limits: gzip SARIF over 10 MB is
// rejected, and runs with more than 25,000 results only keep 5,000 by
// severity. qready caps results per rule and in total, emits a
// notification when it truncates, and uses partialFingerprints so alerts
// stay stable across runs.
package sarif

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"

	"github.com/Jaisev-Sachdev/qready/internal/model"
	"github.com/Jaisev-Sachdev/qready/internal/ruleset"
)

// Limits on emitted results.
const (
	MaxPerRule = 1000
	MaxResults = 5000
)

// InformationURI is the tool's home page.
const InformationURI = "https://github.com/Jaisev-Sachdev/qready"

type Log struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []Run  `json:"runs"`
}

type Run struct {
	Tool              Tool               `json:"tool"`
	AutomationDetails *AutomationDetails `json:"automationDetails,omitempty"`
	Invocations       []Invocation       `json:"invocations"`
	Results           []Result           `json:"results"`
	Properties        map[string]any     `json:"properties,omitempty"`
}

type AutomationDetails struct {
	ID string `json:"id"`
}

type Tool struct {
	Driver Driver `json:"driver"`
}

type Driver struct {
	Name            string `json:"name"`
	Version         string `json:"version,omitempty"`
	SemanticVersion string `json:"semanticVersion,omitempty"`
	InformationURI  string `json:"informationUri"`
	Rules           []Rule `json:"rules"`
}

type Message struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown,omitempty"`
}

type Rule struct {
	ID                   string         `json:"id"`
	Name                 string         `json:"name"`
	ShortDescription     Message        `json:"shortDescription"`
	FullDescription      Message        `json:"fullDescription"`
	Help                 Message        `json:"help"`
	HelpURI              string         `json:"helpUri"`
	DefaultConfiguration Config         `json:"defaultConfiguration"`
	Properties           map[string]any `json:"properties"`
}

type Config struct {
	Level string `json:"level"`
}

type Invocation struct {
	ExecutionSuccessful        bool           `json:"executionSuccessful"`
	ToolExecutionNotifications []Notification `json:"toolExecutionNotifications,omitempty"`
}

type Notification struct {
	Level   string  `json:"level"`
	Message Message `json:"message"`
}

type Result struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             Message           `json:"message"`
	Locations           []Location        `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Suppressions        []Suppression     `json:"suppressions,omitempty"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type Suppression struct {
	Kind          string `json:"kind"`
	Justification string `json:"justification,omitempty"`
}

type Location struct {
	PhysicalLocation PhysicalLocation `json:"physicalLocation"`
}

type PhysicalLocation struct {
	ArtifactLocation ArtifactLocation `json:"artifactLocation"`
	Region           *Region          `json:"region,omitempty"`
}

type ArtifactLocation struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId,omitempty"`
}

type Region struct {
	StartLine   int      `json:"startLine"`
	StartColumn int      `json:"startColumn,omitempty"`
	EndLine     int      `json:"endLine,omitempty"`
	Snippet     *Message `json:"snippet,omitempty"`
}

// ruleLevel is the default level of a rule.
func ruleLevel(r model.Rule) string {
	switch {
	case (r.Status == model.StatusVulnerable || r.Status == model.StatusPrestandard) && r.Exposure == model.ExposureHNDL:
		return "error"
	case r.Status == model.StatusVulnerable:
		return "warning"
	}
	return "note"
}

// resultLevel: HNDL key exchange = error, forgery = warning, INFO and
// PQ-positive = note.
func resultLevel(f model.Finding) string {
	switch {
	case (f.Status == model.StatusVulnerable || f.Status == model.StatusPrestandard) && f.Exposure == model.ExposureHNDL:
		if f.Fix.Availability == model.AvailNoneYet || f.Class == "" {
			return "warning"
		}
		return "error"
	case f.Status == model.StatusVulnerable:
		return "warning"
	}
	return "note"
}

func severity(r model.Rule) string {
	switch ruleLevel(r) {
	case "error":
		return "7.5"
	case "warning":
		return "5.0"
	}
	return "1.0"
}

// Options for Write.
type Options struct {
	Category string // automationDetails.id prefix; default "qready"
}

// Build constructs the SARIF log.
func Build(r *model.Result, rs *ruleset.Set, opts Options) *Log {
	run := Run{
		Tool: Tool{Driver: Driver{
			Name: "qready", Version: r.Tool.Version, SemanticVersion: strings.TrimPrefix(r.Tool.Version, "v"),
			InformationURI: InformationURI,
		}},
		Invocations: []Invocation{{ExecutionSuccessful: true}},
		Results:     []Result{},
		Properties: map[string]any{
			"scoringVersion": r.ScoringVersion, "score": r.Score.Score, "headline": r.Score.Headline,
			"rulesAsOf": r.RulesAsOf,
		},
	}
	if run.Tool.Driver.SemanticVersion == "" || strings.ContainsAny(run.Tool.Driver.SemanticVersion, " ") {
		run.Tool.Driver.SemanticVersion = ""
	}
	cat := opts.Category
	if cat == "" {
		cat = "qready"
	}
	run.AutomationDetails = &AutomationDetails{ID: strings.TrimSuffix(cat, "/") + "/"}

	index := map[string]int{}
	for i, rule := range rs.Ordered {
		index[rule.ID] = i
		help := rule.Help
		md := strings.TrimSpace(rule.Help)
		if rule.Fix != "" {
			help += "\nFix: " + rule.Fix
			md += "\n\n**Fix:** " + rule.Fix
		}
		if len(rule.References) > 0 {
			md += "\n\n**References:**\n"
			for _, ref := range rule.References {
				md += "- " + ref + "\n"
			}
		}
		tags := append([]string{"security", "cryptography", "post-quantum"}, rule.Tags...)
		props := map[string]any{"tags": dedupe(tags), "precision": "high", "qready-class": rule.Class}
		if rule.Status == model.StatusVulnerable || rule.Status == model.StatusPrestandard {
			props["security-severity"] = severity(rule)
		}
		run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, Rule{
			ID: rule.ID, Name: camel(rule.Name),
			ShortDescription:     Message{Text: rule.Title},
			FullDescription:      Message{Text: strings.TrimSpace(rule.Help)},
			Help:                 Message{Text: strings.TrimSpace(help), Markdown: md},
			HelpURI:              InformationURI + "/blob/main/docs/rules.md#" + strings.ToLower(rule.ID),
			DefaultConfiguration: Config{Level: ruleLevel(rule)},
			Properties:           props,
		})
	}

	perRule := map[string]int{}
	dropped := map[string]int{}
	cands := make([]model.Finding, 0, len(r.Findings))
	for _, f := range r.Findings {
		if f.Hidden || strings.Contains(f.Loc.File, "://") || f.Loc.File == "" {
			continue
		}
		cands = append(cands, f)
	}
	// Keep the most severe results when truncating.
	rank := map[string]int{"error": 0, "warning": 1, "note": 2}
	sort.SliceStable(cands, func(i, j int) bool { return rank[resultLevel(cands[i])] < rank[resultLevel(cands[j])] })
	for _, f := range cands {
		if perRule[f.RuleID] >= MaxPerRule || len(run.Results) >= MaxResults {
			dropped[f.RuleID]++
			continue
		}
		perRule[f.RuleID]++
		msg := f.Message
		if f.Fix.Target != "" && f.Status == model.StatusVulnerable {
			msg += " Fix (" + string(f.Fix.Availability) + "): " + f.Fix.Target
		}
		res := Result{
			RuleID: f.RuleID, RuleIndex: index[f.RuleID], Level: resultLevel(f),
			Message: Message{Text: msg},
			Locations: []Location{{PhysicalLocation: PhysicalLocation{
				ArtifactLocation: ArtifactLocation{URI: relURI(f.Loc.File), URIBaseID: "%SRCROOT%"},
				Region:           region(f),
			}}},
			PartialFingerprints: map[string]string{"qreadyFingerprint/v1": f.Fingerprint},
			Properties: map[string]any{
				"algorithm": f.Algorithm, "confidence": string(f.Confidence), "tier": string(f.Tier),
				"exposure": string(f.Exposure), "role": string(f.Role), "status": string(f.Status),
				"fixAvailability": string(f.Fix.Availability), "context": string(f.Context),
			},
		}
		if f.Params != "" {
			res.Properties["params"] = f.Params
		}
		if id := f.Identifier; id != nil {
			res.Properties["identifier"] = id.Value
			res.Properties["identifierNamespace"] = id.Namespace
			res.Properties["identifierEvidence"] = id.Evidence
		}
		if f.Suppressed {
			res.Suppressions = []Suppression{{Kind: "inSource", Justification: f.SuppressReason}}
		}
		run.Results = append(run.Results, res)
	}
	// Restore deterministic file order after the severity sort.
	sort.SliceStable(run.Results, func(i, j int) bool {
		a, b := run.Results[i].Locations[0].PhysicalLocation, run.Results[j].Locations[0].PhysicalLocation
		if a.ArtifactLocation.URI != b.ArtifactLocation.URI {
			return a.ArtifactLocation.URI < b.ArtifactLocation.URI
		}
		la, lb := 0, 0
		if a.Region != nil {
			la = a.Region.StartLine
		}
		if b.Region != nil {
			lb = b.Region.StartLine
		}
		if la != lb {
			return la < lb
		}
		return run.Results[i].RuleID < run.Results[j].RuleID
	})
	if len(dropped) > 0 {
		ids := make([]string, 0, len(dropped))
		total := 0
		for id, n := range dropped {
			ids = append(ids, fmt.Sprintf("%s: %d", id, n))
			total += n
		}
		sort.Strings(ids)
		run.Invocations[0].ToolExecutionNotifications = append(run.Invocations[0].ToolExecutionNotifications, Notification{
			Level:   "warning",
			Message: Message{Text: fmt.Sprintf("qready truncated %d results to stay within GitHub code scanning limits (%s); see the JSON output for the full list", total, strings.Join(ids, ", "))},
		})
	}
	return &Log{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs:    []Run{run},
	}
}

// relURI turns a slash-separated relative path into a relative URI
// reference (RFC 3986): each segment is percent-encoded, so "my dir/a#b"
// becomes "my%20dir/a%23b" and a literal "%20" in a name stays a name. A
// ':' is encoded too, so a first segment cannot read as a URI scheme.
func relURI(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		segs[i] = strings.ReplaceAll(url.PathEscape(s), ":", "%3A")
	}
	return strings.Join(segs, "/")
}

func region(f model.Finding) *Region {
	if f.Loc.StartLine <= 0 {
		return &Region{StartLine: 1}
	}
	rg := &Region{StartLine: f.Loc.StartLine, StartColumn: f.Loc.StartCol}
	if f.Loc.EndLine > f.Loc.StartLine {
		rg.EndLine = f.Loc.EndLine
	}
	if f.Loc.Snippet != "" {
		rg.Snippet = &Message{Text: f.Loc.Snippet}
	}
	return rg
}

// Write encodes the SARIF log.
func Write(w io.Writer, r *model.Result, rs *ruleset.Set, opts Options) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(Build(r, rs, opts))
}

func camel(s string) string {
	parts := strings.FieldsFunc(s, func(r rune) bool { return r == '-' || r == '_' || r == ' ' })
	for i, p := range parts {
		if p != "" {
			parts[i] = strings.ToUpper(p[:1]) + p[1:]
		}
	}
	return strings.Join(parts, "")
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
