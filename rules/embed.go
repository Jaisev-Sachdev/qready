// Package rules embeds the rule, algorithm and scoring data files.
package rules

import "embed"

// FS holds rules.yaml, algorithms.yaml, scoring.yaml, lexical.yaml and
// profiles.yaml.
//
//go:embed *.yaml
var FS embed.FS
