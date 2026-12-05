// Package data embeds the curated library database (libs.yaml) and the
// container base-image table (images.yaml).
package data

import "embed"

// FS holds libs.yaml and images.yaml.
//
//go:embed *.yaml
var FS embed.FS
