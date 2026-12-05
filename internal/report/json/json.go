// Package json writes the versioned JSON result (schema_version "1").
package json

import (
	"encoding/json"
	"io"
	"os"

	"github.com/Jaisev-Sachdev/qready/internal/model"
)

// Write encodes r as indented JSON with stable ordering (the pipeline sorts
// findings; maps are encoded with sorted keys by encoding/json).
func Write(w io.Writer, r *model.Result) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(r)
}

// Read decodes a result written by Write (used by --baseline and diff).
func Read(path string) (*model.Result, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var r model.Result
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	return &r, nil
}
