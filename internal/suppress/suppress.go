// Package suppress implements inline `qready:ignore` comments and the
// repository config file `.qready.yml`. Both are disabled by
// --no-repo-config so an untrusted pull request cannot suppress its own
// findings.
package suppress

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Jaisev-Sachdev/qready/internal/fsutil"
	"github.com/Jaisev-Sachdev/qready/internal/lineindex"
	"github.com/Jaisev-Sachdev/qready/internal/model"
	"github.com/Jaisev-Sachdev/qready/internal/walk"
)

// IgnoreEntry suppresses one rule (or all rules with "*") under a path glob.
type IgnoreEntry struct {
	Rule   string `yaml:"rule"`
	Path   string `yaml:"path"`
	Reason string `yaml:"reason"`
}

// Config is .qready.yml.
type Config struct {
	ExcludePaths  []string      `yaml:"exclude_paths"`
	IgnoreRules   []string      `yaml:"ignore_rules"`
	Ignore        []IgnoreEntry `yaml:"ignore"`
	IncludeTests  *bool         `yaml:"include_tests"`
	MinConfidence string        `yaml:"min_confidence"`
}

const maxConfigBytes = 1 << 20

// ConfigNames are the accepted file names at the scan root.
var ConfigNames = []string{".qready.yml", ".qready.yaml"}

// LoadConfig reads the config at root. A missing file is not an error; a
// symlink, a non-regular file or one over 1 MiB is (the scanned tree controls
// it, and a link to /dev/zero must not hang the scan).
func LoadConfig(root string) (*Config, string, error) {
	for _, n := range ConfigNames {
		p := filepath.Join(root, n)
		b, err := fsutil.ReadRegular(p, maxConfigBytes)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, "", err
		}
		var c Config
		dec := yaml.NewDecoder(bytes.NewReader(b))
		dec.KnownFields(true)
		if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
			return nil, n, fmt.Errorf("%s: %w", n, err)
		}
		return &c, n, nil
	}
	return &Config{}, "", nil
}

// Matches reports whether the config suppresses f, with the reason.
func (c *Config) Matches(f *model.Finding) (bool, string) {
	for _, r := range c.IgnoreRules {
		if strings.EqualFold(r, f.RuleID) {
			return true, ".qready.yml ignore_rules"
		}
	}
	for _, e := range c.Ignore {
		if e.Rule != "" && e.Rule != "*" && !strings.EqualFold(e.Rule, f.RuleID) {
			continue
		}
		if e.Path != "" && !walk.MatchGlob(e.Path, f.Loc.File) {
			continue
		}
		reason := e.Reason
		if reason == "" {
			reason = ".qready.yml ignore"
		}
		return true, reason
	}
	return false, ""
}

var inlineRe = regexp.MustCompile(`qready:ignore\b([^\n]*)`)
var ruleIDRe = regexp.MustCompile(`\bQR\d{3}\b`)
var reasonRe = regexp.MustCompile(`reason\s*=\s*"([^"]*)"`)

// Inline returns whether a `qready:ignore` directive on line n or on the
// line above suppresses ruleID. A directive without rule IDs applies to
// every rule on that line. lines indexes the file (see lineindex).
func Inline(lines *lineindex.Index, n int, ruleID string) (bool, string) {
	for _, ln := range []int{n, n - 1} {
		raw := lines.Line(ln)
		if !bytes.Contains(raw, []byte("qready:ignore")) {
			continue // most lines; a minified one is not copied for nothing
		}
		text := string(raw)
		// A directive on the line above applies only when that line is a
		// comment on its own, not a trailing comment on another statement.
		if ln != n && !commentOnly(text) {
			continue
		}
		m := inlineRe.FindStringSubmatch(text)
		if m == nil {
			continue
		}
		ids := ruleIDRe.FindAllString(m[1], -1)
		match := len(ids) == 0
		for _, id := range ids {
			if id == ruleID {
				match = true
			}
		}
		if !match {
			continue
		}
		reason := "inline qready:ignore"
		if r := reasonRe.FindStringSubmatch(m[1]); r != nil {
			reason = r[1]
		}
		return true, reason
	}
	return false, ""
}

// commentOnly reports whether a line holds nothing but a comment.
func commentOnly(s string) bool {
	s = strings.TrimSpace(s)
	for _, p := range []string{"//", "#", "/*", "*", "--", ";", "<!--"} {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}
