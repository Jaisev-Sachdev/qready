// Package gitclone clones repositories safely (never runs repository code:
// hooks disabled, no submodules, no LFS smudge, no prompts, shallow) and
// reads HEAD without invoking git.
package gitclone

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

var shaRe = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)

// IsURL reports whether s looks like a git URL rather than a local path.
func IsURL(s string) bool {
	return strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "http://") ||
		strings.HasPrefix(s, "git@") || strings.HasPrefix(s, "ssh://") || strings.HasPrefix(s, "git://")
}

// Clone fetches url at ref (a commit SHA, branch or tag; "" = default
// branch) into dir with depth 1. It returns the checked-out commit SHA.
func Clone(ctx context.Context, url, ref, dir string) (string, error) {
	if !IsURL(url) {
		return "", fmt.Errorf("not a git URL: %q", url)
	}
	if strings.HasPrefix(ref, "-") || strings.HasPrefix(url, "-") {
		return "", errors.New("refusing option-like url/ref")
	}
	hooks, err := os.MkdirTemp("", "qready-nohooks-")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.RemoveAll(hooks) }()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	git := func(args ...string) error {
		base := []string{
			"-c", "core.hooksPath=" + hooks,
			"-c", "protocol.file.allow=never",
			"-c", "submodule.recurse=false",
			"-c", "core.symlinks=false",
			"-c", "core.longpaths=true", // Windows: deep trees (e.g. keycloak) exceed MAX_PATH
			"-c", "advice.detachedHead=false",
		}
		cmd := exec.CommandContext(ctx, "git", append(base, args...)...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_TERMINAL_PROMPT=0", "GIT_LFS_SKIP_SMUDGE=1", "GIT_ASKPASS=echo",
			"GIT_CONFIG_NOSYSTEM=1", "GCM_INTERACTIVE=never")
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("git %s: %v: %s", args[0], err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	if err := git("init", "-q"); err != nil {
		return "", err
	}
	if err := git("remote", "add", "origin", url); err != nil {
		return "", err
	}
	fetchRef := ref
	if fetchRef == "" {
		fetchRef = "HEAD"
	}
	if err := git("fetch", "-q", "--depth=1", "--no-tags", "--no-recurse-submodules", "origin", fetchRef); err != nil {
		return "", err
	}
	if err := git("checkout", "-q", "--detach", "FETCH_HEAD"); err != nil {
		return "", err
	}
	sha := HeadSHA(dir)
	if shaRe.MatchString(ref) && sha != ref {
		return sha, fmt.Errorf("checked out %s, expected %s", sha, ref)
	}
	return sha, nil
}

// LsRemote resolves a ref (default HEAD) of a remote to a commit SHA.
func LsRemote(ctx context.Context, url, ref string) (string, error) {
	if !IsURL(url) || strings.HasPrefix(ref, "-") {
		return "", fmt.Errorf("bad url/ref")
	}
	if ref == "" {
		ref = "HEAD"
	}
	cmd := exec.CommandContext(ctx, "git", "ls-remote", url, ref)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS=echo")
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("git ls-remote %s: %w", url, err)
	}
	f := strings.Fields(string(out))
	if len(f) == 0 || !shaRe.MatchString(f[0]) {
		return "", fmt.Errorf("git ls-remote %s %s: no such ref", url, ref)
	}
	return f[0], nil
}

// HeadSHA reads the commit SHA of HEAD from dir/.git without running git.
// It returns "" when unknown.
func HeadSHA(dir string) string {
	gitDir := filepath.Join(dir, ".git")
	if st, err := os.Stat(gitDir); err == nil && !st.IsDir() {
		// worktree / submodule: ".git" file containing "gitdir: <path>"
		b, err := os.ReadFile(gitDir)
		if err != nil {
			return ""
		}
		p := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(string(b)), "gitdir:"))
		if !filepath.IsAbs(p) {
			p = filepath.Join(dir, p)
		}
		gitDir = p
	}
	b, err := os.ReadFile(filepath.Join(gitDir, "HEAD"))
	if err != nil {
		return ""
	}
	head := strings.TrimSpace(string(b))
	if shaRe.MatchString(head) {
		return head
	}
	ref, ok := strings.CutPrefix(head, "ref: ")
	if !ok || strings.Contains(ref, "..") {
		return ""
	}
	if b, err := os.ReadFile(filepath.Join(gitDir, filepath.FromSlash(ref))); err == nil {
		if s := strings.TrimSpace(string(b)); shaRe.MatchString(s) {
			return s
		}
	}
	// commondir for worktrees
	common := gitDir
	if b, err := os.ReadFile(filepath.Join(gitDir, "commondir")); err == nil {
		common = filepath.Join(gitDir, strings.TrimSpace(string(b)))
		if b, err := os.ReadFile(filepath.Join(common, filepath.FromSlash(ref))); err == nil {
			if s := strings.TrimSpace(string(b)); shaRe.MatchString(s) {
				return s
			}
		}
	}
	fh, err := os.Open(filepath.Join(common, "packed-refs"))
	if err != nil {
		return ""
	}
	defer func() { _ = fh.Close() }()
	sc := bufio.NewScanner(fh)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 2 && f[1] == ref && shaRe.MatchString(f[0]) {
			return f[0]
		}
	}
	return ""
}
