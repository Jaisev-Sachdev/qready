package gitclone

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// When this test binary is copied to a directory as "git" and run by
// Clone, it records its arguments and the environment variables Clone is
// required to set, then exits 0. This checks the exact git invocation
// without network access.
const fakeLogEnv = "QREADY_FAKE_GIT_LOG"

func TestMain(m *testing.M) {
	if log := os.Getenv(fakeLogEnv); log != "" && strings.HasPrefix(strings.ToLower(filepath.Base(os.Args[0])), "git") {
		f, err := os.OpenFile(log, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			os.Exit(3)
		}
		line := strings.Join(os.Args[1:], "\x1f") + "\x1e" +
			"GIT_TERMINAL_PROMPT=" + os.Getenv("GIT_TERMINAL_PROMPT") + "\x1f" +
			"GIT_LFS_SKIP_SMUDGE=" + os.Getenv("GIT_LFS_SKIP_SMUDGE") + "\x1f" +
			"GIT_CONFIG_NOSYSTEM=" + os.Getenv("GIT_CONFIG_NOSYSTEM") + "\n"
		_, _ = f.WriteString(line)
		_ = f.Close()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func installFakeGit(t *testing.T) (logPath string) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Skipf("no executable path: %v", err)
	}
	bin := t.TempDir()
	name := "git"
	if runtime.GOOS == "windows" {
		name = "git.exe"
	}
	src, err := os.Open(self)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = src.Close() }()
	dst, err := os.OpenFile(filepath.Join(bin, name), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		t.Fatal(err)
	}
	if err := dst.Close(); err != nil {
		t.Fatal(err)
	}
	logPath = filepath.Join(t.TempDir(), "git.log")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv(fakeLogEnv, logPath)
	return logPath
}

type call struct {
	args []string
	env  string
}

func readCalls(t *testing.T, logPath string) []call {
	t.Helper()
	b, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("fake git never ran: %v", err)
	}
	var calls []call
	for _, line := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		args, env, _ := strings.Cut(line, "\x1e")
		calls = append(calls, call{args: strings.Split(args, "\x1f"), env: env})
	}
	return calls
}

func TestCloneInvokesGitSafely(t *testing.T) {
	logPath := installFakeGit(t)
	dir := filepath.Join(t.TempDir(), "repo")
	if _, err := Clone(context.Background(), "https://example.invalid/o/r", "", dir); err != nil {
		t.Fatal(err)
	}
	calls := readCalls(t, logPath)
	var verbs []string
	for _, c := range calls {
		joined := strings.Join(c.args, " ")
		for _, want := range []string{"core.hooksPath=", "protocol.file.allow=never", "submodule.recurse=false", "core.symlinks=false"} {
			if !strings.Contains(joined, want) {
				t.Errorf("git %s: missing -c %s", joined, want)
			}
		}
		for _, want := range []string{"GIT_TERMINAL_PROMPT=0", "GIT_LFS_SKIP_SMUDGE=1", "GIT_CONFIG_NOSYSTEM=1"} {
			if !strings.Contains(c.env, want) {
				t.Errorf("git %s: env missing %s (got %q)", joined, want, c.env)
			}
		}
		// The verb is the first argument after the -c pairs.
		for i := 0; i < len(c.args); i++ {
			if c.args[i] == "-c" {
				i++
				continue
			}
			verbs = append(verbs, c.args[i])
			if c.args[i] == "fetch" {
				for _, want := range []string{"--depth=1", "--no-recurse-submodules", "--no-tags"} {
					if !strings.Contains(joined, want) {
						t.Errorf("fetch without %s: %s", want, joined)
					}
				}
			}
			break
		}
	}
	if got := strings.Join(verbs, ","); got != "init,remote,fetch,checkout" {
		t.Errorf("git verbs = %s, want init,remote,fetch,checkout", got)
	}
	// The hooks directory must be empty and gone afterwards.
	for _, c := range calls {
		for _, a := range c.args {
			if p, ok := strings.CutPrefix(a, "core.hooksPath="); ok {
				if _, err := os.Stat(p); !os.IsNotExist(err) {
					t.Errorf("hooks dir %s should be removed after clone (err=%v)", p, err)
				}
			}
		}
	}
}

func TestCloneRefusesBadInput(t *testing.T) {
	logPath := installFakeGit(t)
	dir := t.TempDir()
	for _, c := range []struct{ url, ref string }{
		{"/etc", ""},                         // local path
		{"file:///etc", ""},                  // file transport
		{"ext::sh -c touch% /tmp/pwned", ""}, // ext transport runs a command
		{"-uhttps://x", ""},
		{"https://example.invalid/o/r", "--upload-pack=touch /tmp/pwned"},
		{"https://example.invalid/o/r", "-x"},
	} {
		if _, err := Clone(context.Background(), c.url, c.ref, dir); err == nil {
			t.Errorf("Clone(%q, %q) should fail", c.url, c.ref)
		}
		if _, err := LsRemote(context.Background(), c.url, c.ref); err == nil {
			t.Errorf("LsRemote(%q, %q) should fail", c.url, c.ref)
		}
	}
	if _, err := os.Stat(logPath); !os.IsNotExist(err) {
		t.Errorf("git must not run for refused input (log exists: %v)", err)
	}
}

func TestIsURL(t *testing.T) {
	for s, want := range map[string]bool{
		"https://github.com/o/r":   true,
		"http://example.com/r.git": true,
		"git@github.com:o/r.git":   true,
		"ssh://git@github.com/o/r": true,
		"git://example.com/r":      true,
		".":                        false,
		"C:\\src\\repo":            false,
		"file:///tmp/r":            false,
		"ext::git-remote-evil":     false,
		"github.com/o/r":           false,
		"":                         false,
	} {
		if got := IsURL(s); got != want {
			t.Errorf("IsURL(%q) = %v, want %v", s, got, want)
		}
	}
}

func TestRedact(t *testing.T) {
	for in, want := range map[string]string{
		"https://github.com/o/r":                         "https://github.com/o/r",
		"https://user:tok3n@github.com/o/r":              "https://github.com/o/r",
		"https://ghp_secret@github.com/o/r.git":          "https://github.com/o/r.git",
		"http://a:b@example.com:8080/r?x=1":              "http://example.com:8080/r?x=1",
		"https://example.com/path@with-at":               "https://example.com/path@with-at",
		"ssh://git@github.com/o/r":                       "ssh://git@github.com/o/r",
		"ssh://git:pw@github.com/o/r":                    "ssh://git@github.com/o/r",
		"git://user@example.com/r":                       "git://example.com/r",
		"git@github.com:o/r.git":                         "git@github.com:o/r.git",
		"https://x-access-token:abc@github.com/o/r#frag": "https://github.com/o/r#frag",
		// Unescaped '/', '?' or '#' in a password still marks userinfo.
		"https://user:ab/cd@github.com/o/r": "https://github.com/o/r",
		"https://user:a?b@github.com/o/r":   "https://github.com/o/r",
		"https://user:a#b@github.com":       "https://github.com",
		"https://user:a/b@c@github.com/o/r": "https://github.com/o/r",
		"ssh://git:pa/ss@github.com/o/r":    "ssh://git@github.com/o/r",
		// A numeric port or an IPv6 host is not userinfo.
		"https://example.com:8443/o/r@v1": "https://example.com:8443/o/r@v1",
		"https://example.com:/o/r@v1":     "https://example.com:/o/r@v1",
		"https://[::1]:8443/o/r@v1":       "https://[::1]:8443/o/r@v1",
	} {
		if got := Redact(in); got != want {
			t.Errorf("Redact(%q) = %q, want %q", in, got, want)
		}
	}
}

const sha1 = "0123456789abcdef0123456789abcdef01234567"
const sha2 = "89abcdef0123456789abcdef0123456789abcdef"

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestHeadSHA(t *testing.T) {
	t.Run("detached", func(t *testing.T) {
		d := t.TempDir()
		writeFile(t, filepath.Join(d, ".git", "HEAD"), sha1+"\n")
		if got := HeadSHA(d); got != sha1 {
			t.Errorf("got %q", got)
		}
	})
	t.Run("loose ref", func(t *testing.T) {
		d := t.TempDir()
		writeFile(t, filepath.Join(d, ".git", "HEAD"), "ref: refs/heads/main\n")
		writeFile(t, filepath.Join(d, ".git", "refs", "heads", "main"), sha1+"\n")
		if got := HeadSHA(d); got != sha1 {
			t.Errorf("got %q", got)
		}
	})
	t.Run("packed ref", func(t *testing.T) {
		d := t.TempDir()
		writeFile(t, filepath.Join(d, ".git", "HEAD"), "ref: refs/heads/main\n")
		writeFile(t, filepath.Join(d, ".git", "packed-refs"), "# pack-refs with: peeled\n"+sha2+" refs/heads/dev\n"+sha1+" refs/heads/main\n")
		if got := HeadSHA(d); got != sha1 {
			t.Errorf("got %q", got)
		}
	})
	t.Run("gitdir file", func(t *testing.T) {
		d := t.TempDir()
		real := filepath.Join(t.TempDir(), "real.git")
		writeFile(t, filepath.Join(real, "HEAD"), sha2+"\n")
		writeFile(t, filepath.Join(d, ".git"), "gitdir: "+real+"\n")
		if got := HeadSHA(d); got != sha2 {
			t.Errorf("got %q", got)
		}
	})
	t.Run("ref escaping the git dir is refused", func(t *testing.T) {
		d := t.TempDir()
		writeFile(t, filepath.Join(d, "outside"), sha1+"\n")
		writeFile(t, filepath.Join(d, ".git", "HEAD"), "ref: ../outside\n")
		if got := HeadSHA(d); got != "" {
			t.Errorf("got %q, want empty", got)
		}
	})
	t.Run("missing", func(t *testing.T) {
		if got := HeadSHA(t.TempDir()); got != "" {
			t.Errorf("got %q, want empty", got)
		}
	})
	t.Run("symlinks are not followed", func(t *testing.T) {
		real := filepath.Join(t.TempDir(), "real.git")
		writeFile(t, filepath.Join(real, "HEAD"), sha2+"\n")
		d := t.TempDir()
		if err := os.Symlink(real, filepath.Join(d, ".git")); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		if got := HeadSHA(d); got != "" {
			t.Errorf("symlinked .git: got %q, want empty", got)
		}
		d = t.TempDir()
		if err := os.MkdirAll(filepath.Join(d, ".git"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(real, "HEAD"), filepath.Join(d, ".git", "HEAD")); err != nil {
			t.Fatal(err)
		}
		if got := HeadSHA(d); got != "" {
			t.Errorf("symlinked HEAD: got %q, want empty", got)
		}
	})
}
