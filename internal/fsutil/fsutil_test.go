package fsutil

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadRegular(t *testing.T) {
	dir := t.TempDir()
	ok := filepath.Join(dir, "ok")
	if err := os.WriteFile(ok, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	b, err := ReadRegular(ok, 10)
	if err != nil || string(b) != "hello" {
		t.Fatalf("ReadRegular = %q, %v", b, err)
	}
	if _, err := ReadRegular(ok, 4); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Errorf("oversized file should be refused, got %v", err)
	}
	if _, err := ReadRegular(dir, 1<<20); !errors.Is(err, ErrNotRegular) {
		t.Errorf("directory should be refused, got %v", err)
	}
	if _, err := ReadRegular(filepath.Join(dir, "missing"), 10); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing file should be ErrNotExist, got %v", err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(ok, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := ReadRegular(link, 1<<20); !errors.Is(err, ErrNotRegular) {
		t.Errorf("symlink must not be followed, got %v", err)
	}
}

func TestReadHead(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "script")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if b, err := ReadHead(p, 2); err != nil || string(b) != "#!" {
		t.Fatalf("ReadHead = %q, %v", b, err)
	}
	if b, err := ReadHead(p, 64); err != nil || string(b) != "#!/bin/sh\n" {
		t.Errorf("short file: ReadHead = %q, %v", b, err)
	}
	if _, err := ReadHead(dir, 2); !errors.Is(err, ErrNotRegular) {
		t.Errorf("directory should be refused, got %v", err)
	}
}
