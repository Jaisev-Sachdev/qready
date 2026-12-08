// Package fsutil reads small files from an untrusted tree safely.
package fsutil

import (
	"errors"
	"fmt"
	"io"
	"os"
)

// ErrNotRegular is returned for symlinks, devices, FIFOs and directories.
var ErrNotRegular = errors.New("not a regular file")

// ReadRegular reads path only if it is a regular file (never following a
// symlink) of at most max bytes. A scanned repository controls these files:
// a `.gitignore -> /dev/urandom` symlink must not hang a CI job, and a
// symlink must not pull in data from outside the tree.
func ReadRegular(path string, max int64) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: %w", path, ErrNotRegular)
	}
	if st.Size() > max {
		return nil, fmt.Errorf("%s: %d bytes exceeds the %d-byte limit", path, st.Size(), max)
	}
	fh, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = fh.Close() }()
	// The file can grow between Lstat and Open; never read past max.
	b, err := io.ReadAll(io.LimitReader(fh, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s: exceeds the %d-byte limit", path, max)
	}
	return b, nil
}

// ReadHead reads at most the first n bytes of path, only if it is a
// regular file (never following a symlink). A shorter file is returned
// whole.
func ReadHead(path string, n int) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: %w", path, ErrNotRegular)
	}
	fh, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = fh.Close() }()
	b := make([]byte, n)
	k, err := io.ReadFull(fh, b)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, err
	}
	return b[:k], nil
}
