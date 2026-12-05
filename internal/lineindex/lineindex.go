// Package lineindex maps between byte offsets and 1-based line numbers in
// one source file. Detectors look up a line per finding; scanning from the
// start of the file each time is quadratic on a crafted file with tens of
// thousands of matches, so the line starts are computed once.
package lineindex

import (
	"bytes"
	"sort"
)

// Index holds the byte offset at which each line of src starts.
type Index struct {
	src    []byte
	starts []int
}

// New indexes src. It costs one pass over src.
func New(src []byte) *Index {
	starts := make([]int, 1, 1+bytes.Count(src, []byte{'\n'}))
	for i, c := range src {
		if c == '\n' {
			starts = append(starts, i+1)
		}
	}
	return &Index{src: src, starts: starts}
}

// Line returns 1-based line n without its trailing newline, or nil when n is
// out of range.
func (ix *Index) Line(n int) []byte {
	if n <= 0 || n > len(ix.starts) {
		return nil
	}
	start := ix.starts[n-1]
	end := len(ix.src)
	if n < len(ix.starts) {
		end = ix.starts[n] - 1
	}
	if start > end {
		return nil // the empty "line" after a final newline
	}
	return ix.src[start:end]
}

// LineCol converts a byte offset to a 1-based line and column. Offsets past
// the end clamp to the end.
func (ix *Index) LineCol(off int) (line, col int) {
	if off > len(ix.src) {
		off = len(ix.src)
	}
	if off < 0 {
		off = 0
	}
	// The last line start <= off.
	i := sort.Search(len(ix.starts), func(i int) bool { return ix.starts[i] > off }) - 1
	return i + 1, off - ix.starts[i] + 1
}
