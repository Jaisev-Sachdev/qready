package lineindex

import (
	"bytes"
	"testing"
)

// naive is the definition the index must agree with.
func naiveLineCol(src []byte, off int) (int, int) {
	if off > len(src) {
		off = len(src)
	}
	return 1 + bytes.Count(src[:off], []byte{'\n'}), off - bytes.LastIndexByte(src[:off], '\n')
}

func TestIndex(t *testing.T) {
	for _, src := range []string{"", "a", "a\n", "\n\n", "ab\ncd\n\nef", "x\r\ny\r\n"} {
		ix := New([]byte(src))
		for off := 0; off <= len(src)+1; off++ {
			l, c := ix.LineCol(off)
			wl, wc := naiveLineCol([]byte(src), off)
			if l != wl || c != wc {
				t.Errorf("%q LineCol(%d) = %d:%d, want %d:%d", src, off, l, c, wl, wc)
			}
		}
		lines := bytes.Split([]byte(src), []byte{'\n'})
		for n := 1; n <= len(lines); n++ {
			if got := ix.Line(n); !bytes.Equal(got, lines[n-1]) {
				t.Errorf("%q Line(%d) = %q, want %q", src, n, got, lines[n-1])
			}
		}
		if ix.Line(0) != nil || ix.Line(len(lines)+1) != nil {
			t.Errorf("%q: out-of-range lines must be nil", src)
		}
	}
}

func FuzzIndex(f *testing.F) {
	f.Add([]byte("a\nb\n"), 2)
	f.Fuzz(func(t *testing.T, src []byte, off int) {
		if off < 0 {
			off = -off
		}
		l, c := New(src).LineCol(off)
		wl, wc := naiveLineCol(src, off)
		if l != wl || c != wc {
			t.Fatalf("LineCol(%d) = %d:%d, want %d:%d", off, l, c, wl, wc)
		}
	})
}
