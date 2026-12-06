package algid

import (
	"bytes"
	"go/scanner"
	"go/token"
)

// stripGo blanks Go comments and marks the bytes inside string and rune
// literals (content and closing delimiter, as lexical.Strip does), using
// go/scanner so raw strings holding "//" are not mistaken for comments.
func stripGo(src []byte) ([]byte, []bool) {
	out := append([]byte(nil), src...)
	inStr := make([]bool, len(src))
	fset := token.NewFileSet()
	file := fset.AddFile("", fset.Base(), len(src))
	var s scanner.Scanner
	s.Init(file, src, func(token.Position, string) {}, scanner.ScanComments)
	for {
		pos, tok, lit := s.Scan()
		if tok == token.EOF {
			break
		}
		off := file.Offset(pos)
		switch tok {
		case token.COMMENT:
			blank(out, off, commentEnd(src, off))
		case token.STRING, token.CHAR:
			// The scanner drops carriage returns from raw strings, so a raw
			// string's length is found in the source: it ends at the next
			// backtick.
			end := off + len(lit)
			if len(lit) > 0 && lit[0] == '`' {
				end = len(src)
				if i := bytes.IndexByte(src[off+1:], '`'); i >= 0 {
					end = off + 1 + i + 1
				}
			}
			for i := off + 1; i < end && i < len(src); i++ {
				inStr[i] = true
			}
		}
	}
	return out, inStr
}

func commentEnd(src []byte, off int) int {
	if off+1 < len(src) && src[off+1] == '*' {
		if i := bytes.Index(src[off+2:], []byte("*/")); i >= 0 {
			return off + 2 + i + 2
		}
		return len(src)
	}
	if i := bytes.IndexByte(src[off:], '\n'); i >= 0 {
		return off + i
	}
	return len(src)
}

// blank replaces out[a:b] with spaces, keeping newlines so offsets and line
// numbers stay the same.
func blank(out []byte, a, b int) {
	for i := a; i < b && i < len(out); i++ {
		if out[i] != '\n' && out[i] != '\r' {
			out[i] = ' '
		}
	}
}

// stripXML blanks XML comments. A comment left open runs to the end.
func stripXML(src []byte) []byte {
	out := append([]byte(nil), src...)
	for off := 0; ; {
		i := bytes.Index(out[off:], []byte("<!--"))
		if i < 0 {
			return out
		}
		a := off + i
		end := len(out)
		if j := bytes.Index(out[a+4:], []byte("-->")); j >= 0 {
			end = a + 4 + j + 3
		}
		blank(out, a, end)
		off = end
	}
}
