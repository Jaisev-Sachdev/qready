package lexical

import "bytes"

// Strip removes comments from src while keeping string literals, so that
// lexical patterns never fire on commented-out code. Comment bytes are
// replaced by spaces and newlines are preserved, so byte offsets (and
// therefore line/column numbers) are identical between src and the result.
//
// The second return value marks bytes that lie inside a string literal
// (content and closing delimiter; the opening delimiter is not marked). A
// pattern match that *starts* inside a string is ignored by the detector.
//
// Supported families: C-like (c, cpp, java, javascript, typescript) with
// "…", '…', JS template literals (including ${…} nesting), Java text
// blocks, C++ raw strings and C++14/C23 digit separators; and python with
// # comments and '…', "…", ”'…”', """…""" strings.
func Strip(src []byte, lang string) ([]byte, []bool) {
	s := &stripper{src: src, out: append([]byte(nil), src...), inStr: make([]bool, len(src))}
	switch lang {
	case "python":
		s.python()
	default:
		s.js = lang == "javascript" || lang == "typescript"
		s.java = lang == "java"
		s.cfam = lang == "c" || lang == "cpp"
		s.cpp = lang == "cpp"
		s.code(0, false)
	}
	return s.out, s.inStr
}

type stripper struct {
	src, out []byte
	inStr    []bool
	js       bool
	java     bool
	cfam     bool // C or C++
	cpp      bool // C++ only (raw strings)
}

// lineCommentEnd returns the index of the newline ending a // comment that
// starts at i. In C and C++ a backslash at the end of a line splices the
// next line into the comment (translation phase 2).
func (s *stripper) lineCommentEnd(i int) int {
	n := len(s.src)
	for {
		j := i
		for j < n && s.src[j] != '\n' {
			j++
		}
		if !s.cfam || j >= n {
			return j
		}
		k := j - 1
		if k >= 0 && s.src[k] == '\r' {
			k--
		}
		if k < 0 || s.src[k] != '\\' {
			return j
		}
		i = j + 1
	}
}

// rawStringPrefix reports whether the quote at i opens a C++ raw string:
// it follows R, LR, uR, UR or u8R, which itself follows a non-identifier
// character (PROG_HDR"…" is a macro followed by a plain string).
func (s *stripper) rawStringPrefix(i int) bool {
	for _, p := range []string{"u8R", "LR", "uR", "UR", "R"} {
		st := i - len(p)
		if st >= 0 && string(s.src[st:i]) == p && (st == 0 || !isAlnum(s.src[st-1])) {
			return true
		}
	}
	return false
}

// validRawDelim reports whether d can be a raw string delimiter: at most 16
// characters, none of them space, parentheses, backslash or control.
func validRawDelim(d []byte) bool {
	if len(d) > 16 {
		return false
	}
	for _, c := range d {
		if c <= ' ' || c == '(' || c == ')' || c == '\\' || c == '"' {
			return false
		}
	}
	return true
}

func (s *stripper) blank(a, b int) {
	if b > len(s.out) {
		b = len(s.out)
	}
	for k := a; k < b; k++ {
		if c := s.out[k]; c != '\n' && c != '\r' {
			s.out[k] = ' '
		}
	}
}

func (s *stripper) mark(a, b int) {
	if b > len(s.inStr) {
		b = len(s.inStr)
	}
	for k := a; k < b; k++ {
		s.inStr[k] = true
	}
}

// code scans code starting at i. With untilBrace it stops after the brace
// that closes a JS template ${…} expression and returns the next index.
func (s *stripper) code(i int, untilBrace bool) int {
	n := len(s.src)
	depth := 0
	for i < n {
		c := s.src[i]
		switch {
		case c == '/' && i+1 < n && s.src[i+1] == '/':
			j := s.lineCommentEnd(i)
			s.blank(i, j)
			i = j
		case c == '/' && i+1 < n && s.src[i+1] == '*':
			end := n
			if j := bytes.Index(s.src[i+2:], []byte("*/")); j >= 0 {
				end = i + 2 + j + 2
			}
			s.blank(i, end)
			i = end
		case c == '"' || c == '\'':
			i = s.quoted(i)
		case c == '`' && s.js:
			i = s.template(i)
		case untilBrace && c == '{':
			depth++
			i++
		case untilBrace && c == '}':
			if depth == 0 {
				return i + 1
			}
			depth--
			i++
		default:
			i++
		}
	}
	return n
}

func isAlnum(c byte) bool {
	return c == '_' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// digitSeparator reports whether the quote at i is a C++14/C23 digit
// separator such as 1'000'000 or 0xFF'FF.
func (s *stripper) digitSeparator(i int) bool {
	if i == 0 || i+1 >= len(s.src) || !isAlnum(s.src[i-1]) || !isAlnum(s.src[i+1]) {
		return false
	}
	j := i - 1
	for j > 0 && (isAlnum(s.src[j-1]) || s.src[j-1] == '\'') {
		j--
	}
	return s.src[j] >= '0' && s.src[j] <= '9'
}

// quoted scans a '…' or "…" literal starting at i (the opening quote) and
// returns the index after it. Unterminated literals stop at end of line.
func (s *stripper) quoted(i int) int {
	n := len(s.src)
	q := s.src[i]
	if q == '\'' && s.cfam && s.digitSeparator(i) {
		return i + 1
	}
	if q == '"' && s.java && bytes.HasPrefix(s.src[i:], []byte(`"""`)) {
		end := n
		for j := i + 3; j < n; j++ {
			if s.src[j] == '\\' {
				j++
				continue
			}
			if bytes.HasPrefix(s.src[j:], []byte(`"""`)) {
				end = j + 3
				break
			}
		}
		s.mark(i+3, end)
		return end
	}
	if q == '"' && s.cpp && s.rawStringPrefix(i) {
		// C++ raw string R"delim( … )delim"
		// The delimiter is at most 16 bytes: look no further for '(' so
		// a file of R"" tokens stays linear.
		open := bytes.IndexByte(s.src[i+1:min(n, i+18)], '(')
		if open >= 0 && validRawDelim(s.src[i+1:i+1+open]) {
			delim := s.src[i+1 : i+1+open]
			closing := append(append([]byte(")"), delim...), '"')
			start := i + 1 + open + 1
			end := n
			if k := bytes.Index(s.src[start:], closing); k >= 0 {
				end = start + k + len(closing)
			}
			s.mark(i+1, end)
			return end
		}
	}
	j := i + 1
	for j < n {
		c := s.src[j]
		if c == '\\' {
			j += 2
			continue
		}
		if c == q {
			s.mark(i+1, j+1)
			return j + 1
		}
		if c == '\n' {
			break
		}
		j++
	}
	if j > n {
		j = n
	}
	s.mark(i+1, j)
	return j
}

// template scans a JS template literal starting at the backtick at i.
func (s *stripper) template(i int) int {
	n := len(s.src)
	j := i + 1
	for j < n {
		switch {
		case s.src[j] == '\\':
			s.mark(j, j+2)
			j += 2
		case s.src[j] == '`':
			s.mark(j, j+1)
			return j + 1
		case s.src[j] == '$' && j+1 < n && s.src[j+1] == '{':
			j = s.code(j+2, true)
		default:
			s.mark(j, j+1)
			j++
		}
	}
	return n
}

func (s *stripper) python() {
	n := len(s.src)
	i := 0
	for i < n {
		c := s.src[i]
		switch c {
		case '#':
			j := i
			for j < n && s.src[j] != '\n' {
				j++
			}
			s.blank(i, j)
			i = j
		case '"', '\'':
			if i+2 < n && s.src[i+1] == c && s.src[i+2] == c {
				end := n
				for j := i + 3; j < n; j++ {
					if s.src[j] == '\\' {
						j++
						continue
					}
					if j+2 < n && s.src[j] == c && s.src[j+1] == c && s.src[j+2] == c {
						end = j + 3
						break
					}
				}
				s.mark(i+3, end)
				i = end
			} else {
				i = s.quoted(i)
			}
		default:
			i++
		}
	}
}
