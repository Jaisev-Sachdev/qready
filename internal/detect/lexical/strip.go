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
		s.code(0, false)
	}
	return s.out, s.inStr
}

type stripper struct {
	src, out []byte
	inStr    []bool
	js       bool
	java     bool
	cfam     bool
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
			j := i
			for j < n && s.src[j] != '\n' {
				j++
			}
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
	if q == '"' && s.cfam && i > 0 && s.src[i-1] == 'R' {
		// C++ raw string R"delim( … )delim"
		open := bytes.IndexByte(s.src[i+1:], '(')
		if open >= 0 && open <= 16 && bytes.IndexByte(s.src[i+1:i+1+open], '\n') < 0 {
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
		switch {
		case c == '#':
			j := i
			for j < n && s.src[j] != '\n' {
				j++
			}
			s.blank(i, j)
			i = j
		case c == '"' || c == '\'':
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
