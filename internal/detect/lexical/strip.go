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
		if s.cfam {
			s.deadBranches()
		}
	}
	return s.out, s.inStr
}

// deadBranches blanks the lines of C/C++ preprocessor groups that can never
// be compiled: `#if 0 … #endif`, the `#else` of `#if 1`, and the same for
// `#elif 0` / `#elif 1`. Conditions other than a literal 0 or 1 count as
// live, so both branches stay scanned. It runs on the comment-stripped
// output (so `#if 0 /* off */` is seen) and skips '#' inside strings.
func (s *stripper) deadBranches() {
	type frame struct {
		dead  bool // the current branch is never compiled
		taken bool // an earlier branch was a literal 1
		known bool // every branch so far had a literal 0/1 condition
	}
	var stack []frame
	deadFrames := 0 // frames whose current branch is dead
	push := func(f frame) {
		stack = append(stack, f)
		if f.dead {
			deadFrames++
		}
	}
	// top updates the innermost frame and keeps deadFrames in step.
	top := func(update func(f *frame)) {
		if len(stack) == 0 {
			return
		}
		f := &stack[len(stack)-1]
		was := f.dead
		update(f)
		switch {
		case was && !f.dead:
			deadFrames--
		case !was && f.dead:
			deadFrames++
		}
	}
	n := len(s.out)
	for ls := 0; ls < n; {
		le := ls
		for le < n && s.out[le] != '\n' {
			le++
		}
		name, cond := directive(s.out[ls:le])
		if name != "" {
			if p := ls + bytes.IndexByte(s.out[ls:le], '#'); s.inStr[p] {
				name = ""
			}
		}
		switch name {
		case "if":
			switch cond {
			case "0":
				push(frame{dead: true, known: true})
			case "1":
				push(frame{taken: true, known: true})
			default:
				push(frame{})
			}
		case "ifdef", "ifndef":
			push(frame{})
		case "elif", "elifdef", "elifndef":
			top(func(f *frame) {
				switch {
				case f.taken:
					f.dead = true
				case f.known && name == "elif" && cond == "0":
					f.dead = true
				case f.known && name == "elif" && cond == "1":
					f.dead, f.taken = false, true
				default:
					f.dead, f.known = false, false
				}
			})
		case "else":
			top(func(f *frame) {
				f.dead = f.taken
				f.taken = f.taken || f.known
			})
		case "endif":
			if len(stack) > 0 {
				if stack[len(stack)-1].dead {
					deadFrames--
				}
				stack = stack[:len(stack)-1]
			}
		}
		if deadFrames > 0 {
			s.blank(ls, le)
			// A blanked string is no string: callers that read string
			// values from the source through inStr must not see it.
			clear(s.inStr[ls:le])
		}
		ls = le + 1
	}
}

// directive parses a preprocessor line ("  #  if 0 ") into its name and
// condition, or "" when the line is not a directive.
func directive(line []byte) (name, cond string) {
	t := bytes.TrimLeft(line, " \t")
	if len(t) == 0 || t[0] != '#' {
		return "", ""
	}
	t = bytes.TrimLeft(t[1:], " \t")
	k := 0
	for k < len(t) && isAlnum(t[k]) {
		k++
	}
	return string(t[:k]), string(bytes.TrimSpace(t[k:]))
}

type stripper struct {
	src, out []byte
	inStr    []bool
	js       bool
	java     bool
	cfam     bool // C or C++
	cpp      bool // C++ only (raw strings)

	// regexFloor: a JS '/' before this index is not tried as the start of
	// a regex literal, because a failed search already scanned past it.
	// Each byte is then searched at most once, whatever the input.
	regexFloor int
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
		case c == '/' && s.js && i >= s.regexFloor && s.regexAllowed(i):
			if end, ok := s.regex(i); ok {
				i = end
			} else {
				i++
			}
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

// Keywords after which a JS '/' starts a regular expression, not a division.
var regexKeywords = map[string]bool{
	"return": true, "typeof": true, "instanceof": true, "in": true, "of": true, "new": true,
	"delete": true, "void": true, "throw": true, "case": true, "do": true, "else": true,
	"yield": true, "await": true,
}

// regexAllowed reports whether a JS '/' at i (not // or /*) can start a
// regular expression literal, from the token before it: after an operator,
// an opening bracket, a comma, a keyword such as return, or at the start of
// the file it is a regex; after an identifier, a number, a closing bracket
// or a string it is a division.
func (s *stripper) regexAllowed(i int) bool {
	j := i - 1
	for j >= 0 && (s.out[j] == ' ' || s.out[j] == '\t' || s.out[j] == '\n' || s.out[j] == '\r') {
		j--
	}
	if j < 0 {
		return true
	}
	c := s.out[j]
	switch {
	case c == ')' || c == ']' || c == '"' || c == '\'' || c == '`':
		return false
	case isAlnum(c) || c == '$' || c >= 0x80:
		// a keyword (return /re/) or an operand (a / b); keywords are short
		k := j
		for k >= 0 && j-k < 12 && (isAlnum(s.out[k]) || s.out[k] == '$') {
			k--
		}
		if k >= 0 && (isAlnum(s.out[k]) || s.out[k] == '$' || s.out[k] == '.') {
			return false // longer identifier, or a property such as x.return
		}
		return regexKeywords[string(s.out[k+1:j+1])]
	}
	return true
}

// maxRegexLen bounds the search for a regex literal's closing '/'. A failed
// search sets regexFloor where it stopped, so the bound also limits how much
// of a long minified line one misread division can exclude from regex
// detection.
const maxRegexLen = 1024

// regex scans a JS regular expression literal starting at the '/' at i and
// returns the index after its flags. ok is false when no closing '/' is
// found on the same line (within maxRegexLen bytes), in which case the '/'
// is a division after all, and no '/' before the point where the search
// stopped starts another one (regexFloor).
func (s *stripper) regex(i int) (end int, ok bool) {
	n := min(len(s.src), i+1+maxRegexLen)
	fail := func(at int) (int, bool) {
		s.regexFloor = at
		return i, false
	}
	inClass := false
	for j := i + 1; j < n; j++ {
		switch s.src[j] {
		case '\n', '\r':
			return fail(j)
		case '\\':
			j++
			if j < n && (s.src[j] == '\n' || s.src[j] == '\r') {
				return fail(j)
			}
		case '[':
			inClass = true
		case ']':
			inClass = false
		case '/':
			if inClass {
				continue
			}
			end = j + 1
			for end < len(s.src) && isAlnum(s.src[end]) {
				end++
			}
			s.mark(i+1, end)
			return end, true
		}
	}
	return fail(n)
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
