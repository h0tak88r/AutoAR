package codegraph

import (
	"strings"
	"unicode/utf8"
)

// Kinds of token. A character that is not listed is its own kind.
const (
	tokWord   = 'a'
	tokNumber = '0'
	tokQuote  = '"' // one end of a literal, whatever quotes it has
	tokMember = '.' // also ?. &. and, where it reads a member, ->
	tokScope  = 's' // ::
	tokResult = 'r' // -> in front of the type of a result
	tokFat    = 'f' // =>
	tokOther  = 'o' // operators that are no assignment: == && += << and so on
)

// token is a piece of masked source.
type token struct {
	start, end int32
	up         int32 // the bracket it is in, -1 for none
	match      int32 // of a bracket: its other end, -1 when it has none
	kind       byte
	first      bool // starts a line outside of a string
}

type lexer struct {
	lang     string
	src      string
	t        []token
	open     int32 // innermost bracket
	branches []int32
	stop     func() bool
	stopped  bool
	includes []Span // C: the lines of #include
}

// lex splits masked source into tokens and pairs its brackets. Of the branches of an
// #if in C each one starts with the brackets that were open before it.
func lex(lang, src string, stop func() bool) *lexer {
	x := &lexer{lang: lang, src: src, open: -1, stop: stop, t: make([]token, 0, len(src)/5+16)}
	x.read()
	return x
}

func isWordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c >= utf8.RuneSelf
}

func (x *lexer) at(i int) byte {
	if i < len(x.src) {
		return x.src[i]
	}
	return 0
}

func (x *lexer) add(kind byte, start, end int, first bool) {
	n := int32(len(x.t))
	k := token{start: int32(start), end: int32(end), kind: kind, up: x.open, match: -1, first: first}
	switch kind {
	case '(', '[', '{':
		x.open = n
	case ')', ']', '}':
		o := x.open
		for o >= 0 && x.t[o].kind != opening(kind) && (kind == '}' || x.t[o].kind != '{') {
			o = x.t[o].up
		}
		if o >= 0 && x.t[o].kind == opening(kind) {
			k.match, k.up = o, x.t[o].up
			x.t[o].match = n
			x.open = x.t[o].up
		} else { // what stood open up to here is never closed
			x.open, k.up = o, o
		}
	}
	x.t = append(x.t, k)
}

func opening(kind byte) byte {
	switch kind {
	case ')':
		return '('
	case ']':
		return '['
	}
	return '{'
}

func (x *lexer) read() {
	src := x.src
	js := x.lang == "javascript" || x.lang == "typescript"
	c := x.lang == "c" || x.lang == "cpp"
	first, textEnd := true, 0
	for i := 0; i < len(src); {
		if len(x.t)&4095 == 4095 && x.stop() {
			x.stopped = true
			return
		}
		b := src[i]
		if b == '\n' {
			first = true
			i++
			continue
		}
		if b <= ' ' {
			i++
			continue
		}
		start, kind := i, b
		next := x.at(i + 1)
		lineStart := first && start >= textEnd
		first = false
		switch {
		case c && b == '#' && lineStart:
			i = x.directive(i)
			first = true
			continue
		case b >= '0' && b <= '9':
			kind = tokNumber
			for i < len(src) && (isWordByte(src[i]) || src[i] == '.' && x.at(i+1) >= '0' && x.at(i+1) <= '9' || c && src[i] == '\'' && isWordByte(x.at(i+1))) {
				i++
			}
		case isWordByte(b), b == '$' && (js || x.lang == "php" || x.lang == "ruby"), b == '\\' && x.lang == "php" && isWordByte(next),
			b == '#' && js && isWordByte(next), b == '@' && x.lang == "ruby" && (isWordByte(next) || next == '@'):
			kind = tokWord
			for i++; i < len(src) && (isWordByte(src[i]) || src[i] == '$' && js || src[i] == '\\' && x.lang == "php" || src[i] == '@' && i == start+1 && b == '@'); {
				i++
			}
			if x.lang == "ruby" && (x.at(i) == '?' || x.at(i) == '!') && x.at(i+1) != '=' {
				i++
			}
		case b == '"' || b == '\'' || b == '`':
			if x.lang == "rust" && b == '\'' && isWordByte(next) { // a lifetime
				for i++; i < len(src) && isWordByte(src[i]); {
					i++
				}
				continue
			}
			kind = tokQuote
			i++
			if next == b && x.at(i+1) == b && x.lang != "go" {
				i += 2
			}
			if x.lang == "python" && start >= textEnd {
				if n := strings.Index(src[i:], src[start:i]); n >= 0 {
					textEnd = i + n + 1
				}
			}
		default:
			kind, i = x.operator(b, next, i)
		}
		if kind != 0 {
			x.add(kind, start, i, lineStart)
		}
	}
}

// operator returns the kind of the operator at i and its end. Those that matter to no
// reader come as tokOther.
func (x *lexer) operator(b, next byte, i int) (byte, int) {
	third := x.at(i + 2)
	switch b {
	case ':':
		if next == ':' {
			return tokScope, i + 2
		}
		if next == '=' {
			return tokOther, i + 2
		}
	case '-':
		if next == '>' {
			switch x.lang {
			case "c", "cpp", "php":
				return tokMember, i + 2
			}
			return tokResult, i + 2
		}
	case '?':
		switch {
		case next == '>' && x.lang == "php":
			return ';', i + 2
		case next == '.' && (third < '0' || third > '9'):
			return tokMember, i + 2
		case next == '-' && third == '>' && x.lang == "php":
			return tokMember, i + 3
		case next == '?' && third == '=':
			return tokOther, i + 3
		case next == '?':
			return tokOther, i + 2
		}
	case '<':
		if next == '?' && x.lang == "php" {
			i += 2
			if strings.HasPrefix(x.src[i:], "php") {
				i += 3
			}
			return ';', i
		}
		if next == '%' && x.lang == "ruby" {
			return ';', i + 2
		}
		if next == '=' || next == '<' && x.lang != "cpp" {
			return tokOther, i + 2
		}
	case '%':
		if next == '>' && x.lang == "ruby" {
			return ';', i + 2
		}
	case '&':
		if next == '.' && x.lang == "ruby" {
			return tokMember, i + 2
		}
	case '=':
		if next == '>' {
			return tokFat, i + 2
		}
		if next == '=' {
			if third == '=' {
				return tokOther, i + 3
			}
			return tokOther, i + 2
		}
		if next == '~' {
			return tokOther, i + 2
		}
		return b, i + 1
	case '.':
		if next == '.' {
			for x.at(i) == '.' {
				i++
			}
			return tokOther, i
		}
	}
	if strings.IndexByte("+-*/%&|^!<>", b) >= 0 && next == '=' {
		return tokOther, i + 2
	}
	if (b == '&' || b == '|') && next == b {
		if third == '=' {
			return tokOther, i + 3
		}
		return tokOther, i + 2
	}
	if strings.IndexByte("+-/|^%\\", b) >= 0 {
		return tokOther, i + 1
	}
	return b, i + 1
}

// directive reads a line of the preprocessor and returns where the next one starts. What
// a macro stands for is no code of the place it is defined at.
func (x *lexer) directive(i int) int {
	start := i
	for i < len(x.src) && x.src[i] != '\n' {
		if x.src[i] == '\\' && x.at(i+1) == '\n' {
			i++
		} else if x.src[i] == '\\' && x.at(i+1) == '\r' && x.at(i+2) == '\n' {
			i += 2
		}
		i++
	}
	word := strings.TrimLeft(x.src[start+1:i], " \t")
	switch {
	case strings.HasPrefix(word, "if"):
		x.branches = append(x.branches, x.open)
	case strings.HasPrefix(word, "el") && len(x.branches) > 0:
		x.open = x.branches[len(x.branches)-1]
	case strings.HasPrefix(word, "endif") && len(x.branches) > 0:
		x.branches = x.branches[:len(x.branches)-1]
	case strings.HasPrefix(word, "include"):
		x.includes = append(x.includes, Span{start, i})
	}
	return min(i+1, len(x.src))
}
