package sourceintel

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	maxMaskDepth  = 20 // code in a literal in code in a literal: further in it is text
	maxHeredocs   = 20 // that start on one line
	maxHeredocTag = 64
	maxRawHashes  = 255 // the limit of Rust
)

// Mask returns src with everything that is no code replaced by spaces: comments always,
// and with text set also what is inside string, character, heredoc and regular
// expression literals. Line breaks stay, and so does every offset:
// len(Mask(lang, src, x)) == len(src). Code that is put into a string (${x}, #{x}, {x}
// of an f-string or of a Rust format string, {x} of an interpolated C# string, $x in
// PHP) stays visible, without the braces around it. A language it does not know comes
// back as it is.
//
// It reads tokens and no grammar. Where only a grammar could tell a regular expression
// from a division, it takes the more likely one. A template of Ruby is known by its
// tags, see rubyPage. The result is made to be read once: masked again, code that was in
// a string is taken for its text.
func Mask(lang, src string, text bool) string {
	m := masker{lang: lang, src: src, text: text, first: true}
	switch lang {
	case "go", "python", "javascript", "typescript", "java", "c", "cpp", "rust", "csharp":
	case "php":
		m.page, m.tagOpen, m.tagClose = true, "<?", "?>"
	case "ruby":
		if rubyPage(src) {
			m.page, m.tagOpen, m.tagClose = true, "<%", "%>"
		}
	default:
		return src
	}
	m.js = lang == "javascript" || lang == "typescript"
	m.out = []byte(src)
	for m.i < len(src) {
		switch {
		case m.page:
			m.readPage()
		case m.inside:
			m.readText()
		default:
			m.readCode()
		}
	}
	return string(m.out)
}

// reRubyCode is what stands in a program before the first tag that a string in it has.
var reRubyCode = regexp.MustCompile(`(?m)<<|=|\w\(|^\s*(?:#|(?:require|class|module|def|include|end)\b)|["'\x60(/]$`)

// rubyPage reports whether src is a template: it starts with a tag, or has one after
// text that is no code, as a mail has.
func rubyPage(src string) bool {
	start := strings.TrimLeft(src, " \t\r\n")
	if strings.HasPrefix(start, "<") {
		return !strings.HasPrefix(start, "<<")
	}
	n := strings.Index(start[:min(len(start), 2000)], "<%")
	return n >= 0 && !reRubyCode.MatchString(start[:n])
}

// masker walks one file. It is in the page around the code, in a literal, or in code.
type masker struct {
	lang, src string
	js, text  bool
	out       []byte
	i         int

	page              bool
	tagOpen, tagClose string

	inside bool // in lit
	lit    maskLiteral

	outer   []maskFrame // the literals around the code that is read
	depth   int         // brackets that are open in it
	first   bool        // nothing but space stands before on the line
	prev    maskToken
	wordEnd int            // of the last word
	word    string         // the last word
	pending []maskLiteral  // heredocs that start on the next line
	tags    map[string]int // what can end a heredoc -> its last place
}

// maskFrame is a literal that code interrupts, with the depth of the code around it.
type maskFrame struct {
	lit   maskLiteral
	depth int
}

type maskLiteral struct {
	end     string
	code    string // what opens code in it, see readInsert
	braces  int    // of that code, when it opens with {
	nest    byte   // opens a pair in it, as in %q(a (b) c)
	level   int    // pairs that are open
	lines   bool   // goes on after the end of a line
	escapes bool   // by a backslash
	doubled bool   // the end twice is text, as in @"a ""b"" c"
	raw     bool   // C# """: a longer run of quotes ends it too
	heredoc bool   // its end is the first word of a line
	regex   bool   // of JavaScript, where [/] does not end it
	class   bool   // in such a [
	format  bool   // it is the format behind a value: its end is the one of the code
}

const (
	insertPHP  = "$"
	insertRust = "{name}"
)

// maskToken is what stands before a token, as far as a / or a % asks for it.
type maskToken int

const (
	afterOperator maskToken = iota // or at the start: a literal can follow
	afterOperand
	afterWord
	afterBrace // a }, of a block or of an object
)

// beforeLiteral are the words that a value follows.
var beforeLiteral = map[string]bool{
	"return": true, "typeof": true, "case": true, "in": true, "of": true, "delete": true, "void": true, "throw": true, "new": true,
	"do": true, "else": true, "instanceof": true, "await": true, "yield": true, "when": true, "if": true, "elsif": true, "unless": true,
	"while": true, "until": true, "and": true, "or": true, "not": true, "then": true,
}

func (m *masker) at(i int) byte {
	if i < len(m.src) {
		return m.src[i]
	}
	return 0
}

func (m *masker) starts(s string) bool { return strings.HasPrefix(m.src[m.i:], s) }

// hide puts spaces over the bytes up to to and goes on there.
func (m *masker) hide(to int) {
	to = min(to, len(m.src))
	for ; m.i < to; m.i++ {
		if c := m.src[m.i]; c != '\n' && c != '\r' {
			m.out[m.i] = ' '
		}
	}
}

// hideText does so for the text of a literal.
func (m *masker) hideText(to int) {
	if m.text {
		m.hide(to)
	}
	m.i = min(to, len(m.src))
}

func (m *masker) isWord(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c >= utf8.RuneSelf || m.js && c == '$'
}

func (m *masker) wordFrom(i int) int {
	for i < len(m.src) && m.isWord(m.src[i]) {
		i++
	}
	return i
}

func isBlank(c byte) bool { return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == 0 }

func (m *masker) readPage() {
	n := strings.Index(m.src[m.i:], m.tagOpen)
	if n < 0 {
		m.hide(len(m.src))
		return
	}
	m.hide(m.i + n)
	if m.starts("<?xml") || m.starts("<%#") || m.starts("<%%") {
		m.hide(m.i + len(m.tagOpen))
		return
	}
	m.i += len(m.tagOpen)
	m.page, m.prev = false, afterOperator
}

func (m *masker) readCode() {
	i, c := m.i, m.src[m.i]
	switch c {
	case '\n':
		m.i++
		m.first = true
		// A literal of one line ends with it, whatever is open in it.
		for n := len(m.outer) - 1; n >= 0 && !m.outer[n].lit.lines; n-- {
			m.depth, m.outer = m.outer[n].depth, m.outer[:n]
		}
		if m.lang == "ruby" {
			m.prev = afterOperator
		}
		if len(m.pending) > 0 {
			m.lit, m.inside, m.pending = m.pending[0], true, m.pending[1:]
		}
		return
	case ' ', '\t', '\r':
		m.i++
		return
	}
	if end := m.commentEnd(); end > 0 {
		m.hide(end)
		return
	}
	m.first = false
	if m.tagClose != "" && m.starts(m.tagClose) {
		m.i += len(m.tagClose)
		m.page, m.outer, m.pending, m.depth = true, nil, nil, 0
		return
	}
	if m.isWord(c) {
		m.readWord()
		return
	}
	if m.openLiteral() {
		return
	}
	m.i++
	m.prev = afterOperator
	in := len(m.outer) - 1
	switch c {
	case '(', '[', '{':
		m.depth++
	case ')', ']':
		m.depth, m.prev = max(m.depth-1, 0), afterOperand
	case '}':
		m.prev = afterBrace
		if m.depth > 0 || in < 0 {
			m.depth = max(m.depth-1, 0)
			return
		}
		m.i = i
		for range max(m.outer[in].lit.braces, 1) {
			if m.at(m.i) == '}' {
				m.hideText(m.i + 1)
			}
		}
		m.resume()
	case ':', '!':
		if in < 0 || m.depth > 0 || m.outer[in].lit.braces == 0 || c == '!' && (m.lang != "python" || m.at(m.i) == '=') {
			return
		}
		around := m.outer[in].lit
		l := maskLiteral{end: strings.Repeat("}", around.braces), lines: around.lines, format: true}
		if m.lang == "python" { // {a:{width}}
			l.code, l.braces = "{", 1
		}
		m.i = i
		m.hideText(i + 1)
		m.open(0, l)
	case '+', '-': // i++ is a value
		if i > 0 && m.src[i-1] == c {
			m.prev = afterOperand
		}
	case '<', '>': // no regular expression follows but in =>: </b> is a tag
		if m.js && (c == '<' || i == 0 || m.src[i-1] != '=') {
			m.prev = afterOperand
		}
	}
}

// resume goes back into the literal around the code.
func (m *masker) resume() {
	n := len(m.outer) - 1
	m.lit, m.depth, m.outer, m.inside = m.outer[n].lit, m.outer[n].depth, m.outer[:n], true
}

// commentEnd returns the end of the comment that starts here, 0 when none does.
func (m *masker) commentEnd() int {
	hash := m.lang == "python" || m.lang == "ruby"
	switch c := m.src[m.i]; {
	case c == '#' && (hash || m.lang == "php" && m.at(m.i+1) != '[' || m.lang == "csharp" && m.first || m.js && m.i == 0 && m.starts("#!")),
		c == '/' && !hash && m.starts("//"):
		return m.lineEnd()
	case c == '/' && !hash && m.starts("/*"):
		return m.blockEnd()
	case c == '@' && m.lang == "csharp" && m.starts("@*"): // in a Razor page
		if n := strings.Index(m.src[m.i:], "*@"); n >= 0 {
			return m.i + n + 2
		}
		return len(m.src)
	case c == '=' && m.lang == "ruby" && (m.i == 0 || m.src[m.i-1] == '\n') && m.starts("=begin") && isBlank(m.at(m.i+6)):
		n := strings.Index(m.src[m.i:], "\n=end")
		if n < 0 {
			return len(m.src)
		}
		return m.lineEndFrom(m.i + n + 1)
	}
	return 0
}

func (m *masker) lineEndFrom(i int) int {
	if n := strings.IndexByte(m.src[i:], '\n'); n >= 0 {
		return i + n
	}
	return len(m.src)
}

// lineEnd returns the end of a comment of one line.
func (m *masker) lineEnd() int {
	end := m.lineEndFrom(m.i)
	if m.lang == "c" || m.lang == "cpp" {
		for end < len(m.src) && strings.HasSuffix(strings.TrimSuffix(m.src[m.i:end], "\r"), `\`) {
			end = m.lineEndFrom(end + 1)
		}
	}
	if m.tagClose != "" {
		if n := strings.Index(m.src[m.i:end], m.tagClose); n >= 0 {
			end = m.i + n
		}
	}
	return end
}

// blockEnd returns the end of a comment that starts with /*. Those of Rust nest.
func (m *masker) blockEnd() int {
	open := 1
	for i := m.i + 2; i+1 < len(m.src); i++ {
		switch {
		case m.src[i] == '*' && m.src[i+1] == '/':
			i++
			if open--; open == 0 {
				return i + 1
			}
		case m.lang == "rust" && m.src[i] == '/' && m.src[i+1] == '*':
			i++
			open++
		}
	}
	return len(m.src)
}

func (m *masker) readWord() {
	start := m.i
	end := m.wordFrom(start)
	c := m.lang == "c" || m.lang == "cpp"
	if c && m.src[start] <= '9' { // 1'000
		for m.at(end) == '\'' && m.isWord(m.at(end+1)) {
			end = m.wordFrom(end + 1)
		}
	}
	m.word, m.wordEnd, m.i, m.prev = m.src[start:end], end, end, afterWord
	switch {
	case beforeLiteral[m.word]:
		m.prev = afterOperator
	case c && m.at(end) == '"' && (m.word == "R" || m.word == "LR" || m.word == "uR" || m.word == "UR" || m.word == "u8R"):
		tag, _, ok := strings.Cut(m.src[end+1:min(end+18, len(m.src))], "(")
		if ok && !strings.ContainsAny(tag, " \t\r\n\\)\"") {
			m.open(len(tag)+2, maskLiteral{end: ")" + tag + `"`, lines: true})
		}
	case m.lang == "rust" && (m.word == "r" || m.word == "br" || m.word == "cr"):
		n := 0
		for m.at(end+n) == '#' && n <= maxRawHashes {
			n++
		}
		if m.at(end+n) == '"' && n <= maxRawHashes {
			m.open(n+1, maskLiteral{end: `"` + strings.Repeat("#", n), code: insertRust, lines: true})
		}
	case m.lang == "ruby" && m.word == "__END__" && (start == 0 || m.src[start-1] == '\n') && strings.TrimSpace(m.src[end:m.lineEndFrom(end)]) == "":
		m.i = start
		m.hide(len(m.src)) // the data behind the program
	}
}

func (m *masker) open(width int, l maskLiteral) {
	m.i += width
	m.lit, m.inside = l, true
}

// startsValue reports whether a / or a % here starts a literal and is no operator.
func (m *masker) startsValue() bool {
	next := m.at(m.i + 1)
	switch m.prev {
	case afterOperator:
		return true
	case afterBrace:
		return !isBlank(next) && next != '>' // <a b={c}/>
	case afterWord: // puts /a/ against a / b and a/b
		return m.lang == "ruby" && m.i > m.wordEnd && !isBlank(next) && next != '='
	}
	return false
}

// openLiteral enters the literal that starts here, or reports false.
func (m *masker) openLiteral() bool {
	next := m.at(m.i + 1)
	ruby, csharp := m.lang == "ruby", m.lang == "csharp"
	switch c := m.src[m.i]; {
	case c == '"' || c == '\'' || c == '`':
		return m.openQuote(c)
	case c == '/' && (m.js || ruby) && m.startsValue():
		l := maskLiteral{end: "/", escapes: true, regex: m.js}
		if ruby {
			l.code = "#{"
			i := m.i + 1
			for next := m.at(i); next == ' ' || next == '\t' || next == '\r'; next = m.at(i) {
				i++
			}
			l.lines = m.at(i) == '\n' // written over many lines
		}
		m.open(1, l)
	case csharp && (c == '$' || c == '@'):
		n := 1
		for m.at(m.i+n) == '$' || m.at(m.i+n) == '@' {
			n++
		}
		marks := m.src[m.i : m.i+n]
		m.i += n
		m.prev = afterOperator
		if m.at(m.i) == '"' {
			m.openCSharp(strings.Count(marks, "$"), strings.Contains(marks, "@"))
		}
	case ruby && c == '$' && next != 0 && strings.IndexByte("'\"`/", next) >= 0: // variables with these names
		m.i += 2
		m.prev = afterOperand
	case ruby && c == '%' && m.startsValue():
		return m.openPercent()
	case ruby && c == '?' && m.prev == afterOperator && !isBlank(next):
		_, width := utf8.DecodeRuneInString(m.src[m.i+1:])
		if next == '\\' {
			width = 2
		} else if m.isWord(next) && m.isWord(m.at(m.i+1+width)) {
			return false
		}
		m.i++
		m.hideText(m.i + width)
		m.prev = afterOperand
	case c == '<' && (ruby || m.lang == "php"):
		return m.openHeredoc()
	default:
		return false
	}
	return true
}

func (m *masker) openQuote(c byte) bool {
	quote := m.src[m.i : m.i+1]
	l := maskLiteral{end: quote, escapes: true}
	switch m.lang {
	case "go":
		l.lines, l.escapes = c == '`', c != '`'
	case "javascript", "typescript":
		if c == '`' {
			l.lines, l.code = true, "${"
		}
	case "php", "ruby":
		l.lines = true
		if c != '\'' {
			l.code = insertPHP
			if m.lang == "ruby" {
				l.code = "#{"
			}
		}
	case "python":
		if m.wordEnd == m.i && strings.ContainsAny(m.word, "fF") && strings.Trim(m.word, "fFrR") == "" {
			l.code, l.braces = "{", 1
		}
		if m.at(m.i+1) == c && m.at(m.i+2) == c {
			l.end, l.lines = m.src[m.i:m.i+3], true
		}
	case "java":
		if m.starts(`"""`) {
			l.end, l.lines = `"""`, true
		}
	case "rust", "csharp":
		if c == '\'' { // else a lifetime, or an apostrophe in a Razor page
			n := charWidth(m.src[m.i:])
			if n > 0 {
				m.i++
				m.hideText(m.i + n)
				m.i++
				m.prev = afterOperand
			}
			return n > 0
		}
		if m.lang == "csharp" && c == '"' {
			m.openCSharp(0, false)
			return true
		}
		l.lines, l.code = true, insertRust
	}
	if c == '`' && !(m.js || m.lang == "go" || m.lang == "php" || m.lang == "ruby") {
		return false
	}
	m.open(len(l.end), l)
	return true
}

// charWidth returns how many bytes a character literal at the start of s holds, 0 when
// there is none.
func charWidth(s string) int {
	if len(s) > 3 && s[1] == '\\' {
		if n := strings.IndexByte(s[3:min(len(s), 14)], '\''); n >= 0 { // \u{10FFFF}
			return n + 2
		}
		return 0
	}
	_, n := utf8.DecodeRuneInString(s[1:])
	if n > 0 && s[1] != '\'' && s[1] != '\n' && strings.HasPrefix(s[1+n:], "'") {
		return n
	}
	return 0
}

// openCSharp enters a string of C# at its first quote. dollars stand before it, or an @.
func (m *masker) openCSharp(dollars int, verbatim bool) {
	l := maskLiteral{end: `"`, escapes: !verbatim, doubled: verbatim, lines: verbatim}
	n := 1
	if !verbatim {
		for m.at(m.i+n) == '"' {
			n++
		}
		if n >= 3 {
			l = maskLiteral{end: m.src[m.i : m.i+n], raw: true, lines: true}
		} else {
			n = 1
		}
	}
	if dollars > 0 {
		l.code, l.braces = "{", dollars
	}
	m.open(n, l)
}

// openPercent enters %w[], %q(), %() and their like of Ruby.
func (m *masker) openPercent() bool {
	n, l := 2, maskLiteral{code: "#{", lines: true, escapes: true}
	open := m.at(m.i + 1)
	if open != 0 && strings.IndexByte("wWiIqQrxs", open) >= 0 {
		if open == 'w' || open == 'i' || open == 'q' || open == 's' {
			l.code = ""
		}
		n, open = 3, m.at(m.i+2)
		if isBlank(open) || m.isWord(open) {
			return false
		}
	} else if open == 0 || strings.IndexByte("([{<|", open) < 0 {
		return false
	}
	l.end = string(rune(open))
	if p := strings.IndexByte("([{<", open); p >= 0 {
		l.nest, l.end = open, ")]}>"[p:p+1]
	}
	m.open(n, l)
	return true
}

// openHeredoc notes the heredoc whose tag is here. Its text starts on the next line. One
// that nothing ends is none, so that a shift does not take the rest of the file.
func (m *masker) openHeredoc() bool {
	i, ruby := m.i+2, m.lang == "ruby"
	if !m.starts("<<") || !ruby && m.at(i) != '<' {
		return false
	}
	loose := true // written as nothing else is
	if ruby {
		if loose = m.at(i) == '~' || m.at(i) == '-'; loose {
			i++
		}
	} else {
		i++
		for m.at(i) == ' ' || m.at(i) == '\t' {
			i++
		}
	}
	quote := m.at(i)
	if quote == '"' || quote == '\'' || quote == '`' {
		i++
		loose = true
	} else {
		quote = 0
	}
	end := m.wordFrom(i)
	tag := m.src[i:end]
	if tag == "" || len(tag) > maxHeredocTag || tag[0] <= '9' || quote != 0 && m.at(end) != quote ||
		!loose && (tag[0] >= 'a' && tag[0] <= 'z' || !m.startsValue()) || len(m.pending) == maxHeredocs || m.lastTag(tag) <= m.i {
		return false
	}
	l := maskLiteral{end: tag, heredoc: true, lines: true}
	if quote != '\'' {
		l.escapes, l.code = true, insertPHP
		if ruby {
			l.code = "#{"
		}
	}
	m.pending = append(m.pending, l)
	m.i, m.prev = end, afterOperand
	if quote != 0 {
		m.i++
	}
	return true
}

// endTag returns the word that can end a heredoc on the line that starts at i, and its
// end. In Ruby it is alone there.
func (m *masker) endTag(i int) (string, int) {
	for m.at(i) == ' ' || m.at(i) == '\t' {
		i++
	}
	end := m.wordFrom(i)
	if m.lang == "ruby" && m.at(end) != '\n' && !strings.HasPrefix(m.src[end:], "\r\n") && end < len(m.src) {
		return "", end
	}
	return m.src[i:end], end
}

func (m *masker) lastTag(tag string) int {
	if m.tags == nil {
		m.tags = map[string]int{}
		for i := 0; i < len(m.src); i = m.lineEndFrom(i) + 1 {
			if tag, _ := m.endTag(i); tag != "" {
				m.tags[tag] = i
			}
		}
	}
	return m.tags[tag]
}

// readText reads on in a literal.
func (m *masker) readText() {
	i, c, l := m.i, m.src[m.i], &m.lit
	if l.heredoc && m.src[i-1] == '\n' {
		if tag, end := m.endTag(i); tag == l.end {
			m.i, m.inside, m.prev = end, false, afterOperand
			return
		}
	}
	switch {
	case c == '\n':
		if !l.lines {
			m.inside, m.prev = false, afterOperand
			return
		}
		m.i++
	case c == '\\' && l.escapes:
		n := 2
		switch next := m.at(i + 1); {
		case next == '{' && l.braces > 0:
			n = 1
		case next == '\r' && m.at(i+2) == '\n':
			n = 3
		}
		m.hideText(i + n)
	case l.regex && (c == '[' || c == ']'):
		l.class = c == '['
		m.hideText(i + 1)
	case l.nest != 0 && c == l.nest:
		l.level++
		m.hideText(i + 1)
	case l.raw && c == '"':
		n := 1
		for m.at(i+n) == '"' {
			n++
		}
		if n >= len(l.end) {
			m.i, m.inside, m.prev = i+n, false, afterOperand
			return
		}
		m.hideText(i + n)
	case !l.heredoc && !l.class && m.starts(l.end):
		switch {
		case l.level > 0:
			l.level--
			m.hideText(i + 1)
		case l.doubled && m.at(i+1) == '"':
			m.hideText(i + 2)
		case l.format:
			m.hideText(i + len(l.end))
			m.resume()
		default:
			m.i, m.inside, m.prev = i+len(l.end), false, afterOperand
		}
	case l.code != "" && c == l.code[0], l.code == insertPHP && c == '{' && m.at(i+1) == '$':
		m.readInsert()
	default:
		m.hideText(i + 1)
	}
}

// readInsert reads what may be code in a literal: from ${ or #{, from { with as many
// braces as the literal asks for, a variable of PHP, or a name in a string of Rust.
func (m *masker) readInsert() {
	i := m.i
	run := 1
	for m.at(i+run) == '{' && m.src[i] == '{' {
		run++
	}
	switch code := m.lit.code; code {
	case "{":
		opens := run%2 == 1 // {{ is a brace
		if m.lit.raw {
			opens = run >= m.lit.braces
		}
		m.enter(run, opens)
	case insertRust:
		m.hideText(i + run)
		end := m.wordFrom(m.i)
		if next := m.at(end); run%2 == 1 && end > m.i && m.src[m.i] > '9' && (next == '}' || next == ':') {
			m.i = end
		} else {
			m.hideText(end)
		}
	case insertPHP:
		switch next := m.at(i + 1); {
		case m.src[i] == '{':
			m.enter(1, true)
		case next == '{':
			m.enter(2, true)
		case next <= '9' || !m.isWord(next):
			m.hideText(i + 1)
		default: // $x, $x->y or $x[y]
			m.i = m.wordFrom(i + 1)
			if m.starts("->") && m.isWord(m.at(m.i+2)) {
				m.i = m.wordFrom(m.i + 2)
			} else if m.starts("[") {
				key := m.i + 1
				if m.at(key) == '$' || m.at(key) == '-' {
					key++
				}
				if end := m.wordFrom(key); end > key && m.at(end) == ']' {
					m.i = end + 1
				}
			}
		}
	default:
		if m.starts(code) {
			m.enter(len(code), true)
		} else {
			m.hideText(i + 1)
		}
	}
}

// enter goes from a literal into the code in it, if what stands here opens any.
func (m *masker) enter(width int, opens bool) {
	m.hideText(m.i + width)
	if opens && len(m.outer) < maxMaskDepth {
		m.outer = append(m.outer, maskFrame{m.lit, m.depth})
		m.depth, m.inside, m.prev = 0, false, afterOperator
	}
}
