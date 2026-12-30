package codegraph

import (
	"cmp"
	"slices"
	"strings"
)

// The statements of a function, read from its tokens. A block of code inside of a
// statement, such as the body of an if or a function that is an argument, has statements
// of its own, and the one around it goes on behind it.

// taintFile is a file as far as a slice needs it.
type taintFile struct {
	f       *FileInfo
	src     string  // masked
	t       []token // match is set for the quotes of a literal too
	semi    []bool  // a ; stands directly in this bracket
	hits    [taintRoles][]taintHit
	strings string            // the file without its comments, for regular expressions
	graph   map[int32][]int32 // calls of the index by their end, see taintFile.call
	origins map[*taintHit]*taintOrigin
	// Names that are declared with a type, see taintFile.property.
	properties map[string]bool
	snippets   map[int]string // by line
	ix         *Index
}

// taintUnit is a function with all functions in it, or what a file has outside of functions.
type taintUnit struct {
	file   *taintFile
	id     int // Symbol.ID, or a file as in unitID
	sym    *Symbol
	stmts  []taintStmt
	blocks []taintBlock    // the first one is the body
	self   string          // Go: the name of the receiver
	params [][]string      // the names that each parameter fills
	refs   map[string]bool // parameters that the caller sees change
	rest   int             // the parameter that takes all further arguments
	expr   bool            // the body is an expression, which is the result

	holes map[int]int             // tokens that are left out: the first one -> the one behind
	named bool                    // see nameFields
	bound map[string][]taintBound // see taintUnit.functions
	limit bool                    // more statements than are read
}

type taintStmt struct {
	toks     []int32 // without those of the blocks in it
	kids     []int32
	block    int32
	lead     string // first word
	semi     bool   // ends with a ;
	inner    bool   // in a function that has no name, whose return is not the one of the unit
	tail     bool   // its value is the one of the function: Rust and Ruby
	closures []taintClosure
	taintParts
}

type taintBlock struct {
	header  int32 // the statement it is in, -1 for the body
	stmts   []int32
	closure int32 // in taintStmt.closures of the header, -1 for none
	arms    bool  // of a match
}

// taintClosure is a function that is written in a statement.
type taintClosure struct {
	params [][]string // the names that each one fills
	// Tokens of the statement: what the call that gets the function is called on and its
	// arguments, in front of the function and behind it.
	from, to, after, last int32
	open                  int32      // the bracket of that call, or -1
	arrow                 int32      // where its body starts, for one that is an expression
	end                   int32      // where its body was, for a block
	args                  []taintArg // of the call, when it is called where it stands
	block                 bool
	loops                 bool // it is called for each element
}

// parameter returns the parameter that an argument is for: the one with its key, or the
// one at its place. The last one takes all further arguments.
func (c *taintClosure) parameter(i int, key string) int {
	if p := slices.IndexFunc(c.params, func(names []string) bool { return slices.Contains(names, key) }); p >= 0 {
		return p
	}
	return min(i, len(c.params)-1)
}

// taintBound is a function in a statement that a variable holds.
type taintBound struct{ stmt, closure int32 }

// functions returns the functions that a variable holds: h := func(a string) {...}.
func (u *taintUnit) functions(name string) []taintBound {
	if u.bound == nil {
		u.bound = map[string][]taintBound{}
		for n := range u.stmts {
			s := u.parse(int32(n))
			for i, c := range s.closures {
				w := u.wordAt(s, c.from)
				if c.open > 0 || c.args != nil || c.from != c.to && w != "lambda" && w != "proc" && w != "Proc" {
					continue
				}
				for _, a := range s.assigns { // a word such as async or move can stand in front
					if len(a.targets) == 1 && c.from-a.from >= 0 && c.from-a.from <= 1 {
						u.bound[a.targets[0].path] = append(u.bound[a.targets[0].path], taintBound{int32(n), int32(i)})
					}
				}
			}
		}
	}
	return u.bound[name]
}

func newTaintFile(ix *Index, f *FileInfo) *taintFile {
	tf := &taintFile{f: f, src: f.Masked, ix: ix}
	tf.t = lex(f.Lang, f.Masked, func() bool { return false }).t
	tf.semi = make([]bool, len(tf.t))
	quotes := map[int32][]int32{} // open ones by the bracket they are in
	for i := range tf.t {
		t := &tf.t[i]
		switch t.kind {
		case ';':
			if t.up >= 0 {
				tf.semi[t.up] = true
			}
		case tokMember:
			if f.Lang == "php" && tf.text(i) == "." { // which joins texts
				t.kind = tokOther
			}
		case tokQuote:
			open := quotes[t.up]
			if n := len(open) - 1; n >= 0 && tf.text(int(open[n])) == tf.text(i) {
				tf.t[open[n]].match, t.match = int32(i), open[n]
				quotes[t.up] = open[:n]
			} else {
				quotes[t.up] = append(open, int32(i))
			}
		}
	}
	return tf
}

func (tf *taintFile) kind(i int) byte {
	if i < 0 || i >= len(tf.t) {
		return 0
	}
	return tf.t[i].kind
}

func (tf *taintFile) text(i int) string { return tf.src[tf.t[i].start:tf.t[i].end] }

func (tf *taintFile) word(i int) string {
	if tf.kind(i) != tokWord {
		return ""
	}
	return tf.text(i)
}

func (tf *taintFile) place(i int32) taintPlace { return taintPlace{tf.f.Path, tf.t[i].start + 1} }

// token returns the first token at an offset or behind it.
func (tf *taintFile) token(offset int) int {
	n, _ := slices.BinarySearchFunc(tf.t, int32(offset), func(t token, at int32) int { return cmp.Compare(t.start, at) })
	return n
}

// touches reports whether nothing stands between a token and the one before it.
func (tf *taintFile) touches(i int) bool { return i > 0 && tf.t[i-1].end == tf.t[i].start }

// unit returns the statements of a function, see unitID.
func (sl *taintSlicer) unit(id int) *taintUnit {
	if u, ok := sl.units[id]; ok {
		return u
	}
	var f *FileInfo
	if id < 0 {
		f = sl.ix.Files[-1-id]
	} else {
		f = sl.ix.File(sl.ix.Symbols[id].File)
	}
	tf := sl.files[f.Path]
	if tf == nil {
		tf = newTaintFile(sl.ix, f)
		sl.files[f.Path] = tf
	}
	u := &taintUnit{file: tf, id: id}
	sl.units[id] = u
	from, to := 0, len(tf.t)
	if id >= 0 {
		u.sym = sl.ix.Symbols[id]
		from, to = tf.token(u.sym.body.Start), tf.token(u.sym.body.End)
		u.signature(from)
	} else {
		u.holes = map[int]int{}
		for _, s := range sl.ix.Symbols[f.first:f.last] {
			if s.callable() {
				if a, b := tf.token(int(s.from)), tf.token(int(s.to)); a < b {
					u.holes[a] = max(u.holes[a], b)
				}
			}
		}
	}
	b := u.block(-1, -1)
	switch lang := f.Lang; {
	case u.expr:
		if s := u.statement(b); from < to {
			u.read(s, from, to, 0, true)
		}
	case lang == "python" || lang == "ruby":
		u.lines(from, to, b, 0)
	default:
		u.braces(from, to, b, 0)
	}
	if u.limit {
		name := f.Path
		if u.sym != nil {
			name += ": " + u.sym.Name
		}
		sl.long = append(sl.long, clip(name, maxNameBytes))
	}
	if id >= 0 && (f.Lang == "rust" || f.Lang == "ruby") {
		u.markTail(b, 0)
	}
	return u
}

// outerUnits returns the units that together have each statement of a file once.
func (tf *taintFile) outerUnits(sl *taintSlicer) []*taintUnit {
	units := []*taintUnit{sl.unit(-1 - int(sl.ix.tables.files[tf.f.Path]))}
	end := int32(-1)
	for _, s := range sl.ix.Symbols[tf.f.first:tf.f.last] {
		if s.callable() && s.from >= end {
			units = append(units, sl.unit(s.ID))
			end = s.to
		}
	}
	return units
}

// signature reads what the head of a function says, whose body starts at the token body.
func (u *taintUnit) signature(body int) {
	tf, s := u.file, u.sym
	u.rest = len(s.Params) - 1
	for i := tf.token(int(s.from)); i < body; i++ {
		n := slices.Index(s.Params, strings.TrimPrefix(tf.word(i), "$"))
		if n < 0 {
			continue
		}
		switch k, w := tf.kind(i-1), tf.word(i-2); {
		case k == '&' && tf.f.Lang != "rust", tf.f.Lang == "csharp" && (w == "out" || w == "ref"):
			if u.refs == nil {
				u.refs = map[string]bool{}
			}
			u.refs[s.Params[n]] = true
		case k == '*' && tf.kind(i-2) != '*' && (tf.f.Lang == "python" || tf.f.Lang == "ruby"):
			u.rest = n
		}
	}
	switch tf.f.Lang {
	case "go":
		if i := tf.token(int(s.from)); s.Kind == KindMethod && tf.kind(i+1) == '(' {
			u.self = tf.word(i + 2)
		}
	case "python", "ruby":
	default:
		u.expr = tf.kind(body-1) != '{'
	}
	for _, p := range s.Params {
		u.params = append(u.params, taintNames(p))
	}
}

// taintNames returns the names in a parameter as Symbol.Params has it: one, or those of a
// pattern such as {a, b: c}.
func taintNames(p string) []string {
	var names []string
	for i := 0; i < len(p); {
		if !isWordByte(p[i]) && p[i] != '$' {
			i++
			continue
		}
		start := i
		for i < len(p) && (isWordByte(p[i]) || p[i] == '$') {
			i++
		}
		if name := p[start:i]; name != "_" && !strings.HasPrefix(strings.TrimLeft(p[i:], " "), ":") {
			names = append(names, name)
		}
	}
	return names
}

func (u *taintUnit) block(header, closure int32) int32 {
	u.blocks = append(u.blocks, taintBlock{header: header, closure: closure})
	return int32(len(u.blocks) - 1)
}

// statement starts a statement. They are named by their place, as the list grows.
func (u *taintUnit) statement(block int32) int32 {
	n := int32(len(u.stmts))
	s := taintStmt{block: block}
	if h := u.blocks[block].header; h >= 0 {
		s.inner = u.stmts[h].inner || u.blocks[block].closure >= 0
	}
	u.stmts = append(u.stmts, s)
	u.blocks[block].stmts = append(u.blocks[block].stmts, n)
	return n
}

// drop takes the last statement back when it is empty.
func (u *taintUnit) drop(n int32) {
	if s := &u.stmts[n]; int(n) == len(u.stmts)-1 && len(s.toks) == 0 {
		b := &u.blocks[s.block]
		b.stmts = b.stmts[:len(b.stmts)-1]
		u.stmts = u.stmts[:n]
	}
}

func (u *taintUnit) add(n int32, i int) {
	s := &u.stmts[n]
	if len(s.toks) == 0 || len(s.toks) == 1 && s.lead == "async" {
		s.lead = u.file.lead(i)
	}
	if len(s.toks) < maxTaintTokens {
		s.toks = append(s.toks, int32(i))
	} else {
		u.limit = true
	}
}

// taintOnly are the words at the start of a statement that only some languages have.
var taintOnly = map[string]map[string]bool{
	"until": words("ruby"), "unless": words("ruby"), "elsif": words("ruby"), "begin": words("ruby"), "ensure": words("ruby"), "rescue": words("ruby"), "when": words("ruby"), "fail": words("ruby"),
	"loop": words("ruby rust"), "raise": words("ruby python"), "elif": words("python"), "except": words("python"), "elseif": words("php"), "foreach": words("php csharp"),
	"lock": words("csharp"), "fixed": words("csharp"), "checked": words("csharp"), "synchronized": words("java"), "unsafe": words("csharp rust"), "using": words("csharp cpp javascript typescript"),
	"select": words("go"), "match": words("python php rust"), "with": words("python javascript"), "panic": words("go rust"), "bail": words("rust"), "co_return": words("cpp"),
	"die": words("php"), "exit": words("php python ruby c cpp"), "abort": words("php python ruby c cpp"), "throw": words("java csharp cpp php javascript typescript ruby"),
	"catch": words("java csharp cpp php javascript typescript"), "finally": words("java csharp php javascript typescript python"),
	"do": words("java csharp c cpp php javascript typescript ruby"), "default": words("go java csharp c cpp php javascript typescript"),
}

// lead returns the word at a token that starts a statement, "" for a name: when the language
// does not have the word, or when a value, a field or a comma is behind it.
func (tf *taintFile) lead(i int) string {
	w := tf.word(i)
	if only := taintOnly[w]; only != nil && !only[tf.f.Lang] {
		return ""
	}
	switch k := tf.kind(i + 1); {
	case k == '=', k == ',', k == tokMember, k == tokOther && strings.HasSuffix(tf.text(i+1), "="):
		return ""
	}
	return w
}

// last returns the last token of a statement, -1 when it has none.
func (u *taintUnit) last(n int32) int {
	if toks := u.stmts[n].toks; len(toks) > 0 {
		return int(toks[len(toks)-1])
	}
	return -1
}

func (u *taintUnit) full() bool {
	u.limit = u.limit || len(u.stmts) >= maxTaintStatements
	return len(u.stmts) >= maxTaintStatements
}

// braces reads the statements between two tokens, in the languages with braces.
func (u *taintUnit) braces(i, end int, block int32, depth int) {
	for i < end && !u.full() {
		if k := u.file.kind(i); k == ';' || k == '}' || k == ')' || k == ']' {
			i++
			continue
		}
		s := u.statement(block)
		i = max(u.read(s, i, end, depth, false), i+1)
		u.drop(s)
	}
}

// read reads one statement from i and returns the token behind it. With whole it goes up
// to end, whatever stands there.
func (u *taintUnit) read(n int32, i, end, depth int, whole bool) int {
	tf := u.file
	lang := tf.f.Lang
	level, text := 0, -1 // brackets that are open in it, and the end of a literal
	arms := u.blocks[u.stmts[n].block].arms
	for ; i < end; i++ {
		if to, ok := u.holes[i]; ok {
			i = to - 1
			continue
		}
		t := tf.t[i]
		if t.first && level == 0 && i > text && !whole && len(u.stmts[n].toks) > 0 && u.lineEnds(n, i) {
			return i
		}
		switch t.kind {
		case tokQuote:
			text = max(text, int(t.match))
		case ';':
			if s := &u.stmts[n]; level == 0 && !whole && !(lang == "go" && taintHeads[s.lead]) {
				s.semi = true
				return i + 1
			}
		case ',':
			if level == 0 && arms {
				return i + 1
			}
		case '(', '[':
			level++
		case ')', ']':
			if level == 0 {
				continue
			}
			level--
		case '{':
			if depth < maxDepth && u.opensBlock(n, i, level) {
				to := int(t.match)
				if to < 0 || to > end {
					to = end
				}
				b := u.block(n, u.closure(n))
				u.blocks[b].arms = lang == "rust" && slices.ContainsFunc(u.stmts[n].toks, func(t int32) bool { return tf.word(int(t)) == "match" })
				u.stmts[n].kids = append(u.stmts[n].kids, b)
				u.braces(i+1, to, b, depth+1)
				i = to
				if level == 0 && !whole && !u.goesOn(i+1, end) {
					return i + 1
				}
				continue
			}
			level++
		case '}':
			if level == 0 {
				return i + 1
			}
			level--
		case ':':
			if s := &u.stmts[n]; level == 0 && !whole && (s.lead == "case" || s.lead == "default" || len(s.toks) == 1 && lang != "rust") {
				u.add(n, i)
				return i + 1
			}
		}
		u.add(n, i)
	}
	return end
}

// taintHeads are words of Go in whose statement a ; is not the end.
var taintHeads = words("for if switch select else")

// goesOn reports whether a statement goes on at i, behind a block at its end.
func (u *taintUnit) goesOn(i, end int) bool {
	if i >= end {
		return false
	}
	switch k := u.file.kind(i); k {
	case ')', ']', ',', ';', tokMember:
		return true
	case '(', '[', '=', '?', tokOther:
		return !u.file.t[i].first
	}
	return false
}

// taintControl are words with a condition in brackets behind them, which are no name of a
// function.
var taintControl = words("if for foreach while switch catch elseif elsif elif unless until when match with using lock synchronized fixed try return and or not in sizeof typeof do else")

// lineEnds reports whether the end of a line in front of the token i ends a statement.
func (u *taintUnit) lineEnds(n int32, i int) bool {
	tf := u.file
	prev := i - 1
	if tf.kind(prev) == '}' && u.last(n) != prev { // of a block or a function that was cut out
		return !u.goesOn(i, len(tf.t))
	}
	switch tf.f.Lang {
	case "go":
		switch k := tf.kind(prev); k {
		case tokWord, tokNumber, tokQuote, ')', ']', '}':
			return true
		case tokOther: // i++
			w := tf.text(prev)
			return (w == "+" || w == "-") && tf.kind(prev-1) == tokOther && tf.text(prev-1) == w && tf.touches(prev)
		}
		return false
	case "javascript", "typescript":
	case "ruby":
		if tf.text(prev) == `\` {
			return false
		}
	default:
		return false
	}
	if k := tf.kind(prev); k == tokOther && tf.text(prev) != "/" || strings.IndexByte("=,.(?:!<&*[{", k) >= 0 || k == tokFat {
		return false
	}
	switch k := tf.kind(i); k {
	case tokMember:
		return false
	case tokOther, '?', ':', ',', '=', tokFat, ')', '*', '&', '<', '>':
		return tf.f.Lang == "ruby"
	}
	if s := &u.stmts[n]; tf.f.Lang != "ruby" && (s.lead == "if" || s.lead == "for" || s.lead == "while" || s.lead == "else") {
		// if (a) without braces: what it guards is on the next line.
		open := -1
		if tf.kind(prev) == ')' {
			open = int(tf.t[prev].match) - 1
		}
		return tf.word(prev) != "else" && (open < 0 || tf.word(open) != s.lead && !(s.lead == "else" && tf.word(open) == "if"))
	}
	return true
}

// opensBlock reports whether the brace at i starts a block of code and no value.
func (u *taintUnit) opensBlock(n int32, i, level int) bool {
	tf := u.file
	s := &u.stmts[n]
	prev := i - 1
	k, w := tf.kind(prev), tf.word(prev)
	assigns := s.lead == "return" || slices.ContainsFunc(s.toks, func(t int32) bool { return tf.t[t].kind == '=' || tf.text(int(t)) == ":=" })
	if tf.f.Lang == "java" && assigns && k == ')' && level == 0 && slices.ContainsFunc(s.toks, func(t int32) bool { return tf.word(int(t)) == "switch" }) {
		return false
	}
	if tf.semi[i] {
		return true
	}
	switch lang := tf.f.Lang; lang {
	case "go": // a value has its brace right behind the type
		switch k {
		case ')':
			return true
		case tokWord, ']', '}':
			return !tf.touches(i) || w == "else"
		case tokNumber, tokQuote, tokOther: // a == 1 {, i++ {
			return true
		}
		return k == 0 || k == ';' || k == '{' && level == 0
	case "javascript", "typescript":
		switch k {
		case ')', tokFat:
			return true
		case tokWord:
			return !taintDeclares[w] && w != "throw" && w != "default" && w != "typeof" && w != "in" && w != "of" || w == "else" || w == "do" || w == "try" || w == "static"
		case '>', ']':
			return lang == "typescript" && level == 0
		}
		return k == 0 || k == ';' || (k == '{' || k == '}') && level == 0 || k == ':' && len(s.toks) == 0
	case "java", "csharp":
		if lang == "csharp" && (u.creates(s) || w == "switch" && assigns || w == "with" || w == "is") {
			return false
		}
		switch k {
		case ')', tokResult, tokFat:
			return true
		case tokWord, '>':
			return level == 0 || w == "delegate"
		}
		return k == 0 || k == ';' || k == ':' || (k == '{' || k == '}') && level == 0
	case "c", "cpp":
		switch k {
		case ')':
			return true
		case ']':
			return lang == "cpp"
		case tokWord, '>': // std::string a{b} is a value
			return lang == "c" || taintBlocks[w] || taintBlocks[s.lead] || slices.ContainsFunc(s.toks, func(t int32) bool { return tf.t[t].kind == tokResult })
		}
		return k == 0 || k == ';' || k == ':' || (k == '{' || k == '}') && level == 0
	case "rust":
		switch k {
		case tokFat, 0, ';':
			return true
		case tokOther:
			if t := tf.text(prev); t == "|" || t == "||" {
				return true
			}
			return false
		}
		if taintRustItems[s.lead] {
			return level == 0
		}
		if k == tokWord && w[0] >= 'A' && w[0] <= 'Z' {
			return false
		}
		return level == 0 && !assigns
	case "php":
		if k == tokMember || k == '$' {
			return false
		}
		return !(assigns && k == ')' && slices.ContainsFunc(s.toks, func(t int32) bool { return tf.word(int(t)) == "match" }))
	}
	return true
}

// taintBlocks are words of C++ with a block behind them or behind the name they declare.
var taintBlocks = words("struct class namespace enum union extern template typedef inline do else try const noexcept override final mutable")

// taintRustItems start statements of Rust in which a brace after a name opens a block.
var taintRustItems = words("if while for match else impl struct enum trait union mod fn pub async const static extern macro_rules loop unsafe")

// creates reports whether a statement of C# ends with new T, new T(...) or new.
func (u *taintUnit) creates(s *taintStmt) bool {
	tf := u.file
	for n, steps := len(s.toks)-1, 0; n >= 0 && steps < 30; n, steps = n-1, steps+1 {
		i := int(s.toks[n])
		switch k := tf.kind(i); k {
		case tokWord:
			if tf.word(i) == "new" {
				return true
			}
		case ')', ']':
			if m := s.position(tf.t[i].match); m >= 0 {
				n = m
			}
		case tokMember, tokScope, '<', '>', ',', '?':
		default:
			return false
		}
	}
	return false
}

// position returns the place of a token in a statement, -1 when it does not have it.
func (s *taintStmt) position(tok int32) int {
	if n, ok := slices.BinarySearch(s.toks, tok); ok {
		return n
	}
	return -1
}

// taintLine reads the blocks of Python and Ruby, which are told by their indentation.
type taintLine struct {
	indent int
	block  int32
}

// lines reads the statements between two tokens, in the languages without braces.
func (u *taintUnit) lines(i, end int, block int32, depth int) {
	tf := u.file
	open := []taintLine{{-1, block}}
	last := int32(-1) // the statement in front
	for i < end && !u.full() {
		if to, ok := u.holes[i]; ok {
			i = to
			continue
		}
		if k := tf.kind(i); k == ';' || k == ')' || k == ']' || k == '}' {
			i++
			continue
		}
		if tf.t[i].first {
			at := tf.column(i)
			for len(open) > 1 && open[len(open)-1].indent > at {
				open = open[:len(open)-1]
			}
			top := &open[len(open)-1]
			if last >= 0 && at > top.indent && top.indent >= 0 && u.stmts[last].block == top.block && depth+len(open) < maxDepth {
				open = append(open, taintLine{at, u.nested(last)})
			} else if top.indent < 0 {
				top.indent = at
			}
		}
		s := u.statement(open[len(open)-1].block)
		i = max(u.readLine(s, i, end, depth+len(open)), i+1)
		if toks := u.stmts[s].toks; len(toks) == 1 && u.stmts[s].lead == "end" {
			u.stmts[s].toks = nil
		}
		if u.drop(s); int(s) < len(u.stmts) {
			last = s
		}
	}
}

func (tf *taintFile) column(i int) int {
	at := int(tf.t[i].start)
	return at - int(tf.f.lines[tf.f.line(at)-1])
}

// nested returns a new block under a statement.
func (u *taintUnit) nested(n int32) int32 {
	b := u.block(n, u.closure(n))
	u.stmts[n].kids = append(u.stmts[n].kids, b)
	return b
}

// taintPython are words that start a statement with a block behind a colon.
var taintPython = words("if elif else for while with try except finally def class match case")

// readLine reads one statement from i and returns the token behind it.
func (u *taintUnit) readLine(n int32, i, end, depth int) int {
	tf := u.file
	python := tf.f.Lang == "python"
	level, text, tag := 0, -1, ""
	for ; i < end; i++ {
		t := tf.t[i]
		if t.first && level == 0 && i > text && len(u.stmts[n].toks) > 0 {
			switch {
			case tag != "": // a heredoc of Ruby goes on up to its tag
				if tf.word(i) == tag {
					tag = ""
				}
			case python && tf.text(i-1) != `\`, !python && u.lineEnds(n, i):
				return i
			}
		}
		switch t.kind {
		case tokQuote:
			text = max(text, int(t.match))
		case ';':
			if level == 0 {
				return i + 1
			}
		case '(', '[':
			level++
		case ')', ']', '}':
			level = max(level-1, 0)
		case '{':
			if prev := tf.kind(i - 1); !python && i > 0 && !t.first && (prev == tokWord && !beforeValue[tf.word(i-1)] || prev == ')') && t.match > int32(i) && int(t.match) <= end && depth < maxDepth {
				b := u.rubyBlock(n, i+1)
				u.lines(u.skipBars(i+1), int(t.match), b, depth+1)
				i = int(t.match)
				continue
			}
			level++
		case ':':
			if python && level == 0 && taintPython[u.stmts[n].lead] && !u.lambda(n) {
				u.add(n, i)
				if i++; i < end && !tf.t[i].first { // the block stands on the same line
					b := u.nested(n)
					for i < end && !tf.t[i].first && !u.full() {
						s := u.statement(b)
						i = max(u.readLine(s, i, end, depth+1), i+1)
						u.drop(s)
					}
				}
				return i
			}
		case tokWord:
			if python {
				break
			}
			switch w := tf.word(i); {
			case w == "do" && level == 0 && u.stmts[n].lead != "while" && u.stmts[n].lead != "until" && u.stmts[n].lead != "for":
				u.add(n, i)
				rest := u.skipBars(i + 1)
				if rest < end && !tf.t[rest].first { // foo do |a| b(a) end
					b := u.rubyBlock(n, i+1)
					s := u.statement(b)
					rest = max(u.readLine(s, rest, end, depth+1), rest+1)
					if toks := u.stmts[s].toks; len(toks) > 0 && u.last(s) >= 0 && tf.word(u.last(s)) == "end" {
						u.stmts[s].toks = toks[:len(toks)-1]
					}
				}
				return rest
			case tf.t[i].first || i < 2 || tf.text(i-1) == "<<" || tag != "":
				if i > 1 && tf.text(i-1) == "<<" && tf.touches(i) && w[0] >= 'A' && w[0] <= 'Z' {
					tag = w
				}
			case (tf.text(i-1) == "~" || tf.text(i-1) == "-" || tf.kind(i-1) == tokQuote) && slices.Contains([]string{tf.text(i - 2), tf.text(max(i-3, 0))}, "<<") && tf.touches(i):
				tag = w
			}
		}
		u.add(n, i)
	}
	return end
}

// lambda reports whether the colon that comes next is the one of a lambda.
func (u *taintUnit) lambda(n int32) bool {
	open := 0
	for _, t := range u.stmts[n].toks {
		if u.file.word(int(t)) == "lambda" {
			open++
		} else if u.file.kind(int(t)) == ':' {
			open--
		}
	}
	return open > 0
}

// skipBars returns the token behind the parameters of a block of Ruby.
func (u *taintUnit) skipBars(i int) int {
	tf := u.file
	if tf.kind(i) != tokOther || tf.text(i) != "|" {
		return i
	}
	for n := i + 1; n < min(i+40, len(tf.t)); n++ {
		if tf.kind(n) == tokOther && tf.text(n) == "|" {
			return n + 1
		}
	}
	return i
}

func (u *taintUnit) rubyBlock(n int32, bars int) int32 {
	b := u.block(n, u.rubyClosure(n, bars))
	u.stmts[n].kids = append(u.stmts[n].kids, b)
	return b
}

// markTail notes the statements whose value is the one of a block.
func (u *taintUnit) markTail(b int32, depth int) {
	stmts := u.blocks[b].stmts
	if depth > maxDepth {
		return
	}
	for n := len(stmts) - 1; n >= 0; n-- {
		s := &u.stmts[stmts[n]]
		if s.semi && u.file.f.Lang == "rust" {
			return
		}
		s.tail = true
		for _, k := range s.kids {
			if u.blocks[k].closure < 0 {
				u.markTail(k, depth+1)
			}
		}
		// The other branches count as much, and all arms of a match.
		if !u.blocks[b].arms && !taintAlternative[s.lead] {
			return
		}
	}
}

// taintAlternative are words that start another branch of the statement in front.
var taintAlternative = words("else elif elsif elseif catch except rescue when")
