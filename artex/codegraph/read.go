package codegraph

import (
	"math"
	"regexp"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/sourceintel"
)

// Bounds of one file. No source that people write comes near them.
const (
	maxDepth      = 200   // classes and functions in each other
	maxFileCalls  = 30000 // also for references and for variables
	maxSteps      = 8     // parts of a chain a.b().c that are followed
	maxNameBytes  = 200
	maxOwnerBytes = 500 // every member keeps the names around it
	maxHeadTokens = 400 // between the name of a class or function and its body
	maxParams     = 100
	maxImports    = 2000
	maxLooks      = 300 // at a token, on average: a header that never ends is read again for each name in it
)

// The type of a value is written down while a file is read, as an expression in a small
// language that is evaluated when all files are known:
//
//	{T}        a value of the type T
//	a.b        a field, method or member
//	f()        the result of a call; f()#1 the second one
//	x[]        an element
//	{new T}    a value that was made as a T, and is of no class below it
//	<n>        what the import with this place in FileInfo.Imports stands for
//	this super the object of the method, and its parents
//
// Lines are values of which it has one.
// The empty string is a value of which nothing is known, null one that says nothing.
const exprNull = "null"

// variable is a name that a file gives to a value.
type variable struct {
	expr     string
	made     string // the value it starts with, when that says more than the type in expr
	from, to int32  // where the name can be used
	at       int32  // where expr stands, -1 for a parameter
	loose    bool   // an assignment that declares nothing: others count as much
	param    bool   // set by resolver.variable: a parameter, which comes with another value
}

// field is a member of a class.
type field struct {
	class string // as Symbol.Owner; "" for what a function of Go assigns to a variable of its package
	name  string
	expr  string
	at    int32
}

// base is a parent of a class, or an interface that it implements.
type base struct {
	class string
	name  string
	at    int32
	how   string // Ruby: extend, or prepend for one that is asked before the class
}

// rawCall is a call before its target is known.
type rawCall struct {
	name, recv string
	expr       string // recv as an expression, "" when it is too much for one
	pos        Span
	at         int32 // of the name
	args       []Span
	kind       string
	new        bool // of a constructor
	bare       bool // may be no call at all: without a target it is dropped
	splat      bool // the number of arguments is not known
}

// parsed is what a reader finds in a file.
type parsed struct {
	syms    []*Symbol // parent is a place in this list
	calls   []rawCall
	vars    map[string][]variable
	fields  []field
	bases   []base
	methods map[string][]string // Go: interface -> names of its methods
	exports map[string]string   // JavaScript: exported name -> expression
	notes   []string
	numVars int
}

var reTestPath = regexp.MustCompile(`(?i)(?:^|/)(?:tests?|__tests__|specs?|e2e|testdata|__mocks__)/|_(?:test|spec)\.[a-z+]+$|(?:^|/)test_[^/]*$|\.(?:test|spec)\.[a-z]+$|(?:^|/)conftest\.py$`)
var reTestName = regexp.MustCompile(`(?:Test|Tests|TestCase)\.(?:java|php|cs)$`)

const readerFailed = "reader failed" // on something that it does not expect

func readFile(f *FileInfo, stop func() bool) (p *parsed) {
	p = &parsed{vars: map[string][]variable{}, methods: map[string][]string{}, exports: map[string]string{}}
	defer func() { // one place for all readers: a file must not end the server
		if recover() != nil {
			p.note(readerFailed)
		}
		p.finish(f)
	}()
	if f.Lang == "go" {
		readGo(f, p)
		return p
	}
	x := lex(f.Lang, f.Masked, stop)
	r := &reader{parsed: p, f: f, lang: f.Lang, src: f.Masked, t: x.t, stop: stop}
	r.js = f.Lang == "javascript" || f.Lang == "typescript"
	r.c = f.Lang == "c" || f.Lang == "cpp"
	for _, inc := range x.includes {
		name := strings.Trim(strings.TrimSpace(strings.TrimPrefix(strings.TrimLeft(f.Content[inc.Start+1:inc.End], " \t"), "include")), "\"<>")
		p.addImport(f, Import{Path: name}, inc.Start)
	}
	if f.Lang == "python" || f.Lang == "ruby" {
		r.readIndented()
	} else {
		r.readBraces()
	}
	if x.stopped || r.stopped {
		p.note("time")
	}
	return p
}

func (p *parsed) note(what string) {
	if !slices.Contains(p.notes, what) {
		p.notes = append(p.notes, what)
	}
}

func (p *parsed) addImport(f *FileInfo, im Import, at int) {
	if im.Path == "" || len(im.Path) > maxNameBytes || len(f.Imports) >= maxImports {
		return
	}
	im.Line = f.line(at)
	f.Imports = append(f.Imports, im)
}

func (p *parsed) addVar(name string, v variable) {
	if p.numVars++; p.numVars > maxFileCalls {
		p.note("too many variables")
		return
	}
	if len(v.expr) > maxNameBytes {
		v.expr = ""
	}
	p.vars[name] = append(p.vars[name], v)
}

// isVariable reports whether a name is known at an offset as that of a value. It looks
// at the last few places that give it one.
func (p *parsed) isVariable(name string, at int32) bool {
	vs := p.vars[name]
	for _, v := range vs[max(len(vs)-maxSteps, 0):] {
		if v.from <= at && at < v.to {
			return true
		}
	}
	return false
}

func (p *parsed) addField(fd field) {
	if p.numVars++; p.numVars <= maxFileCalls && len(fd.expr) <= maxNameBytes {
		p.fields = append(p.fields, fd)
	}
}

func (p *parsed) addBase(b base) {
	if p.numVars++; p.numVars <= maxFileCalls && len(b.name) <= maxNameBytes {
		p.bases = append(p.bases, b)
	}
}

func (p *parsed) addCall(c rawCall) {
	if len(p.calls) >= maxFileCalls {
		p.note("too many calls")
		return
	}
	if len(c.expr) > maxNameBytes {
		c.expr = ""
	}
	if len(c.recv) > maxNameBytes {
		c.recv = strings.ToValidUTF8(c.recv[len(c.recv)-maxNameBytes:], "")
	}
	if len(c.name) <= maxNameBytes {
		p.calls = append(p.calls, c)
	}
}

// finish puts the symbols in the order of their place and cuts each to the one around it.
func (p *parsed) finish(f *FileInfo) {
	order := make([]int, len(p.syms))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int {
		x, y := p.syms[a], p.syms[b]
		if x.from != y.from {
			return int(x.from - y.from)
		}
		return int(y.to - x.to)
	})
	sorted := make([]*Symbol, 0, len(order))
	open := int32(-1)
	for i, o := range order {
		s := p.syms[o]
		for open >= 0 && sorted[open].to <= s.from {
			open = sorted[open].parent
		}
		if s.parent = open; open >= 0 {
			s.to = min(s.to, sorted[open].to)
			s.Test = s.Test || sorted[open].Test
			s.hidden = s.hidden || s.callable() && sorted[open].hidden
		}
		// Damaged source can put the end of either in front of its start.
		s.to = max(s.to, s.from)
		s.body.Start = min(s.body.Start, int(s.to))
		s.body.End = min(max(s.body.End, s.body.Start), int(s.to))
		s.File, s.Lang, s.Test = f.Path, f.Lang, s.Test || f.Test
		s.Decl = f.line(int(s.from))
		s.EndLine = max(f.line(max(int(s.to)-1, 0)), s.Line)
		sorted = append(sorted, s)
		open = int32(i)
	}
	p.syms = sorted
	slices.SortStableFunc(p.calls, func(a, b rawCall) int {
		if a.pos.Start != b.pos.Start {
			return a.pos.Start - b.pos.Start
		}
		return a.pos.End - b.pos.End
	})
	ends := map[int32]int32{} // of functions: a reader of indented blocks learns them late
	for _, s := range p.syms {
		if s.callable() {
			ends[s.from] = s.to
		}
	}
	for _, vs := range p.vars {
		for i := range vs {
			if to, ok := ends[vs[i].from]; ok {
				vs[i].to = min(vs[i].to, to)
			}
		}
		slices.SortStableFunc(vs, func(a, b variable) int { return int(a.from - b.from) })
	}
	for i := range f.Imports {
		if to, ok := ends[f.Imports[i].from]; ok && f.Imports[i].to > 0 {
			f.Imports[i].to = min(f.Imports[i].to, to)
		}
	}
}

// scope is something that holds declarations, while its end is not reached.
type scope struct {
	kind   byte   // see below
	sym    int    // in parsed.syms, -1 for none
	owner  string // what its members have as Owner
	class  string // the class that this means in it
	open   int    // the token its body starts with
	end    int    // the last token of its body
	indent int
	hidden bool
	single bool // Ruby: class << self
}

const (
	inFile     = 'F'
	inFunction = 'f'
	inClass    = 'c'
	inModule   = 'm' // namespace, module
	inObject   = 'o' // object literal of JavaScript
)

// reader walks the tokens of a file.
type reader struct {
	*parsed
	f       *FileInfo
	lang    string
	js, c   bool
	src     string // masked
	t       []token
	stop    func() bool
	stopped bool
	looks   int // at tokens so far
	scopes  []scope

	routes  map[int]string // line -> name of the handler that is written in the declaration of a route
	exprEnd [3]int         // the last body that is an expression: bracket around it, start, end
	anonyms int            // anonymous classes so far

	// Tokens: the = of a declaration that has a type in front of it, with the name; the name
	// that was just declared; the last one that needs no look; the bar behind the parameters
	// of the last closure of Rust.
	binds               map[int]int
	declared, jump, bar int
	compound            bool             // Python: a statement can stand behind the next colon
	globals             map[string]int32 // Python: name -> start of the last function that has it as global
}

// ends reports whether the reader has to stop in front of the token i.
func (r *reader) ends(i int) bool {
	if r.looks > maxLooks*(len(r.t)+100) {
		r.note("too much to look ahead")
		return true
	}
	r.stopped = r.stopped || i&4095 == 4095 && r.stop()
	return r.stopped
}

func (r *reader) top() *scope { return &r.scopes[len(r.scopes)-1] }

func (r *reader) kind(i int) byte {
	r.looks++
	if i < 0 || i >= len(r.t) {
		return 0
	}
	return r.t[i].kind
}

func (r *reader) word(i int) string {
	if r.kind(i) != tokWord {
		return ""
	}
	return r.src[r.t[i].start:r.t[i].end]
}

// text returns the source from one token to before another.
func (r *reader) text(i, end int) string {
	if i < 0 || i >= end || end > len(r.t) {
		return ""
	}
	return r.src[r.t[i].start:r.t[end-1].end]
}

// after returns the token behind the bracket at i, or behind i when nothing closes it.
func (r *reader) after(i int) int {
	if i >= len(r.t) {
		return len(r.t)
	}
	if m := r.t[i].match; m > int32(i) {
		return int(m) + 1
	}
	return i + 1
}

// before returns the token at the start of the bracket that ends at i.
func (r *reader) before(i int) int {
	if m := r.t[i].match; m >= 0 && m < int32(i) {
		return int(m)
	}
	return i
}

func joinName(owner, name string) string {
	if owner == "" || name == "" {
		return owner + name
	}
	return owner + "." + name
}

func dotted(name string) string {
	return strings.ReplaceAll(strings.ReplaceAll(strings.Trim(name, `\`), "::", "."), `\`, ".")
}

// addSymbol adds a class or function that starts at the token from, has its header at
// head, and its body in the tokens open to end.
func (r *reader) addSymbol(s *Symbol, from, head, open, end int) int {
	end = min(end, len(r.t)-1)
	if len(r.scopes) > maxDepth || len(s.Owner)+len(s.Name) >= maxOwnerBytes {
		r.note("nesting") // push would not take what is in it either
		return -1
	}
	s.from, s.to = r.t[from].start, r.t[end].end
	s.Line = r.f.line(int(r.t[head].start))
	switch {
	case r.kind(open) == '{' && r.t[open].match >= 0:
		s.body = Span{int(r.t[open].end), int(r.t[r.t[open].match].start)}
	case open <= end && open > 0:
		s.body = Span{int(r.t[open].end), int(s.to)}
	default:
		s.body = Span{int(s.to), int(s.to)}
	}
	r.syms = append(r.syms, s)
	return len(r.syms) - 1
}

func (r *reader) push(s scope) {
	if len(r.scopes) > maxDepth || len(s.owner) > maxOwnerBytes || s.kind == inFunction && s.sym < 0 {
		r.note("nesting")
		return
	}
	r.scopes = append(r.scopes, s)
}

// param is one parameter of a function.
type param struct {
	name, expr         string // expr as for variable
	optional, variadic bool
	field              bool   // it is a field of the class as well
	receiver           bool   // self
	pattern            [2]int // the tokens of a pattern in the place of a name
}

// addParams notes the parameters of a function that goes from one offset to another.
func (r *reader) addParams(params []param, from, to int32) {
	for _, p := range params {
		add := func(name int, expr string, _ bool) {
			r.addVar(r.word(name), variable{expr: expr, from: from, to: to, at: -1})
		}
		switch {
		case p.receiver:
			if r.lang == "python" { // the same name can be a variable around the class
				r.addVar(p.name, variable{expr: "this", from: from, to: to, at: -1})
			}
		case p.pattern[1] == 0:
			r.addVar(p.name, variable{expr: p.expr, from: from, to: to, at: -1})
		case r.js:
			r.bindings(p.pattern[0], p.expr, 0, add)
		default:
			r.patternRust(p.pattern[0], p.pattern[1], func(name int) { add(name, "", false) })
		}
	}
}

// setParams notes the parameters of a function whose scope is known.
func (r *reader) setParams(s *Symbol, params []param, class string) {
	for _, p := range params {
		if p.receiver {
			continue
		}
		s.Params = append(s.Params, clip(strings.TrimPrefix(p.name, "$"), 100))
		s.maxArgs++
		if !p.optional && !p.variadic {
			s.minArgs++
		}
		if p.variadic {
			s.maxArgs = math.MinInt32
		}
		if p.field && class != "" {
			r.addField(field{class: class, name: strings.TrimPrefix(p.name, "$"), expr: p.expr, at: s.from})
		}
	}
	if s.maxArgs < 0 {
		s.maxArgs = -1
	}
	r.addParams(params, s.from, s.to)
}

func clip(s string, n int) string {
	if len(s) > n {
		return strings.ToValidUTF8(s[:n], "") + "..."
	}
	return s
}

// split returns the ranges of tokens between the commas of a list, from i to end.
func (r *reader) split(i, end int) [][2]int {
	var parts [][2]int
	start, angle := i, 0
	for ; i < end; i++ {
		switch r.kind(i) {
		case '(', '[', '{':
			i = min(r.after(i), end) - 1
		case '<':
			angle++
		case '>':
			angle--
		case ',':
			if angle > 0 && r.lang != "python" && r.lang != "ruby" {
				continue
			}
			parts, start = append(parts, [2]int{start, i}), i+1
			if len(parts) == maxParams {
				return parts
			}
		}
	}
	if start < end {
		parts = append(parts, [2]int{start, end})
	}
	return parts
}

// args returns the arguments of the call whose bracket opens at i.
func (r *reader) args(open int) (args []Span, splat bool) {
	end := int(r.t[open].match)
	if end < 0 {
		return nil, true
	}
	start := open + 1
	add := func(to int) {
		if start < to {
			args = append(args, Span{int(r.t[start].start), int(r.t[to-1].end)})
			first := r.text(start, start+1)
			splat = splat || first == "..." || (r.lang == "python" || r.lang == "ruby") && (first == "*" || first == "**")
		}
	}
	for i := open + 1; i < end; i++ {
		switch r.kind(i) {
		case '(', '[', '{':
			i = min(r.after(i), end) - 1
		case ',':
			add(i)
			start = i + 1
		}
	}
	add(end)
	return args, splat
}

// objectWord returns this for a word that stands for the object of a method or its class,
// and super for one of the parent class. In another language it is a name like any other.
func objectWord(lang, w string) string {
	switch {
	case w == "this", w == "$this", w == "Self", w == "cls" && lang == "python", w == "static" && lang == "php",
		w == "self" && (lang == "python" || lang == "ruby" || lang == "rust" || lang == "php"):
		return "this"
	case w == "super", w == "parent" && lang == "php", w == "base" && lang == "csharp":
		return "super"
	}
	return ""
}

// chain reads the expression that starts at i, up to the token end or as far as it is a
// chain of names, calls and elements. It returns "" for anything else.
func (r *reader) chain(i, end int) (string, int) {
	for r.kind(i) == '&' || r.kind(i) == '*' && r.lang != "ruby" || r.word(i) == "await" || r.word(i) == "mut" {
		i++
	}
	var b strings.Builder
	switch w := r.word(i); w {
	case "":
		if r.kind(i) == tokScope { // ::Foo
			return r.chain(i+1, end)
		}
		return "", i
	case "new":
		if r.kind(i+1) == '(' { // C#: of the type on the left
			return "", i
		}
		stop := r.typeEnd(i+1, end)
		if stop <= i+1 {
			return "", i
		}
		b.WriteString("{new " + r.typeText(i+1, stop) + "}")
		i = stop
		if r.kind(i) == '(' {
			i = r.after(i)
		}
		if r.kind(i) == '{' && !r.c { // an anonymous class, or an initializer
			if r.lang == "java" && r.kind(i-1) == ')' { // the object is of a class below the one with the name
				typ := strings.TrimPrefix(b.String(), "{new ")
				b.Reset()
				b.WriteString("{" + typ)
			}
			i = r.after(i)
		}
	case "None", "null", "nil", "undefined", "nullptr", "NULL":
		return exprNull, i + 1
	default:
		if object := objectWord(r.lang, w); object != "" && (w != "self" || r.lang != "php") { // which is the class itself, whatever the object is
			b.WriteString(object)
			if i++; object == "super" && r.lang == "python" && r.kind(i) == '(' {
				i = r.after(i)
			}
			break
		}
		if name, ok := strings.CutPrefix(w, "@"); ok {
			w = "this." + strings.TrimPrefix(name, "@")
		} else if r.lang == "python" && w == "type" && r.kind(i+1) == '(' && objectWord(r.lang, r.word(i+2)) == "this" && r.kind(i+3) == ')' {
			w, i = "this.__class__", i+3
		}
		b.WriteString(strings.TrimPrefix(w, `\`))
		i++
	}
	for steps := 0; i < end && i < len(r.t); steps++ {
		if steps > 2*maxSteps {
			return "", i
		}
		switch k := r.kind(i); {
		case r.js && k == tokMember && r.word(i+1) == "bind" && r.kind(i+2) == '(' && r.kind(r.after(i+2)) != tokMember: // the same function
			i = r.after(i + 2)
		case (k == tokMember || k == tokScope) && r.kind(i+1) == tokWord:
			if w := r.word(i + 1); w != "await" {
				b.WriteString("." + strings.TrimPrefix(w, "$"))
			}
			i += 2
		case k == tokScope && r.kind(i+1) == '<':
			i = r.angles(i+1, end)
		case k == '(':
			b.WriteString("()")
			i = r.after(i)
		case k == '[' && !r.t[i].first:
			b.WriteString("[]")
			i = r.after(i)
		case k == '?' && r.lang == "rust", k == '!' && r.lang == "typescript" && r.kind(i+1) == tokMember, k == tokMember && r.kind(i+1) == '(':
			i++
		case k == '<':
			next := r.angles(i, end)
			if next == i || r.kind(next) != '(' {
				return b.String(), i
			}
			if made, ok := strings.CutPrefix(strings.TrimPrefix(b.String(), "std."), "make_"); ok && (made == "unique" || made == "shared") {
				b.Reset()
				b.WriteString("{new " + made + "_ptr<" + r.typeText(i+1, next-1) + ">}")
				next = r.after(next)
			}
			i = next
		default:
			return b.String(), i
		}
	}
	return b.String(), i
}

// value reads what is assigned, from i. It is "" when more than a chain stands there.
func (r *reader) value(i int) string {
	expr, end := r.chain(i, len(r.t))
	switch k := r.kind(end); {
	case k == 0 || k == ';' || k == ',' || k == ')' || k == '}' || k == ']':
	case r.t[end].first && k != tokMember && k != tokOther && k != '?' && k != ':' && k != '(' && k != '*':
	case r.lang == "typescript" && r.word(end) == "as":
		stop := r.typeEnd(end+1, len(r.t))
		return "{" + r.typeText(end+1, stop) + "}"
	default:
		return ""
	}
	return expr
}

// chainStart returns the token at which the chain starts that ends in front of the name
// at i. It goes back over a limited number of parts.
func (r *reader) chainStart(i int) (start int, cut bool) {
	for range maxSteps {
		k := r.kind(i - 1)
		if k != tokMember && k != tokScope {
			return i, false
		}
		j, behind := i-2, false
		for j >= 0 && (r.kind(j) == ')' || r.kind(j) == ']' || r.kind(j) == '!' || r.kind(j) == '?' && r.lang == "rust") {
			if b := r.before(j); b < j {
				j, behind = b, true
			} else if r.kind(j) == ')' || r.kind(j) == ']' {
				return i, true
			}
			j--
		}
		if r.kind(j) == '>' && (k == tokScope || behind) { // Foo<T>::bar, foo<T>().bar
			for n := 0; j > 0 && r.kind(j) != '<' && n < 20; n++ {
				j--
			}
			j--
			if r.kind(j) == tokScope {
				j--
			}
		}
		if r.kind(j) != tokWord {
			if k == tokScope && r.kind(j) != tokWord { // ::name
				return i - 1, false
			}
			return j + 1, true
		}
		i = j
	}
	return i, r.kind(i-1) == tokMember || r.kind(i-1) == tokScope
}

// call adds the call of the name at i, whose arguments open at open, or a reference to
// it when open is negative.
func (r *reader) call(i, open int, kind string) *rawCall {
	start, cut := r.chainStart(i)
	c := rawCall{name: r.word(i), kind: kind, at: r.t[i].start, pos: Span{int(r.t[start].start), int(r.t[i].end)}, splat: true}
	if r.word(start-1) == "new" && r.lang != "rust" {
		c.pos.Start = int(r.t[start-1].start)
		c.new = i-start < 2 || r.kind(i-2) == tokWord && !strings.Contains(r.text(start, i), "(")
	}
	if start < i {
		sep := r.t[i-1]
		recvEnd := sep.start
		if sep.kind == tokScope {
			recvEnd = sep.end
		}
		c.recv = strings.TrimSpace(r.src[r.t[start].start:recvEnd])
		if !cut {
			from := start
			if !c.new && c.pos.Start < int(r.t[start].start) { // new Foo().bar()
				from--
			}
			c.expr, _ = r.chain(from, i-1)
		}
		if start == i-1 { // ::name
			c.recv = ""
		}
	}
	if cut && c.recv == "" {
		c.recv = "..."
	}
	if name, ok := strings.CutPrefix(c.name, `\`); ok || r.lang == "php" && strings.Contains(c.name, `\`) {
		c.name = name
		if n := strings.LastIndexByte(name, '\\'); n >= 0 && r.word(start-1) != "new" {
			c.name, c.recv, c.expr = name[n+1:], name[:n+1], name[:n+1]
		}
	}
	if open >= 0 {
		c.args, c.splat = r.args(open)
		if m := r.t[open].match; m >= 0 {
			c.pos.End = int(r.t[m].end)
		}
	}
	r.addCall(c)
	return &c
}

// construct adds a call of the constructor of the class that is named at i. When maybe
// is set, the name can be that of a field.
func (r *reader) construct(i, open int, maybe bool) {
	before := len(r.calls)
	r.call(i, open, KindCall)
	if len(r.calls) > before {
		r.calls[before].new, r.calls[before].bare = true, maybe
	}
}

// typeWords stand in front of a type or in it and say nothing about its name.
var typeWords = map[string]bool{
	"const": true, "final": true, "static": true, "readonly": true, "volatile": true, "register": true, "extern": true, "struct": true,
	"enum": true, "union": true, "unsigned": true, "signed": true, "long": true, "short": true, "mut": true, "dyn": true, "impl": true,
	"private": true, "public": true, "protected": true, "internal": true, "override": true, "abstract": true, "virtual": true,
	"inline": true, "constexpr": true, "typename": true, "ref": true, "out": true, "in": true, "params": true, "scoped": true,
	"transient": true, "sealed": true, "async": true, "unsafe": true, "pub": true, "crate": true, "typeof": true, "keyof": true,
	"mutable": true, "explicit": true, "synchronized": true, "native": true, "partial": true, "new": true, "required": true, "thread_local": true,
}

// angles returns the token behind the type arguments that open at i, or i when there
// are none.
func (r *reader) angles(i, end int) int {
	if r.kind(i) != '<' {
		return i
	}
	depth := 0
	for n := i; n < min(end, i+60, len(r.t)); n++ {
		switch r.kind(n) {
		case '<':
			depth++
		case '>':
			if depth--; depth == 0 {
				return n + 1
			}
		case tokWord, ',', tokMember, tokScope, '?', '&', '*', ':', tokNumber:
		case tokQuote, tokFat, tokOther, '=', '#':
			if !r.js || r.kind(n) == tokOther && r.text(n, n+1) != "|" {
				return i
			}
		case '[', '(', '{':
			if r.kind(n) != '[' && !r.js && r.lang != "rust" {
				return i
			}
			n = r.after(n) - 1
		case tokResult:
			if r.lang != "rust" {
				return i
			}
		default:
			return i
		}
	}
	return i
}

// typeEnd returns the token behind the type that starts at i, or i when none does.
func (r *reader) typeEnd(i, end int) int {
	n := i
	end = min(end, len(r.t))
	for n < end && (r.kind(n) == tokWord && typeWords[r.word(n)] || r.kind(n) == '&' || r.kind(n) == '*' && r.lang == "rust" || r.kind(n) == '?' || r.kind(n) == tokScope ||
		r.kind(n) == '@') {
		if r.kind(n) == '@' { // an annotation
			n++
			if r.kind(n+1) == '(' {
				n = r.after(n+1) - 1
			}
		}
		n++
	}
	if n >= end || r.kind(n) != tokWord || notType[r.word(n)] {
		return i
	}
	n++
	for n < end {
		switch k := r.kind(n); {
		case (k == tokMember || k == tokScope) && r.kind(n+1) == tokWord:
			n += 2
			continue
		case k == '<':
			if next := r.angles(n, end); next > n {
				n = next
				continue
			}
		case k == '[' && (r.after(n) == n+2 || r.lang == "python"):
			n = r.after(n)
			continue
		case k == '*' || k == '&' || k == '?' && r.kind(n+1) != tokMember || k == tokOther && r.text(n, n+1) == "&&":
			if r.lang != "rust" && r.lang != "java" && r.lang != "php" && !r.js {
				n++
				continue
			}
		case k == tokOther && r.text(n, n+1) == "..." && r.lang == "java":
			n++
			continue
		case k == tokOther && r.text(n, n+1) == "|" && (r.js || r.lang == "php" || r.lang == "python"):
			if next := r.typeEnd(n+1, min(end, n+20)); next > n+1 && n < i+60 {
				n = next
				continue
			}
		case k == tokWord && r.c && r.word(n) == "const":
			n++
			continue
		}
		return n
	}
	return n
}

// notType are words that start a statement or an expression in the place of a type.
var notType = map[string]bool{
	"return": true, "else": true, "case": true, "goto": true, "throw": true, "new": true, "delete": true, "using": true, "typedef": true,
	"await": true, "yield": true, "co_return": true, "co_await": true, "co_yield": true, "package": true, "import": true, "namespace": true,
	"if": true, "for": true, "while": true, "do": true, "switch": true, "try": true, "catch": true, "finally": true, "assert": true, "break": true,
	"continue": true, "default": true, "instanceof": true, "is": true, "not": true, "and": true, "or": true, "class": true, "interface": true,
	"from": true, "where": true, "select": true, "operator": true, "template": true, "sizeof": true, "with": true, "function": true, "extends": true,
	"implements": true, "throws": true, "this": true, "super": true, "echo": true, "print": true, "as": true, "let": true, "var": false,
}

// typeText returns the type in the tokens i to end without the words in front of it.
func (r *reader) typeText(i, end int) string {
	for i < end && (r.kind(i) != tokWord || typeWords[r.word(i)]) {
		if r.kind(i) == '@' {
			i++
			if r.kind(i+1) == '(' {
				i = r.after(i+1) - 1
			}
		} else if r.kind(i) != tokWord && r.kind(i) != '&' && r.kind(i) != '*' && r.kind(i) != '?' && r.kind(i) != tokScope {
			break
		}
		i++
	}
	return strings.Join(strings.Fields(r.text(i, end)), " ")
}

// routeNames returns the names of the functions that are written in the declaration of
// their route, by its line.
func (r *reader) routeNames() map[int]string {
	names := map[int]string{}
	for _, route := range r.f.Scan.Routes {
		if h := route.HandlerRef(); h.Inline {
			names[route.Line] = h.Name
		}
	}
	return names
}

// A file that is a test by its own name declares no route of the application.
func isTestName(path string) bool {
	return isTestPath(path[strings.LastIndexByte(path, '/')+1:])
}

func isTestPath(path string) bool {
	return reTestPath.MatchString(path) || reTestName.MatchString(path)
}

// newFile prepares what every reader needs of a file.
func newFile(path, content string) *FileInfo {
	f := &FileInfo{Path: path, Content: content, Lang: sourceintel.LanguageOfFile(path, content), Test: isTestPath(path)}
	f.Masked = sourceintel.Mask(f.Lang, content, true)
	f.lines = lineStarts(content)
	if !isTestName(path) {
		f.Scan = sourceintel.ScanFile(path, content)
		f.scanRoutes()
	}
	return f
}
