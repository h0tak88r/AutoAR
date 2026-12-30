package codegraph

import (
	"cmp"
	"slices"
	"strings"
)

// taintParts is what a statement does with names. It is read when a run first comes to
// the statement. Places are those in taintStmt.toks.
type taintParts struct {
	ready   bool
	uses    []taintUse
	calls   []taintCall // inner ones first
	assigns []taintAssign
	results [][2]int32 // what a return gives back, one range for each result
	sources []taintAt
	places  []taintAt // sinks that are no call
	arm     bool      // the arm of a match, whose names get what is matched
	cleans  []taintAt // sanitizers that are no call
	// The parts in which a value only decides, and for each token the smallest one that has
	// it, from 1. Both are empty when there is none.
	parts [][2]int32
	part  []int32
}

// taintUse is a name that is read, with its fields: a.b.c. What stands for the object of
// a method is this in every language.
type taintUse struct {
	from, to int32
	path     string
	whole    string   // the key under which the state has what is in its fields
	only     [2]int32 // see taintStmt.only
}

type taintCall struct {
	from  int32 // where the chain in front of the name starts
	name  int32
	close int32
	args  []taintArg
	recv  string // the path in front of the name, "" when it is no path
	fills string // what its arguments are put into: a for a.add(b), and for each add in a.add(b).add(c)
	plain bool   // it is called on no object: a function, or one of a module or a class
	call  *Call  // of the index, nil when it does not have it
	sink  *taintHit
	clean *taintHit
}

type taintArg struct {
	from, to int32
	key      string // name = value
	path     string // it is just this name
	out      bool   // it is given to be written to
	spread   bool   // all that is in it
}

type taintTarget struct {
	from, to int32
	path     string
	into     bool // it keeps what it holds: a[i] = b
	declared bool
	whole    bool // good in the whole function: var of JavaScript
}

type taintAssign struct {
	targets  []taintTarget
	from, to int32 // the value, nothing for a name that is declared without one, -1 for the arm of a match
	keeps    bool  // += and its like
	first    bool  // it runs in front of the calls: a loop with its body, the arm of a match
	inside   bool  // and its names are only good in the statement
}

// taintAt is a place of a pattern in the statement, and the range in which a value counts.
type taintAt struct {
	hit      *taintHit
	at       int32
	from, to int32
}

func (u *taintUnit) tok(s *taintStmt, p int32) int {
	if p < 0 || int(p) >= len(s.toks) {
		return -1
	}
	return int(s.toks[p])
}

func (u *taintUnit) kindAt(s *taintStmt, p int32) byte   { return u.file.kind(u.tok(s, p)) }
func (u *taintUnit) wordAt(s *taintStmt, p int32) string { return u.file.word(u.tok(s, p)) }
func (u *taintUnit) textAt(s *taintStmt, p int32) string {
	if i := u.tok(s, p); i >= 0 {
		return u.file.text(i)
	}
	return ""
}

// other returns the place of the other end of a bracket or a quote, or p.
func (u *taintUnit) other(s *taintStmt, p int32) int32 {
	if m := u.file.t[u.tok(s, p)].match; m >= 0 {
		if q := s.position(m); q >= 0 {
			return int32(q)
		}
	}
	return p
}

// parse reads the parts of a statement.
func (u *taintUnit) parse(n int32) *taintStmt {
	s := &u.stmts[n]
	if s.ready {
		return s
	}
	s.ready = true
	end := int32(len(s.toks))
	if u.id < 0 && taintNoCode[s.lead] && !(s.lead == "using" && slices.ContainsFunc(s.toks, func(t int32) bool { return u.file.t[t].kind == '=' })) {
		return s
	}
	u.readParts(s)
	u.readUses(s)
	u.readCalls(s, n)
	for p := int32(0); p < end; p++ {
		u.readAssign(s, p)
	}
	u.readDeclared(s)
	u.readLoops(s)
	// What is written to is not read.
	s.uses = slices.DeleteFunc(s.uses, func(use taintUse) bool {
		return slices.ContainsFunc(s.assigns, func(a taintAssign) bool {
			return !a.keeps && slices.ContainsFunc(a.targets, func(t taintTarget) bool { return t.from == use.from })
		})
	})
	u.readArrows(s)
	for i := range s.closures {
		u.behind(s, &s.closures[i])
	}
	u.readResults(s)
	u.readHits(s)
	slices.SortStableFunc(s.calls, func(a, b taintCall) int { return cmp.Compare(a.close, b.close) })
	for i := range s.calls {
		c := &s.calls[i]
		if c.plain || !reTaintFills.MatchString(u.wordAt(s, c.name)) {
			continue
		}
		if c.recv != "" && c.recv != "this" {
			c.fills = c.recv
		} else if n, ok := slices.BinarySearchFunc(s.calls, c.name-2, func(c taintCall, close int32) int { return cmp.Compare(c.close, close) }); ok {
			c.fills = s.calls[n].fills
		}
	}
	return s
}

// taintNoCode are words that start a line outside of functions which only names things.
var taintNoCode = words("import from use using package namespace require require_relative include include_once require_once mod extern")

// root returns the name that starts a path, "" when it is none of a variable.
func (u *taintUnit) root(w string) string {
	switch lang := u.file.f.Lang; {
	case u.self != "" && w == u.self:
		return "this"
	case lang == "go", lang == "c":
		return w
	case objectWord(lang, w) != "":
		return "this"
	case lang == "php":
		if !strings.HasPrefix(w, "$") {
			return ""
		}
		return w[1:]
	case lang == "ruby" && w[0] == '@':
		return "this." + strings.TrimLeft(w, "@")
	}
	return w
}

// path reads the name with its fields that starts at p. method is the place of the last
// name when it is called, else -1.
func (u *taintUnit) path(s *taintStmt, p int32) (path string, to, method int32) {
	const maxParts = 8
	method = -1
	for parts := 0; ; parts++ {
		w := u.wordAt(s, p)
		if w == "" {
			return path, p, -1
		}
		if u.opensCall(s, p) >= 0 {
			to = max(p-1, 0) // in front of the dot
			if path == "" {
				to = p
			}
			return path, to, p
		}
		if parts < maxParts && len(path)+len(w) < maxNameBytes {
			if path == "" {
				if path = u.root(w); path == "" {
					return "", p + 1, -1
				}
			} else {
				path += "." + strings.TrimPrefix(w, "$")
			}
		}
		p++
		for u.kindAt(s, p) == '[' { // a["b"] is a.b
			key := u.key(s, p)
			if key == "" {
				return path, p, -1
			}
			path += "." + key
			p += 4
		}
		if k := u.kindAt(s, p); (k == '?' || k == '!') && u.kindAt(s, p+1) == tokMember { // of Rust and TypeScript
			p++
		}
		if k := u.kindAt(s, p); k != tokMember && k != tokScope || u.kindAt(s, p+1) != tokWord {
			return path, p, -1
		}
		p++
	}
}

// key returns the text in ["text"] when it is like a name.
func (u *taintUnit) key(s *taintStmt, p int32) string {
	if u.kindAt(s, p+1) != tokQuote || u.kindAt(s, p+2) != tokQuote || u.kindAt(s, p+3) != ']' {
		return ""
	}
	key := u.file.f.Content[u.file.t[u.tok(s, p+1)].end:u.file.t[u.tok(s, p+2)].start]
	if key == "" || len(key) > 40 {
		return ""
	}
	for i := range len(key) {
		if !isWordByte(key[i]) && key[i] != '-' {
			return ""
		}
	}
	return key
}

// opensCall returns the bracket of the call whose name is at p, -1 when it is none.
func (u *taintUnit) opensCall(s *taintStmt, p int32) int32 {
	q := p + 1
	if u.kindAt(s, q) == '!' && u.file.f.Lang == "rust" {
		if q++; u.kindAt(s, q) == '[' {
			return q
		}
	}
	if u.kindAt(s, q) == tokScope && u.kindAt(s, q+1) == '<' {
		q++
	}
	if u.kindAt(s, q) == '<' && u.file.f.Lang != "go" { // f<T>(a)
		depth := 0
		for n := q; n < q+30; n++ {
			switch u.kindAt(s, n) {
			case '<':
				depth++
			case '>':
				depth--
			case tokWord, ',', tokMember, tokScope, '[', ']', '?', '*', '&':
			default:
				return -1
			}
			if depth == 0 {
				q = n + 1
				break
			}
		}
	}
	if u.kindAt(s, q) != '(' || u.file.f.Lang == "ruby" && !u.file.touches(u.tok(s, q)) {
		return -1
	}
	return q
}

func (u *taintUnit) readUses(s *taintStmt) {
	lang := u.file.f.Lang
	for p := int32(0); int(p) < len(s.toks); p++ {
		if u.kindAt(s, p) != tokWord {
			continue
		}
		prev, next := u.kindAt(s, p-1), u.kindAt(s, p+1)
		if prev == tokMember || prev == tokScope && p > 1 && u.kindAt(s, p-2) == tokWord {
			continue
		}
		listed := prev == '(' || prev == ',' || prev == '{'
		switch {
		case next == ':' && listed && lang != "python", next == '=' && listed && lang == "python": // a: b and f(a=b)
			continue
		case lang == "ruby" && (prev == ':' && u.file.touches(u.tok(s, p)) || next == ':' && u.file.touches(u.tok(s, p+1))): // :a and a:
			continue
		}
		path, to, _ := u.path(s, p)
		if path != "" {
			s.uses = append(s.uses, taintUse{from: p, to: to, path: path, whole: path + ".*", only: s.only(p)})
			p = max(to-1, p)
		}
	}
}

// only returns the part of the statement out of which a value at p does not get: what
// decides or selects another value is no value that is handed on.
func (s *taintStmt) only(p int32) [2]int32 {
	if len(s.part) > 0 && s.part[p] > 0 {
		return s.parts[s.part[p]-1]
	}
	return [2]int32{0, int32(len(s.toks))}
}

// taintTernary are the languages with a ? b : c.
var taintTernary = map[string]bool{"javascript": true, "typescript": true, "java": true, "csharp": true, "php": true, "c": true, "cpp": true, "ruby": true}

// readParts finds the parts of a statement in which a value only decides: the condition of
// a ? b : c, both sides of a comparison, and what is in the brackets of a[...].
func (u *taintUnit) readParts(s *taintStmt) {
	lang := u.file.f.Lang
	end := int32(len(s.toks))
	add := func(from, to int32) {
		if from < to {
			s.parts = append(s.parts, [2]int32{from, to})
		}
	}
	loops := map[int32]bool{} // brackets in which the next in is the one of a for
	for p := range end {
		k, w, up := u.kindAt(s, p), u.wordAt(s, p), u.file.t[u.tok(s, p)].up
		switch {
		case k == '[' && u.file.touches(u.tok(s, p)):
			if prev := u.kindAt(s, p-1); prev == tokWord || prev == ')' || prev == ']' {
				to := u.other(s, p)
				if to == p {
					to = end
				}
				add(p+1, to)
			}
		case k == '?' && taintTernary[lang] && (lang == "ruby" || u.kindAt(s, p+1) != ':'):
			add(u.side(s, p, -1, true), p)
		case k == '!' && (!u.file.touches(u.tok(s, p)) || strings.IndexByte("a)]", u.kindAt(s, p-1)) < 0), w == "not" && (lang == "python" || lang == "ruby"):
			add(p+1, u.side(s, p, 1, false))
		case w == "for":
			loops[up] = true
			if u.kindAt(s, p+1) == '(' {
				loops[int32(u.tok(s, p+1))] = true
			}
		case w == "in" && loops[up]:
			delete(loops, up)
		case w == "if" && p > 0 && lang == "python": // a if b else c, and a for a in b if c
			add(p+1, u.side(s, p, 1, true))
		case w == "if" && p > 0 && lang == "rust" && u.wordAt(s, p+1) != "let":
			if to := u.find(s, p+1, end, '{'); to > 0 {
				add(p+1, to)
			}
		case u.compares(s, p):
			left, right := p, p
			if u.wordAt(s, p-1) == "not" { // a not in b
				left--
			}
			if u.wordAt(s, p+1) == "not" || u.kindAt(s, p+1) == '=' { // a is not b, and !== is read as != and =
				right++
			}
			add(u.side(s, left, -1, false), left)
			add(right+1, u.side(s, right, 1, false))
		}
	}
	if len(s.parts) == 0 {
		return
	}
	slices.SortStableFunc(s.parts, func(a, b [2]int32) int { return cmp.Compare(b[1]-b[0], a[1]-a[0]) })
	s.part = make([]int32, end)
	for n, r := range s.parts {
		for p := r[0]; p < r[1]; p++ {
			s.part[p] = int32(n + 1)
		}
	}
}

// taintCompares are the words that compare, by language.
var taintCompares = map[string]map[string]bool{"python": words("in is"), "javascript": words("in instanceof"), "typescript": words("in instanceof"),
	"java": words("instanceof"), "php": words("instanceof"), "csharp": words("is")}

// compares reports whether the token at p compares two values.
func (u *taintUnit) compares(s *taintStmt, p int32) bool {
	switch k := u.kindAt(s, p); k {
	case tokWord:
		return taintCompares[u.file.f.Lang][u.wordAt(s, p)]
	case tokOther:
		w := u.textAt(s, p)
		return w == "==" || w == "===" || w == "!=" || w == "<=" || w == ">=" || w == "=~"
	case '<', '>': // with a space on both sides: no type, no tag and no shift
		prev := u.kindAt(s, p-1)
		return p > 0 && int(p)+1 < len(s.toks) && prev != '}' && prev != tokQuote && !u.file.touches(u.tok(s, p)) && !u.file.touches(u.tok(s, p+1))
	}
	return false
}

// taintEnds are words that no side of a comparison goes over.
var taintEnds = words("and or not if else elif elsif unless while until for return yield throw raise echo print case when then do in of is instanceof")

// side returns where the side of an operator at p ends, in front of it with step -1 and
// behind it with 1. The condition of a ? b : c can have comparisons in it.
func (u *taintUnit) side(s *taintStmt, p, step int32, condition bool) int32 {
	q := p + step
	for ; q >= 0 && int(q) < len(s.toks); q += step {
		stop := false
		switch k := u.kindAt(s, q); k {
		case '(', '[', '{', ')', ']', '}', tokQuote:
			m := u.other(s, q)
			stop = m == q || (m > q) != (step > 0) || k == '{' && !condition
			if !stop {
				q = m
			}
		case ',', ';', ':', '=', tokFat, tokResult:
			stop = true
		case '?':
			stop = u.file.f.Lang != "rust"
		case tokOther:
			w := u.textAt(s, q)
			compares := u.compares(s, q)
			stop = !condition && (compares || w == "&&" || w == "||" || w == "??") || !compares && strings.HasSuffix(w, "=")
		case '<', '>':
			stop = !condition && u.compares(s, q)
		case tokWord:
			w := u.wordAt(s, q)
			stop = taintEnds[w] && !(condition && (w == "and" || w == "or" || w == "not" || taintCompares[u.file.f.Lang][w]))
		}
		if stop {
			break
		}
	}
	if step < 0 {
		return q + 1
	}
	return min(q, int32(len(s.toks)))
}

// chainFrom returns where the chain starts that ends with the name at p.
func (u *taintUnit) chainFrom(s *taintStmt, p int32) int32 {
	for {
		if k := u.kindAt(s, p-1); k != tokMember && k != tokScope {
			break
		}
		q := p - 2
		for k := u.kindAt(s, q); k == ')' || k == ']' || k == '?' || k == '!'; k = u.kindAt(s, q) {
			if k == ')' || k == ']' {
				if m := u.other(s, q); m == q {
					return p
				} else if q = m - 1; k == ')' && u.kindAt(s, q) != tokWord && u.kindAt(s, q) != ')' && u.kindAt(s, q) != ']' {
					return m // (a + b).c()
				}
				continue
			}
			q--
		}
		if u.kindAt(s, q) == '>' { // Foo<T>::new
			for n := 0; n < 30 && q > 0 && u.kindAt(s, q) != '<'; n++ {
				q--
			}
			if q--; u.kindAt(s, q) == tokScope {
				q--
			}
		}
		switch u.kindAt(s, q) {
		case tokWord:
			p = q
		case tokQuote: // "a".join(b)
			return u.other(s, q)
		default:
			return p - 1
		}
	}
	if u.wordAt(s, p-1) == "new" {
		p--
	}
	return max(p, 0)
}

// call returns the call of the index that ends at an offset and has a name.
func (tf *taintFile) call(end int32, name string) *Call {
	if tf.graph == nil {
		tf.graph = map[int32][]int32{}
		all := tf.ix.Calls
		n, _ := slices.BinarySearchFunc(all, tf.f.Path, func(c Call, file string) int { return strings.Compare(c.File, file) })
		for ; n < len(all) && all[n].File == tf.f.Path; n++ {
			if all[n].Kind == KindCall {
				tf.graph[int32(all[n].Pos.End)] = append(tf.graph[int32(all[n].Pos.End)], int32(n))
			}
		}
	}
	for _, n := range tf.graph[end] {
		if c := &tf.ix.Calls[n]; c.Name == name {
			return c
		}
	}
	return nil
}

func (u *taintUnit) readCalls(s *taintStmt, n int32) {
	tf := u.file
	for p := range int32(len(s.toks)) {
		w := u.wordAt(s, p)
		if w == "" || taintControl[w] || taintDefines[w] {
			continue
		}
		if taintDefines[u.wordAt(s, p-1)] {
			continue // the name of a function in a function
		}
		open := u.opensCall(s, p)
		if open < 0 {
			if tf.f.Lang == "ruby" {
				u.bareCall(s, p, w)
			}
			continue
		}
		last := u.other(s, open)
		if last <= open {
			last = int32(len(s.toks)) - 1
		}
		call := tf.call(tf.t[u.tok(s, last)].end, strings.TrimPrefix(w[strings.LastIndexByte(w, '\\')+1:], "$"))
		u.addCall(s, taintCall{name: p, close: last, args: u.args(s, open+1, last), call: call})
	}
}

// addCall adds a call and reads what stands in front of its name.
func (u *taintUnit) addCall(s *taintStmt, c taintCall) {
	c.from = u.chainFrom(s, c.name)
	c.recv = u.receiver(s, c.from, c.name)
	c.plain = c.from == c.name || u.kindAt(s, c.name-1) == tokScope || u.file.module(c.recv)
	s.calls = append(s.calls, c)
}

// taintClasses are the languages in which a name such as Files is one of a class.
var taintClasses = map[string]bool{"java": true, "csharp": true, "python": true, "ruby": true, "javascript": true, "typescript": true}

// module reports whether a name is one of a module or a class, which holds no value.
func (tf *taintFile) module(name string) bool {
	if name == "" || name == "this" || strings.Contains(name, ".") {
		return false
	}
	for _, n := range tf.ix.tables.aliases[tf.ix.tables.files[tf.f.Path]][name] {
		if im := &tf.f.Imports[n]; im.Name == "" || im.Name == "default" || im.module {
			return true
		}
	}
	if !taintClasses[tf.f.Lang] || name[0] < 'A' || name[0] > 'Z' || name == strings.ToUpper(name) {
		return false
	}
	return tf.f.Lang != "csharp" || !tf.property(name)
}

// property reports whether a file of C# declares a name as a property or a field.
func (tf *taintFile) property(name string) bool {
	if tf.properties == nil {
		tf.properties = map[string]bool{}
		for i := range tf.t {
			w := tf.word(i)
			if w == "" || w[0] < 'A' || w[0] > 'Z' {
				continue
			}
			typed := tf.kind(i-1) == tokWord && !taintTypes[tf.word(i-1)] || strings.IndexByte(">]?", tf.kind(i-1)) >= 0
			if next := tf.kind(i + 1); typed && (next == '{' || next == '=' || next == ';' || next == tokFat) {
				tf.properties[w] = true
			}
		}
	}
	return tf.properties[name]
}

// taintTypes are words of C# in front of the name of a type.
var taintTypes = words("class struct interface enum record namespace new using return is as")

// receiver returns the path in front of the name of a call.
func (u *taintUnit) receiver(s *taintStmt, from, name int32) string {
	if i := slices.IndexFunc(s.uses, func(use taintUse) bool { return use.from == from }); i >= 0 && s.uses[i].to == name-1 {
		return s.uses[i].path
	}
	return ""
}

// bareCall adds a call of Ruby that has no brackets, when the index knows it.
func (u *taintUnit) bareCall(s *taintStmt, p int32, w string) {
	tf := u.file
	first := u.kindAt(s, p+1)
	if p+1 < int32(len(s.toks)) && first != tokWord && first != tokQuote && first != tokNumber && first != ':' && first != '[' {
		if c := tf.call(tf.t[u.tok(s, p)].end, w); c != nil {
			u.addCall(s, taintCall{name: p, close: p, call: c})
		}
		return
	}
	end := u.bareEnd(s, p+1)
	if c := tf.call(tf.t[u.tok(s, end-1)].end, w); c != nil {
		u.addCall(s, taintCall{name: p, close: end - 1, args: u.args(s, p+1, end), call: c})
	}
}

// bareEnd returns where the arguments of a call without brackets end.
func (u *taintUnit) bareEnd(s *taintStmt, p int32) int32 {
	for ; int(p) < len(s.toks); p++ {
		switch u.kindAt(s, p) {
		case '(', '[', '{':
			p = u.other(s, p)
		case ')', ']', '}':
			return p
		case tokWord:
			if endsArgs[u.wordAt(s, p)] {
				return p
			}
		}
	}
	return p
}

// args reads the arguments between two places.
func (u *taintUnit) args(s *taintStmt, from, to int32) []taintArg {
	var args []taintArg
	lang := u.file.f.Lang
	for _, r := range u.split(s, from, to, false) {
		a := taintArg{from: r[0], to: r[1]}
		if u.kindAt(s, r[0]) == tokWord {
			if k := u.kindAt(s, r[0]+1); k == '=' && lang == "python" || k == ':' && (lang == "ruby" || lang == "csharp" || lang == "php") {
				a.key = u.wordAt(s, r[0])
				a.from += 2
			}
		}
		p := a.from
		switch u.textAt(s, p) {
		case "*", "**", "...":
			a.spread = lang != "c" && lang != "cpp" && lang != "go" && lang != "rust"
			p++
		case "&":
			a.out = lang == "go" || lang == "c" || lang == "cpp" || lang == "rust" && u.wordAt(s, p+1) == "mut"
			if p++; u.wordAt(s, p) == "mut" {
				p++
			}
		case "out", "ref":
			if a.out = lang == "csharp" && u.kindAt(s, p+1) == tokWord; a.out {
				if p++; u.kindAt(s, p+1) == tokWord { // out var a
					p++
				}
			}
		}
		if u.kindAt(s, p) == tokWord {
			if path, end, method := u.path(s, p); end == a.to && method < 0 {
				a.path = path
			}
		}
		args = append(args, a)
	}
	return args
}

// split returns the ranges between the commas from from to to. With types the commas in
// angle brackets do not count.
func (u *taintUnit) split(s *taintStmt, from, to int32, types bool) [][2]int32 {
	var parts [][2]int32
	start, angle := from, 0
	for p := from; p < to; p++ {
		switch u.kindAt(s, p) {
		case '(', '[', '{', tokQuote:
			p = min(max(u.other(s, p), p), to-1)
		case '<':
			angle++
		case '>':
			angle--
		case ',':
			if types && angle > 0 {
				continue
			}
			if start < p {
				parts = append(parts, [2]int32{start, p})
			}
			start = p + 1
		}
	}
	if start < to {
		parts = append(parts, [2]int32{start, to})
	}
	return parts
}

// assignment tells what the token at p is: 0 for none, = for one that replaces the value,
// + for one that keeps it. from is where the operator starts.
func (u *taintUnit) assignment(s *taintStmt, p int32) (how byte, from int32) {
	touches := func(p int32) bool { return p > 0 && u.tok(s, p-1)+1 == u.tok(s, p) && u.file.touches(u.tok(s, p)) }
	switch k := u.kindAt(s, p); k {
	case '=':
		if touches(p) {
			switch prev := u.textAt(s, p-1); prev {
			case "!=": // of !==
				return 0, p
			case "<<", ".":
				return '+', p - 1
			}
		}
		return '=', p
	case tokOther:
		w := u.textAt(s, p)
		switch w {
		case ":=":
			return '=', p
		case "==", "===", "!=", "<=", ">=":
			return 0, p
		}
		if strings.HasSuffix(w, "=") {
			for from = p; touches(from) && strings.Contains("*/", u.textAt(s, from-1)); from-- { // **= and //=
			}
			return '+', from
		}
	}
	return 0, p
}

// taintPairs are the languages in which a, b = c, d fills both names.
var taintPairs = map[string]bool{"go": true, "python": true, "ruby": true}

// readAssign adds the assignment whose operator is at p.
func (u *taintUnit) readAssign(s *taintStmt, p int32) {
	how, op := u.assignment(s, p)
	if how == 0 {
		return
	}
	lang := u.file.f.Lang
	up := u.file.t[u.tok(s, p)].up
	nested := up >= 0 && s.position(up) >= 0
	if nested && lang == "python" && u.textAt(s, p) != ":=" { // f(a=b)
		return
	}
	pairs := taintPairs[lang] && !nested
	from := op
	for from > 0 {
		q := from - 1
		k := u.kindAt(s, q)
		if k == ')' || k == ']' || k == '}' || k == tokQuote {
			m := u.other(s, q)
			if k == ')' && taintControl[u.wordAt(s, m-1)] { // if (a) b = c
				break
			}
			if m < q {
				from = m
				continue
			}
		}
		if k == '(' || k == '[' || k == '{' || k == ';' || k == ',' && !pairs {
			if k != ',' || !u.inAngles(s, q) {
				break
			}
		}
		if a, _ := u.assignment(s, q); a != 0 {
			break
		}
		if w := u.textAt(s, q); w == "&&" || w == "||" {
			break
		}
		from = q
	}
	end := p + 1
	for end < int32(len(s.toks)) {
		k := u.kindAt(s, end)
		if k == '(' || k == '[' || k == '{' || k == tokQuote {
			end = max(u.other(s, end), end) + 1
			continue
		}
		if k == ')' || k == ']' || k == '}' || k == ';' || k == ',' && !pairs {
			break
		}
		if w := u.wordAt(s, end); lang == "ruby" && (w == "if" || w == "unless") && end > p+1 {
			break
		}
		end++
	}
	declared, whole := lang == "go" && u.textAt(s, p) == ":=", false
	if from > 0 && u.kindAt(s, from-1) == ',' && !pairs { // let a = 1, b = 2
		first := int32(0)
		if nested {
			first = int32(s.position(up)) + 1
		}
		last := first
		for last < from && u.kindAt(s, last) != ',' && u.kindAt(s, last) != '=' {
			last = max(u.other(s, last), last) + 1
		}
		for _, t := range u.targets(s, first, min(last, from), 0) {
			declared, whole = declared || t.declared, whole || t.whole
		}
	}
	targets := func(from, to int32) []taintTarget {
		out := u.targets(s, from, to, 0)
		for i := range out {
			out[i].declared, out[i].whole = out[i].declared || declared, out[i].whole || whole
		}
		return out
	}
	a := taintAssign{targets: targets(from, op), from: p + 1, to: end, keeps: how == '+'}
	// if (a = f()) g(a) has the assignment in front of the call.
	a.first = nested && len(s.kids) == 0 && (s.lead == "if" || s.lead == "while" || s.lead == "elseif") &&
		u.kindAt(s, 1) == '(' && p < u.other(s, 1)
	parts, values := [][2]int32{{from, op}}, [][2]int32{{p + 1, end}}
	if pairs {
		parts, values = u.split(s, from, op, true), u.split(s, p+1, end, false)
	}
	if len(parts) == 1 {
		parts = u.group(s, parts[0], parts)
	}
	if len(values) == 1 {
		values = u.group(s, values[0], values)
	}
	if len(parts) != len(values) || len(parts) < 2 {
		if len(a.targets) > 0 {
			s.assigns = append(s.assigns, a)
		}
		return
	}
	for i, r := range parts {
		one := a
		one.targets, one.from, one.to = targets(r[0], r[1]), values[i][0], values[i][1]
		if len(one.targets) > 0 {
			s.assigns = append(s.assigns, one)
		}
	}
}

// group returns the parts of (a, b) or [a, b], with words such as let in front, else or.
func (u *taintUnit) group(s *taintStmt, r [2]int32, or [][2]int32) [][2]int32 {
	p := r[0]
	for p < r[1] && u.declares(s, p) {
		p++
	}
	if k := u.kindAt(s, p); p < r[1] && (k == '(' || k == '[') && u.other(s, p) == r[1]-1 {
		return u.split(s, p+1, r[1]-1, false)
	}
	return or
}

// inAngles reports whether the comma at p stands in the arguments of a type.
func (u *taintUnit) inAngles(s *taintStmt, p int32) bool {
	depth := 0
	for q := p - 1; q >= max(p-20, 0); q-- {
		switch u.kindAt(s, q) {
		case '>':
			depth++
		case '<':
			if depth--; depth < 0 {
				return true
			}
		case tokWord, ',', tokMember, tokScope, '[', ']', '?', '*':
		default:
			return false
		}
	}
	return false
}

// taintDeclares are words in front of a name that gets a value.
var taintDeclares = words("const let var final static mut ref local my our global nonlocal public private protected internal readonly volatile register auto val if while for foreach else elif elsif elseif until unless switch match case when await async using try return do then and or not select list yield")

// taintLets are those of them that declare the name.
var taintLets = words("const let var val auto final")

// taintTyped are the languages in which a name with its type in front is declared.
var taintTyped = map[string]bool{"java": true, "csharp": true, "c": true, "cpp": true}

// targets returns what is written to in front of an operator.
func (u *taintUnit) targets(s *taintStmt, from, to int32, depth int) []taintTarget {
	lang := u.file.f.Lang
	var out []taintTarget
	if depth > maxSteps {
		return nil
	}
	declared, whole := false, false
	for _, r := range u.split(s, from, to, true) {
		p, end := r[0], r[1]
		for p < end && (p+1 < end && u.declares(s, p) || strings.IndexByte("*&", u.kindAt(s, p)) >= 0 || u.textAt(s, p) == "..." || u.textAt(s, p) == "|") {
			if w := u.wordAt(s, p); taintLets[w] {
				declared, whole = true, w == "var" && (lang == "javascript" || lang == "typescript")
			}
			p++
		}
		if p >= end {
			continue
		}
		deref := p > r[0] && u.kindAt(s, p-1) == '*' && !declared
		if k := u.kindAt(s, p); k == '{' || k == '[' || k == '(' {
			if last := u.other(s, p); last > p && last < end {
				for _, part := range u.split(s, p+1, last, false) {
					a, b := part[0], part[1]
					if n := u.find(s, a, b, '='); n > 0 { // a default value
						b = n
					}
					if n := u.find(s, a, b, ':'); n > 0 && k == '{' {
						a = n + 1
					}
					for _, t := range u.targets(s, a, b, depth+1) {
						t.declared, t.whole = t.declared || declared, whole
						out = append(out, t)
					}
				}
				continue
			}
		}
		if lang == "rust" && (u.find(s, p, end, '(') > 0 || u.find(s, p, end, '{') > 0) { // Some(a), Foo { a, b: c }
			for q := p; q < end; q++ {
				if w, next := u.wordAt(s, q), u.kindAt(s, q+1); w != "" && w[0] >= 'a' && w != "mut" && w != "ref" && next != ':' && next != tokScope && next != '(' && next != '{' {
					out = append(out, taintTarget{from: q, to: q + 1, path: w, declared: true})
				}
			}
			continue
		}
		if lang == "python" || lang == "rust" || lang == "javascript" || lang == "typescript" {
			if n := u.find(s, p, end, ':'); n > 0 { // a: Type
				end = n
			}
		}
		// The last name, behind its type.
		t := taintTarget{from: -1}
		names := 0
		for q := p; q < end; q++ {
			k := u.kindAt(s, q)
			if k == '(' || k == '[' || k == '{' {
				q = max(u.other(s, q), q)
				continue
			}
			if k != tokWord || u.kindAt(s, q-1) == tokMember || u.kindAt(s, q-1) == tokScope {
				continue
			}
			path, last, _ := u.path(s, q)
			names++
			t = taintTarget{from: q, to: last, path: path}
			if q = max(last-1, q); lang == "go" { // var a string
				if end = last; u.kindAt(s, last) == '[' {
					end++
				}
			}
		}
		if t.from < 0 || t.path == "_" || t.to < end && u.kindAt(s, t.to) != '[' {
			t = taintTarget{from: -1} // f(a).b = c fills no name
		}
		t.declared, t.whole = declared || names > 1 && taintTyped[lang], whole
		t.into = t.path != "" && !t.declared && (t.to < end || deref)
		out = append(out, t)
	}
	return out
}

// declares reports whether the word at p only stands in front of a name.
func (u *taintUnit) declares(s *taintStmt, p int32) bool {
	w := u.wordAt(s, p)
	if !taintDeclares[w] {
		return false
	}
	switch u.kindAt(s, p+1) {
	case tokWord, '*', '&', '(', '{':
		return true
	case '[':
		return w == "let" || w == "const" || w == "var" || w == "auto" || w == "for"
	}
	return false
}

// taintNoType are words of C that stand in front of a name and are no type.
var taintNoType = words("delete goto typedef case default co_await co_yield new")

// readDeclared adds the names that a statement declares without a value: var a string,
// let a, char *a, and the one of a catch.
func (u *taintUnit) readDeclared(s *taintStmt) {
	from, end := int32(0), int32(len(s.toks))
	catch := s.lead == "catch" && u.kindAt(s, 1) == '('
	if catch {
		from, end = 2, u.other(s, 1)
	}
	switch lang := u.file.f.Lang; {
	case catch:
	case lang == "go" && s.lead == "var" && u.kindAt(s, 1) == tokWord && len(s.assigns) == 0, s.lead == "let" && (lang == "javascript" || lang == "typescript" || lang == "rust"):
	case (lang == "c" || lang == "cpp") && len(s.kids) == 0 && s.lead != "" && !taintControl[s.lead] && !taintLeaves[s.lead] && !taintNoType[s.lead]:
	default:
		return
	}
	declared := catch
	for _, r := range u.split(s, from, end, true) {
		if u.find(s, r[0], r[1], '=') > 0 || u.find(s, r[0], r[1], tokOther) > 0 {
			continue
		}
		if open := u.find(s, r[0], r[1], '<'); open > 0 && u.kindAt(s, open+1) == '<' { // out << a
			continue
		}
		if t := u.targets(s, r[0], r[1], 0); len(t) == 1 && t[0].path != "" && (declared || t[0].declared) {
			declared, t[0].declared, t[0].into = true, true, false
			s.assigns = append(s.assigns, taintAssign{targets: t})
		}
	}
}

// find returns the first token of a kind between two places and outside of brackets, or 0.
func (u *taintUnit) find(s *taintStmt, from, to int32, kind byte) int32 {
	for p := from; p < to; p++ {
		k := u.kindAt(s, p)
		if k == kind {
			return p
		}
		if k == '(' || k == '[' || k == '{' {
			p = max(u.other(s, p), p)
		}
	}
	return 0
}

// readLoops adds what is filled without an operator: for a in b, with a as b, a << b and
// the arms of a match.
func (u *taintUnit) readLoops(s *taintStmt) {
	lang := u.file.f.Lang
	end := int32(len(s.toks))
	add := func(from, to, value, last int32, inside bool) {
		if t := u.targets(s, from, to, 0); len(t) > 0 && value < last {
			if lang == "rust" {
				for i := range t {
					t[i].declared = true
				}
			}
			s.assigns = append(s.assigns, taintAssign{targets: t, from: value, to: last, inside: inside,
				first: inside || lang != "python" && len(s.kids) == 0})
		}
	}
	for p := range end {
		w := u.wordAt(s, p)
		switch {
		case w == "for" || w == "foreach":
			from, last := p+1, end
			if u.kindAt(s, p+1) == '(' && u.other(s, p+1) > p+1 && lang != "python" && lang != "rust" {
				from, last = p+2, u.other(s, p+1)
			} else if up := u.file.t[u.tok(s, p)].up; up >= 0 && s.position(up) >= 0 { // a comprehension
				last = max(u.other(s, int32(s.position(up))), p)
			}
			for q := from; q < last; q++ {
				w, k := u.wordAt(s, q), u.kindAt(s, q)
				if w == "in" || w == "of" || k == ':' && (lang == "java" || lang == "cpp") {
					if u.find(s, from, last, ';') == 0 {
						stop := last
						if n := u.find(s, q+1, last, ':'); n > 0 && lang == "python" {
							stop = n
						}
						add(from, q, q+1, stop, p > 1 && lang == "python")
					}
					break
				}
				if w == "as" && lang == "php" {
					into := q + 1
					if n := u.find(s, q, last, tokFat); n > 0 {
						add(q+1, n, from, q, false)
						into = n + 1
					}
					add(into, last, from, q, false)
					break
				}
			}
		case lang == "cpp" && w != "" && p > 0 && !taintControl[u.wordAt(s, p-1)] && !taintControl[w]: // std::string a(b), and a{b}
			prev, open := u.kindAt(s, p-1), u.kindAt(s, p+1)
			if (prev == tokWord || prev == '>') && (open == '(' || open == '{') && u.other(s, p+1) == end-1 {
				s.assigns = append(s.assigns, taintAssign{targets: []taintTarget{{from: p, to: p + 1, path: w, declared: true}}, from: p + 2, to: end - 1})
			}
		case w == "instanceof", w == "is" && lang == "csharp": // a is T b
			for q := p + 1; q < end; q++ {
				k := u.kindAt(s, q)
				if k == ')' || k == tokOther {
					break
				}
				if prev := u.kindAt(s, q-1); k == tokWord && (u.wordAt(s, q-1) == "var" || q > p+1 && (prev == tokWord || prev == '>' || prev == ']')) && u.wordAt(s, q) != "var" {
					s.assigns = append(s.assigns, taintAssign{targets: u.targets(s, q, q+1, 0), from: u.side(s, p, -1, false), to: p, first: true})
				}
			}
		case w == "as" && lang == "python" && s.lead == "with":
			from := p
			for from > 1 && (u.kindAt(s, from-1) != ',' || u.file.t[u.tok(s, from-1)].up != u.file.t[u.tok(s, p)].up) {
				from--
			}
			last := p + 1
			for last < end && u.kindAt(s, last) != ',' && u.kindAt(s, last) != ':' {
				last++
			}
			add(p+1, last, from, p, false)
		case u.kindAt(s, p) == tokOther && u.textAt(s, p) == "<<" && lang == "ruby", lang == "cpp" && u.kindAt(s, p) == '<' && u.kindAt(s, p+1) == '<', lang == "go" && u.kindAt(s, p) == '<' && u.textAt(s, p+1) == "-" && p > 0:
			if to := u.first(s, p); to > 0 {
				path, _, _ := u.path(s, 0)
				if path != "" {
					s.assigns = append(s.assigns, taintAssign{targets: []taintTarget{{from: 0, to: to, path: path, into: true}}, from: p + 1, to: end, keeps: true})
				}
			}
		case lang == "cpp" && u.kindAt(s, p) == '>' && u.kindAt(s, p+1) == '>' && u.kindAt(s, p+2) == tokWord: // in >> a
			if path, to, method := u.path(s, p+2); path != "" && method < 0 {
				s.assigns = append(s.assigns, taintAssign{targets: []taintTarget{{from: p + 2, to: to, path: path}}, from: 0, to: p})
			}
		}
	}
	var arm []taintTarget
	if u.blocks[s.block].arms {
		if n := u.find(s, 0, end, tokFat); n > 0 {
			arm = u.targets(s, 0, n, 0)
		}
	} else if h := u.blocks[s.block].header; s.lead == "case" && h >= 0 && (lang == "java" || lang == "csharp" || lang == "python" && u.stmts[h].lead == "match") {
		arm = u.caseNames(s)
	}
	if len(arm) > 0 {
		s.arm = true
		s.assigns = append(s.assigns, taintAssign{targets: arm, from: -1, to: -1, first: true})
	}
}

// taintNoName are words in the pattern of a case that are no name of it.
var taintNoName = words("case when and or not is as if null true false None True False _")

// caseNames returns the names that the pattern of a case fills: String s, and in Python
// each one that is no class, no key and no constant of a module.
func (u *taintUnit) caseNames(s *taintStmt) []taintTarget {
	var out []taintTarget
	python := u.file.f.Lang == "python"
	end := int32(len(s.toks))
	for _, k := range []byte{':', tokResult, tokFat} {
		if n := u.find(s, 0, end, k); n > 0 {
			end = n
		}
	}
	for p := int32(1); p < end; p++ {
		w, prev, next := u.wordAt(s, p), u.kindAt(s, p-1), u.kindAt(s, p+1)
		if w == "if" || w == "when" {
			break
		}
		if w == "" || taintNoName[w] || prev == tokMember || next == tokMember || next == '(' || next == '=' {
			continue
		}
		if python || prev == tokWord && !taintNoName[u.wordAt(s, p-1)] || prev == '>' || prev == ']' {
			out = append(out, taintTarget{from: p, to: p + 1, path: w, declared: true})
		}
	}
	return out
}

// first returns p when the statement starts with a name that goes up to p, else 0.
func (u *taintUnit) first(s *taintStmt, p int32) int32 {
	if u.kindAt(s, 0) != tokWord {
		return 0
	}
	_, to, method := u.path(s, 0)
	if method >= 0 || to != p {
		return 0
	}
	return p
}

// readResults notes what the statement gives back to the caller.
func (u *taintUnit) readResults(s *taintStmt) {
	from, end := int32(0), int32(len(s.toks))
	lang := u.file.f.Lang
	switch {
	case s.inner:
		return
	case s.lead == "return" || s.lead == "yield" && lang != "ruby" || s.lead == "co_return":
		from = 1
		if lang == "ruby" {
			end = u.bareEnd(s, 1)
		}
	case u.expr:
	case s.tail:
		if slices.ContainsFunc(s.kids, func(k int32) bool { return u.blocks[k].closure < 0 }) {
			return
		}
		if u.blocks[s.block].arms {
			from = u.find(s, 0, end, tokFat) + 1
		}
	default:
		return
	}
	if from >= end {
		return
	}
	if parts := u.split(s, from, end, false); len(parts) > 1 && (lang == "go" || lang == "python") {
		s.results = parts
	} else {
		s.results = [][2]int32{{from, end}}
	}
}

// taintEach are the methods that call a function for each element.
var taintEach = words("each forEach for_each each_with_index each_pair each_with_object each_slice each_key each_value times upto downto step loop map flatMap flat_map collect ForEach find_each foreach walk")

// give sets the names of a function at from, and what the call around it hands to it.
func (u *taintUnit) give(s *taintStmt, c *taintClosure, from int32) {
	open := int32(-1)
	for up := u.file.t[u.tok(s, from)].up; up >= 0; up = u.file.t[up].up {
		q := s.position(up)
		if q < 0 {
			break
		}
		if u.file.t[up].kind == '(' {
			open = int32(q)
			break
		}
	}
	c.from, c.to, c.open = from, from, -1
	if open < 1 || u.kindAt(s, open-1) != tokWord || taintControl[u.wordAt(s, open-1)] {
		return
	}
	c.from, c.open = u.chainFrom(s, open-1), open
	c.loops = taintEach[u.wordAt(s, open-1)]
}

// behind finds the arguments behind a function.
func (u *taintUnit) behind(s *taintStmt, c *taintClosure) {
	// Is it called where it stands: function (a) {...}(b), or (function (a) {...})(b)?
	open := int32(-1)
	if c.block {
		open = c.end
	}
	if before := c.to - 1; u.kindAt(s, open) != '(' && c.open < 1 && u.kindAt(s, before) == '(' {
		open = u.other(s, before) + 1
	}
	if u.kindAt(s, open) == '(' {
		c.from, c.args = c.to, u.args(s, open+1, max(u.other(s, open), open+1))
		return
	}
	if c.open < 1 {
		return
	}
	last := u.other(s, c.open)
	if n := u.find(s, max(c.to, c.arrow), last, ','); n > 0 {
		c.after, c.last = n, last
	}
}

// closure adds the function whose body is a block that starts behind the last token of a
// statement. It returns -1 when the block is none of a function.
func (u *taintUnit) closure(n int32) int32 {
	s := &u.stmts[n]
	lang := u.file.f.Lang
	end := int32(len(s.toks))
	if end == 0 {
		return -1
	}
	if lang == "ruby" {
		if u.wordAt(s, end-1) == "do" && s.lead != "while" && s.lead != "until" && s.lead != "for" {
			return u.rubyClosure(n, u.last(n)+1)
		}
		return -1
	}
	if lang == "python" {
		if s.lead != "def" {
			return -1
		}
	}
	c := taintClosure{block: true, arrow: -1, end: end}
	if k := u.kindAt(s, end-1); k == tokFat && lang != "php" && lang != "rust" || k == tokResult && lang == "java" {
		if s.lead == "case" || s.lead == "default" {
			return -1
		}
		params, from := u.arrowNames(s, end-1)
		c.params = params
		u.give(s, &c, from)
		return u.addClosure(s, c)
	}
	if lang == "rust" {
		if t := u.textAt(s, end-1); t == "||" || t == "|" {
			from := end - 1
			for t == "|" && from > 0 && end-from < 40 {
				if from--; u.textAt(s, from) == "|" {
					break
				}
			}
			c.params = u.paramNames(s, from+1, end-1)
			u.give(s, &c, from)
			return u.addClosure(s, c)
		}
	}
	// Back to the brackets with the parameters.
	for p, steps := end-1, 0; p > 0 && steps < 40; p, steps = p-1, steps+1 {
		if k := u.kindAt(s, p); k == ']' || k == '}' {
			p = u.other(s, p)
			continue
		} else if k == '(' || k == '=' || k == '[' || k == '{' {
			break
		} else if k != ')' {
			continue
		}
		open := u.other(s, p)
		if open == p {
			break
		}
		q := open - 1
		name := u.wordAt(s, q)
		if name != "" && taintDefines[u.wordAt(s, q-1)] || u.kindAt(s, q) == '&' {
			q--
		}
		switch {
		case taintDefines[u.wordAt(s, q)], lang == "cpp" && u.kindAt(s, q) == ']', name == "delegate" && lang == "csharp":
			if lang == "go" && u.wordAt(s, q) != "func" {
				break
			}
			c.params = u.paramNames(s, open+1, p)
			if u.kindAt(s, q) == ']' {
				q = u.other(s, q)
			}
			u.give(s, &c, q)
			return u.addClosure(s, c)
		case name != "" && !taintControl[name] && u.kindAt(s, q-1) != tokMember && p == end-1 && (lang == "javascript" || lang == "typescript" || q > 0 && (lang == "java" || lang == "csharp") && u.wordAt(s, q-1) != "new"):
			c.params = u.paramNames(s, open+1, p) // a method of an object or a class in a function
			c.from, c.to = q, q
			return u.addClosure(s, c)
		}
		p = open
	}
	return -1
}

func (u *taintUnit) addClosure(s *taintStmt, c taintClosure) int32 {
	s.closures = append(s.closures, c)
	return int32(len(s.closures) - 1)
}

// rubyClosure adds a block of Ruby whose parameters start at the token bars.
func (u *taintUnit) rubyClosure(n int32, bars int) int32 {
	s := &u.stmts[n]
	end := int32(len(s.toks))
	c := taintClosure{block: true, arrow: -1, from: end, to: end, end: end}
	for i := bars; i < u.skipBars(bars); i++ {
		if w := u.file.word(i); w != "" {
			c.params = append(c.params, []string{w})
		}
	}
	p := end - 1
	if u.kindAt(s, p) == ')' && u.kindAt(s, u.other(s, p)-1) == tokResult { // ->(a) { }
		open := u.other(s, p)
		c.params, c.from, c.to = u.paramNames(s, open+1, p), open-1, open-1
		return u.addClosure(s, c)
	}
	if u.wordAt(s, p) == "do" {
		p--
	}
	if u.kindAt(s, p) == ')' {
		p = u.other(s, p) - 1
	}
	if u.kindAt(s, p) != tokWord { // each_slice 3 do
		for p > 0 && u.kindAt(s, p) != tokWord {
			p--
		}
	}
	if p >= 0 {
		c.from, c.loops = u.chainFrom(s, p), taintEach[u.wordAt(s, p)]
	}
	return u.addClosure(s, c)
}

// arrowNames returns the parameters in front of an arrow, and where they start.
func (u *taintUnit) arrowNames(s *taintStmt, arrow int32) (params [][]string, from int32) {
	p := arrow - 1
	for steps := 0; p > 0 && steps < 30 && u.kindAt(s, p) != ')' && u.kindAt(s, p) != '(' && u.kindAt(s, p) != ',' && u.kindAt(s, p) != '='; steps++ {
		if k := u.kindAt(s, p); k == ']' || k == '}' {
			p = u.other(s, p)
		}
		p--
	}
	if open := int32(-1); p >= 0 && u.kindAt(s, p) == ')' {
		if open = u.other(s, p); open < p {
			from = open
			if w := u.wordAt(s, open-1); w == "async" || w == "fn" {
				from--
			}
			return u.paramNames(s, open+1, p), from
		}
	}
	if w := u.wordAt(s, arrow-1); w != "" {
		return [][]string{{strings.TrimPrefix(w, "$")}}, arrow - 1
	}
	return nil, arrow
}

// paramNames returns the names that each of the parameters between two places fills.
func (u *taintUnit) paramNames(s *taintStmt, from, to int32) [][]string {
	var params [][]string
	lang := u.file.f.Lang
	for _, r := range u.split(s, from, to, true) {
		var names []string
		p, end := r[0], r[1]
		if n := u.find(s, p, end, '='); n > 0 {
			end = n
		}
		switch lang {
		case "go":
			names = append(names, u.wordAt(s, p))
		case "java", "csharp", "c", "cpp":
			for q := end - 1; q >= p; q-- {
				if w := u.wordAt(s, q); w != "" {
					names = append(names, w)
					break
				}
			}
		default:
			if n := u.find(s, p, end, ':'); n > 0 {
				end = n
			}
			for ; p < end; p++ {
				if w := u.wordAt(s, p); w != "" && (p+1 == end || u.kindAt(s, p+1) != ':') && (lang != "php" || w[0] == '$') {
					names = append(names, strings.TrimPrefix(w, "$"))
				}
			}
		}
		params = append(params, names)
	}
	return params
}

// readArrows finds the functions in a statement whose body is an expression.
func (u *taintUnit) readArrows(s *taintStmt) {
	lang := u.file.f.Lang
	for p := range int32(len(s.toks)) {
		k := u.kindAt(s, p)
		var params [][]string
		from := p
		switch {
		case (s.lead == "case" || s.lead == "default") && u.find(s, 0, p+1, k) == p: // it is the one of the case
			continue
		case k == tokFat && (lang == "javascript" || lang == "typescript" || lang == "csharp"), k == tokResult && lang == "java":
			params, from = u.arrowNames(s, p)
		case k == tokFat && lang == "php":
			if params, from = u.arrowNames(s, p); u.wordAt(s, from) != "fn" {
				continue
			}
		case lang == "python" && u.wordAt(s, p) == "lambda":
			colon := u.find(s, p, int32(len(s.toks)), ':')
			if colon == 0 {
				continue
			}
			params = u.paramNames(s, p+1, colon)
		case lang == "rust" && k == tokOther && u.textAt(s, p) == "|":
			prev := u.kindAt(s, p-1)
			if prev != '(' && prev != ',' && prev != '=' && u.wordAt(s, p-1) != "move" {
				continue
			}
			for q := p + 1; q < min(p+40, int32(len(s.toks))); q++ {
				if u.textAt(s, q) == "|" {
					params = u.paramNames(s, p+1, q)
					break
				}
			}
		default:
			continue
		}
		c := taintClosure{params: params, arrow: p}
		if len(params) > 0 && !slices.ContainsFunc(s.closures, func(c taintClosure) bool { return c.block && c.to == from }) {
			u.give(s, &c, from)
			s.closures = append(s.closures, c)
		}
	}
}

// readHits finds the places of the patterns in the statement.
func (u *taintUnit) readHits(s *taintStmt) {
	if len(s.toks) == 0 {
		return
	}
	for role := range u.file.hits {
		hits := u.file.hits[role]
		n, _ := slices.BinarySearchFunc(hits, s.toks[0], func(h taintHit, t int32) int { return cmp.Compare(h.from, t) })
		for ; n < len(hits) && hits[n].from <= s.toks[len(s.toks)-1]; n++ {
			h := &hits[n]
			at := int32(s.position(h.from))
			if at < 0 {
				continue
			}
			to := at + 1
			for int(to) < len(s.toks) && s.toks[to] < h.to {
				to++
			}
			c := u.hitCall(s, at, to)
			if h.line {
				c = -1
			}
			switch {
			case role == taintSources && slices.ContainsFunc(s.assigns, func(a taintAssign) bool {
				return slices.ContainsFunc(a.targets, func(t taintTarget) bool { return t.from <= at && at < t.to })
			}):
			case role == taintSources:
				last := to
				if c >= 0 {
					last = max(last, s.calls[c].close+1)
				}
				s.sources = append(s.sources, taintAt{hit: h, at: at, from: at, to: last})
			case role == taintSinks && c >= 0:
				if s.calls[c].sink == nil {
					s.calls[c].sink = h
				}
			case role == taintSinks:
				from, to := u.sinkRange(s, h, at, to)
				s.places = append(s.places, taintAt{hit: h, at: at, from: from, to: to})
			case c >= 0:
				if s.calls[c].clean == nil {
					s.calls[c].clean = h
				}
			default:
				s.cleans = append(s.cleans, taintAt{hit: h, at: at, to: int32(len(s.toks))})
			}
		}
	}
}

// hitCall returns the call that a pattern from at to to names, -1 when it is none.
func (u *taintUnit) hitCall(s *taintStmt, at, to int32) int {
	name := to - 1
	if u.opensCall(s, name) < 0 { // a regular expression can go on into the arguments
		name = -1
		for p := at; p < to; p++ {
			if u.kindAt(s, p) == tokWord && u.opensCall(s, p) >= 0 {
				if name = p; u.other(s, u.opensCall(s, p)) >= to-1 {
					break
				}
			}
		}
		if name < 0 {
			return -1
		}
	}
	if c := slices.IndexFunc(s.calls, func(c taintCall) bool { return c.name == name }); c >= 0 {
		return c
	}
	// include(a) and its like, which are no calls elsewhere.
	open := u.opensCall(s, name)
	last := u.other(s, open)
	if last <= open {
		return -1
	}
	u.addCall(s, taintCall{name: name, close: last, args: u.args(s, open+1, last)})
	return len(s.calls) - 1
}

// sinkRange returns where a value counts for a sink without brackets: what is assigned to
// it, what stands behind its name as in echo a, or the whole statement.
func (u *taintUnit) sinkRange(s *taintStmt, h *taintHit, at, to int32) (int32, int32) {
	for _, a := range s.assigns {
		if a.from > at && slices.ContainsFunc(a.targets, func(t taintTarget) bool { return t.from <= at && at < t.to }) {
			return a.from, a.to
		}
	}
	if n := u.find(s, to, int32(len(s.toks)), '='); n == to { // f(a).b = c
		return to + 1, int32(len(s.toks))
	}
	if k := u.kindAt(s, to); !h.line && (k == tokWord || k == tokQuote || k == '$') {
		if u.file.f.Lang == "ruby" {
			return to, u.bareEnd(s, to)
		}
		return to, int32(len(s.toks))
	}
	return 0, int32(len(s.toks))
}
