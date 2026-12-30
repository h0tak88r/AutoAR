package codegraph

import (
	"slices"
	"strconv"
	"strings"
)

// classDecl reads the header of a class, or of what holds functions like one.
func (r *reader) classDecl(i int, w, kind string) bool {
	if kind == "impl" {
		return r.implRust(i)
	}
	name, n := "", i+1
	if r.word(n) == "class" || r.word(n) == "struct" { // enum class, record struct
		n++
	}
	if r.kind(n) == tokWord && !(r.js && (r.word(n) == "extends" || r.word(n) == "implements")) {
		name = r.word(n)
		n++
	}
	if r.lang == "cpp" { // class EXPORTED Name final, namespace a::b
		for len(name) <= maxNameBytes && (r.kind(n) == tokWord || r.kind(n) == tokScope || r.kind(n) == '[') {
			if r.kind(n) == '[' {
				n = r.after(n)
				continue
			}
			if r.word(n) != "" && r.word(n) != "final" {
				if r.kind(n-1) == tokScope {
					name += "." + r.word(n)
				} else {
					name = r.word(n)
				}
			}
			n++
		}
	}
	nameTok := n - 1
	if r.lang == "csharp" && kind == "package" {
		for r.kind(n) == tokMember && len(name) <= maxNameBytes {
			name += "." + r.word(n+1)
			n += 2
		}
	}
	if kind == "package" {
		if name == "" || r.kind(n) != '{' && r.kind(n) != ';' {
			return false
		}
		if r.f.Package == "" {
			r.f.Package = dotted(name)
		}
		r.jump = n - 1
		return true
	}
	if next := r.angles(n, len(r.t)); next > n {
		n = next
	}
	var fields []param
	if r.kind(n) == '(' && (w == "record" || r.lang == "csharp" || r.lang == "php" && r.word(i-1) == "new") {
		if w != "class" || r.lang == "csharp" {
			fields = r.params(n)
		}
		n = r.after(n)
	}
	if r.lang == "rust" && kind == KindStruct && r.kind(n) == '(' { // struct Meters(f64);
		n = r.after(n)
	}
	open := -1
	limit := min(n+maxHeadTokens, len(r.t))
	bases := n
scan:
	for ; n < limit; n++ {
		switch r.kind(n) {
		case '{':
			open = n
			break scan
		case ';':
			break scan
		case '(', '[':
			if bases == n && !r.c {
				return false
			}
			n = r.after(n) - 1
		case '}', ')', ']', '=':
			return false
		case tokWord:
			if bases == n && !isBaseWord(r.word(n)) { // struct foo *bar()
				return false
			}
		case ':', '<', '>', ',', tokScope, tokMember, '&', '*', '?', '@', tokOther:
			if bases == n && r.kind(n) != ':' {
				return false
			}
		default:
			return false
		}
	}
	if open < 0 && !(w == "record" && r.kind(n) == ';' || r.lang == "rust" && kind == KindStruct && r.kind(n) == ';') {
		return false
	}
	at, owner, hidden := i, r.top().owner, false // what is in a function or a class can be named there
	if r.top().kind == inFunction {
		owner = ""
	}
	if value := r.js && r.kind(i-1) != 0 && strings.IndexByte("=(,:", r.kind(i-1)) >= 0; name == "" || value {
		b, ok := r.binding(i, 0)
		switch {
		case name != "": // of a value, and visible in itself only when nothing has it under that name
			hidden = !ok || b.hidden || b.name != name && b.name != "default"
		case ok:
			name, owner, hidden = b.name, b.owner, b.hidden
		case r.lang == "php" && r.word(i-1) == "new":
			name = r.anonymousName("class")
		default:
			if r.js && open >= 0 { // class { } without a name
				r.push(scope{kind: inClass, sym: -1, open: open, end: r.after(open) - 1, hidden: true, owner: r.anonymousName("class")})
			}
			return r.js
		}
	}
	if len(name) > maxNameBytes || open >= 0 && open == i {
		return false
	}
	from, head := r.headerStart(at)
	end := n
	if open >= 0 {
		end = r.closing(open)
	}
	class := joinName(owner, name)
	last := name[strings.LastIndexByte(name, '.')+1:]
	if last != name {
		owner, name = joinName(owner, strings.TrimSuffix(name, "."+last)), last
	}
	s := &Symbol{Kind: kind, Name: name, Owner: owner, hidden: hidden, Test: r.lang == "rust" && strings.Contains(r.text(from, head), "test")}
	sym := r.addSymbol(s, from, head, open, end)
	r.declared = nameTok
	r.addBases(bases, class)
	for _, p := range fields {
		r.addField(field{class: class, name: p.name, expr: p.expr, at: s.from})
	}
	if open < 0 {
		r.jump = n - 1
		return true
	}
	k := byte(inClass)
	if kind == KindModule {
		k = inModule
	}
	r.push(scope{kind: k, sym: sym, owner: class, class: class, open: open, end: end, hidden: hidden})
	if r.lang == "rust" && kind == KindStruct {
		for _, part := range r.split(open+1, end) {
			if p, ok := r.param(part[0], part[1]); ok && !p.receiver {
				r.addField(field{class: class, name: p.name, expr: p.expr, at: s.from})
			}
		}
	}
	return true
}

func (r *reader) anonymousName(of string) string {
	r.anonyms++
	return of + "$" + strconv.Itoa(r.anonyms)
}

func isBaseWord(w string) bool {
	return w == "extends" || w == "implements" || w == "permits" || w == "where"
}

// closing returns the token that ends the block at open. One that nothing ends goes to
// the end of the block around it.
func (r *reader) closing(open int) int {
	if m := r.t[open].match; m >= 0 {
		return int(m)
	}
	return min(r.top().end, len(r.t)-1)
}

// addBases notes the types that are named between i and the body of a class.
func (r *reader) addBases(i int, class string) {
	for n := 0; n < maxHeadTokens && i < len(r.t); n++ {
		switch k := r.kind(i); {
		case k == '{' || k == ';' || k == 0 || r.word(i) == "where":
			return
		case k == tokWord && !isBaseWord(r.word(i)) && !typeWords[r.word(i)]:
			end := r.typeEnd(i, len(r.t))
			if end == i {
				return
			}
			r.addBase(base{class: class, name: r.typeText(i, end), at: r.t[i].start})
			i = end
		case k == '(' || k == '[':
			i = r.after(i)
		default:
			i++
		}
	}
}

// headerStart goes back from a token of a header to where the declaration starts: from
// with its annotations, head without them.
func (r *reader) headerStart(i int) (from, head int) {
	from = i
	for n := 0; from > 0 && n < maxHeadTokens; n++ {
		p := from - 1
		switch r.kind(p) {
		case ';', '{', '}', tokFat, '=', tokResult:
			n = maxHeadTokens
			continue
		case ',', '(':
			if r.js || r.kind(p) == '(' {
				n = maxHeadTokens
				continue
			}
		case ':':
			if w := r.word(p - 1); r.js || w == "public" || w == "private" || w == "protected" || w == "slots" || w == "signals" {
				n = maxHeadTokens
				continue
			}
		case tokWord:
			if notType[r.word(p)] && !(r.js && r.word(p) == "default") && r.word(p) != "template" {
				n = maxHeadTokens
				continue
			}
			if r.js && r.t[from].first && !typeWords[r.word(p)] && r.word(p) != "export" && r.word(p) != "default" && r.word(p) != "declare" && r.kind(p-1) != '@' && r.kind(p-1) != tokMember {
				n = maxHeadTokens // the statement before has no semicolon
				continue
			}
		case ')', ']':
			b := r.before(p)
			if b == p {
				n = maxHeadTokens
				continue
			}
			if r.c && r.kind(p) == ')' && r.t[from].first && !strings.HasPrefix(r.word(b-1), "__") && r.word(b-1) != "alignas" {
				n = maxHeadTokens // MODULE_LICENSE("GPL") on the line before
				continue
			}
			if r.js && r.kind(p) == ')' && !r.decorator(b) {
				n = maxHeadTokens
				continue
			}
			p = b
		case tokQuote, tokNumber:
			if r.js {
				n = maxHeadTokens
				continue
			}
		}
		from = p
	}
	for head = from; head < i; {
		switch k := r.kind(head); {
		case k == '@' && r.word(head+1) != "interface":
			head += 2
			for r.kind(head) == tokMember && head < i {
				head += 2
			}
			if r.kind(head) == '(' {
				head = r.after(head)
			}
		case k == '#' && r.kind(head+1) == '[':
			head = r.after(head + 1)
		case k == '[' && (r.lang == "csharp" || r.c):
			head = r.after(head)
		default:
			return from, head
		}
	}
	return from, min(head, i)
}

// decorator reports whether the bracket that opens at i belongs to @a.b(...).
func (r *reader) decorator(i int) bool {
	for i--; r.kind(i) == tokWord; i -= 2 {
		if r.kind(i-1) == '@' {
			return true
		}
		if r.kind(i-1) != tokMember {
			return false
		}
	}
	return false
}

// bodyAfter looks behind the parameters of a function, from the token n, for its body.
// The type of the result is in the tokens result[0] to result[1], where it stands there.
func (r *reader) bodyAfter(n int) (open int, expr bool, result [2]int, ok bool) {
	free := false // any type can follow
	colon := false
	for end := min(n+maxHeadTokens, len(r.t)); n < end; n++ {
		switch k := r.kind(n); k {
		case '{':
			before := r.kind(n - 1)
			if r.js && colon && before != tokWord && before != '>' && before != ']' && before != ')' && before != '}' && before != tokQuote {
				n = r.after(n) - 1 // the type of an object
				continue
			}
			if r.c && colon && (before == tokWord || before == '>') {
				n = r.after(n) - 1 // a member that is initialised
				continue
			}
			if result[0] > 0 && result[1] == 0 {
				result[1] = n
			}
			return n, false, result, true
		case tokFat:
			if r.lang == "csharp" {
				return n, true, result, true
			}
			if !r.js || !colon {
				return
			}
		case ':':
			if r.lang == "rust" && !free {
				return
			}
			free, colon = true, true
			if r.js || r.lang == "php" {
				result[0] = n + 1
			}
		case tokResult:
			result[0] = n + 1
			free = true
		case tokMember:
			if !free && r.c {
				result[0] = n + 1
				free = true
			} else if !free {
				return
			}
		case tokWord:
			w := r.word(n)
			switch {
			case w == "where" && !free, w == "where" && result[0] > 0 && result[1] == 0:
				free = true
				if result[0] > 0 {
					result[1] = n
				}
			case w == "throws":
				free = true
			case r.c && !free:
				if r.kind(n+1) == '(' {
					n = r.after(n+1) - 1
				} else if !(w == "const" || w == "override" || w == "final" || w == "volatile" || w == "noexcept" || w == "try" || w == "mutable" || strings.HasPrefix(w, "__")) {
					return
				}
			case r.lang == "php" && w == "use" && r.kind(n+1) == '(':
				n = r.after(n+1) - 1
			case r.js && r.word(n-1) != "" && !typeWords[r.word(n-1)] && w != "is" && r.word(n-1) != "is" && r.word(n-1) != "asserts" && w != "extends" && r.word(n-1) != "extends":
				return
			case !free:
				return
			}
		case '(', '[':
			if !free && !(k == '[' && r.lang != "csharp") {
				return
			}
			n = r.after(n) - 1
		case ',', '<', '>', '&', '*', '?', tokScope, tokOther, tokQuote, tokNumber, '!', '@':
			if !free && !(r.c && (k == '&' || k == tokOther)) {
				return
			}
		default:
			return
		}
	}
	return
}

// exprStop returns the last token of the expression that starts at i.
func (r *reader) exprStop(i int) int {
	if i >= len(r.t) {
		return len(r.t) - 1
	}
	up := int(r.t[i].up)
	if e := r.exprEnd; e[0] == up && e[1] <= i && i <= e[2] {
		return e[2] // a => b => c
	}
	n := i
	for n < len(r.t) {
		switch k := r.kind(n); k {
		case ';', ',', ')', ']', '}':
			r.exprEnd = [3]int{up, i, n - 1}
			return max(n-1, i)
		case '(', '[', '{':
			n = r.after(n)
			continue
		case '<': // the comma in (): Foo<A, B> => 1
			if next := r.angles(n, len(r.t)); r.lang == "typescript" && next > n && (r.t[min(next, len(r.t)-1)].first || r.kind(next) != tokWord && r.kind(next) != tokNumber && r.kind(next) != tokQuote) {
				n = next
				continue
			}
		default:
			if n > i && r.js && r.t[n].first && k == tokWord && !operatorWord[r.word(n)] && r.kind(n-1) != tokOther && r.kind(n-1) != tokMember &&
				r.kind(n-1) != tokFat && r.kind(n-1) != '?' && r.kind(n-1) != ':' && r.kind(n-1) != '=' && r.kind(n-1) != '<' && r.kind(n-1) != '>' && r.kind(n-1) != '*' {
				r.exprEnd = [3]int{up, i, n - 1}
				return n - 1
			}
		}
		n++
	}
	r.exprEnd = [3]int{up, i, len(r.t) - 1}
	return len(r.t) - 1
}

var operatorWord = words("in of instanceof as satisfies")

// functionWord reads a function that starts with a word of its own: function, fn.
func (r *reader) functionWord(i int) {
	n := i + 1
	for r.kind(n) == '*' || r.kind(n) == '&' {
		n++
	}
	name, nameTok := r.word(n), n
	if name != "" {
		n++
	}
	if next := r.angles(n, len(r.t)); next > n {
		n = next
	} else if r.kind(n) == '<' && r.lang == "rust" { // too long to be read as types
		for r.kind(n) != '(' && r.kind(n) != ';' && r.kind(n) != '{' && r.kind(n) != 0 {
			n++
		}
	}
	if r.kind(n) != '(' {
		return
	}
	paren := n
	open, expr, result, ok := r.bodyAfter(r.after(n))
	if r.lang == "php" && r.word(i) == "fn" {
		name = "" // fn($x) => $x: the code belongs to the function around it
	}
	if !ok {
		r.declared = nameTok
		return
	}
	start := i
	if r.js && r.word(i-1) == "async" {
		start = i - 1
	}
	s := &Symbol{Kind: KindFunction, Name: name}
	if name == "" || r.js && r.kind(start-1) != 0 && strings.IndexByte("=(,:", r.kind(start-1)) >= 0 {
		b, bound := r.binding(start, 0)
		switch {
		case bound:
			s.Name, s.Owner, s.hidden, s.inline = b.name, b.owner, b.hidden, b.route
			start = b.start
		case name == "":
			r.anonymousParams(paren, r.closing(open))
			return
		default:
			s.hidden = true // visible in itself only
		}
	} else if top := r.top(); top.kind != inFunction && top.kind != inFile {
		s.Owner, s.hidden = top.owner, top.hidden
	}
	if name != "" {
		r.declared = nameTok
	}
	r.addFunction(s, start, paren, open, expr, result)
}

// addFunction adds a function whose header is known: its parameters open at paren and
// its body at open.
func (r *reader) addFunction(s *Symbol, start, paren, open int, expr bool, result [2]int) {
	if len(s.Name) > maxNameBytes {
		return
	}
	top := r.top()
	if s.Owner != "" && top.kind != inModule && s.Kind == KindFunction {
		s.Kind = KindMethod
	}
	from, head := r.headerStart(start)
	if r.lang == "rust" {
		s.Test = strings.Contains(r.text(from, head), "test")
	}
	var end int
	if expr {
		end = r.exprStop(open + 1)
	} else {
		end = r.closing(open)
	}
	if result[1] > result[0] {
		s.results = clipType(r.typeText(result[0], result[1]))
	}
	s.fixed = r.js && s.Name[0] == '#'
	for n := head; n < start; n++ {
		switch w := r.word(n); r.lang {
		case "java":
			s.fixed = s.fixed || w == "private" || w == "final" || w == "static"
		case "php":
			s.fixed = s.fixed || w == "private" || w == "final"
		case "typescript":
			s.fixed = s.fixed || w == "private"
		}
	}
	sym := r.addSymbol(s, from, head, open, end)
	if paren >= 0 {
		class := ""
		if top.kind == inClass {
			class = top.class
		}
		r.setParams(s, r.params(paren), class)
	}
	r.push(scope{kind: inFunction, sym: sym, open: open, end: end, hidden: s.hidden})
}

func clipType(s string) string {
	if len(s) > maxNameBytes {
		return ""
	}
	return s
}

// anonymousParams notes the parameters of a function without a name, so that they are
// not taken for something else.
func (r *reader) anonymousParams(paren, end int) {
	r.addParams(r.params(paren), r.t[paren].start, r.t[end].end)
}

// arrow reads a function around the => at i, which is -> in Java.
func (r *reader) arrow(i int) {
	paren, start := -1, i-1
	switch r.kind(i - 1) {
	case tokWord, '>', ']', '}', ')', tokQuote:
		if r.kind(i-1) == ')' && r.kind(r.before(i-1)) == '(' {
			start = r.before(i - 1)
			paren = start
		}
		if r.lang == "typescript" { // (a: T): R =>
			for n, steps := i-1, 0; n > 0 && steps < 40; n, steps = n-1, steps+1 {
				k := r.kind(n)
				if k == ')' || k == ']' || k == '}' {
					if n = r.before(n); k == ')' && r.kind(n-1) != ':' && n != start {
						break
					}
					continue
				}
				if k == ':' && r.kind(n-1) == ')' {
					start = r.before(n - 1)
					paren = start
					break
				}
				if k == ',' || k == '(' || k == '{' || k == ';' || k == '=' || k == tokFat {
					break
				}
			}
		}
	default:
		return
	}
	if paren < 0 && r.kind(start) != tokWord {
		return
	}
	first := start
	if r.kind(first-1) == '>' {
		for n := first - 2; n > first-30 && n > 0; n-- {
			if r.kind(n) == '<' {
				first = n
				break
			}
		}
	}
	if r.word(first-1) == "async" {
		first--
	}
	open := i
	expr := r.kind(i+1) != '{'
	if !expr {
		open = i + 1
	}
	b, ok := r.binding(first, 0)
	if !ok || !r.js && !b.route {
		end := 0
		if expr {
			end = r.exprStop(i + 1)
		} else {
			end = r.closing(open)
		}
		if paren >= 0 {
			r.anonymousParams(paren, end)
		} else {
			r.addVar(r.word(start), variable{from: r.t[start].start, to: r.t[end].end, at: -1})
		}
		return
	}
	s := &Symbol{Kind: KindFunction, Name: b.name, Owner: b.owner, hidden: b.hidden, inline: b.route}
	r.addFunction(s, b.start, paren, open, expr, [2]int{})
	if paren < 0 {
		s.Params = []string{r.word(start)}
		s.minArgs, s.maxArgs = 1, 1
		r.addVar(r.word(start), variable{from: s.from, to: s.to, at: -1})
	}
}

// bound is the name that a function or a class gets from its place.
type bound struct {
	name, owner string
	start       int // where the statement with the name starts
	hidden      bool
	route       bool // the name is that of a route
}

// wrapperNames are parts of the names of functions that return a version of the function
// they are given: useCallback, debounce, asyncHandler.
var wrapperNames = []string{"callback", "memo", "forwardref", "debounce", "throttle", "async", "wrap", "handler", "middleware", "once", "thunk", "action"}

func isWrapper(name string) bool {
	name = strings.ToLower(name)
	return name != "usememo" && slices.ContainsFunc(wrapperNames, func(part string) bool { return strings.Contains(name, part) })
}

// inType reports whether a member with this name is one of a type of TypeScript, which
// is written like an object.
func (r *reader) inType(i int) bool {
	b := int(r.t[i].up)
	for n := 0; b > 0 && n < maxSteps; n, b = n+1, int(r.t[b].up) {
		if r.kind(b) != '{' {
			continue
		}
		q := b - 2
		switch r.kind(b - 1) {
		case '<', '&':
			return true
		case tokOther:
			if r.text(b-1, b) == "|" {
				return true
			}
		case ':': // f(a: { b: () => void }), const a: { b: () => void }
			if r.kind(q) == '?' {
				q--
			}
			if r.kind(q) == '}' || r.kind(q) == ']' {
				q = r.before(q)
			}
			if w := r.word(q - 1); w == "const" || w == "let" || r.kind(int(r.t[b].up)) == '(' && (r.kind(q-1) == '(' || r.kind(q-1) == ',') {
				return true
			}
		case '=':
			if r.kind(q) == '>' {
				for m := 0; m < 30 && q > 0 && r.kind(q) != '<'; m++ {
					q--
				}
				q--
			}
			if r.word(q-1) == "type" {
				return true
			}
		}
	}
	top := r.top()
	return top.sym >= 0 && r.syms[top.sym].Kind == KindInterface
}

// binding returns the name of the value that starts at the token k.
func (r *reader) binding(k, depth int) (bound, bool) {
	p := k - 1
	top := r.top()
	switch r.kind(p) {
	case '=':
		q := p - 1
		if n, ok := r.binds[p]; ok {
			q = n
		}
		name := r.word(q)
		if name == "" {
			return bound{}, false
		}
		b := bound{name: name, start: q}
		if r.kind(q-1) != tokMember {
			if top.kind == inClass && int(r.t[q].up) == top.open {
				b.owner, b.hidden = top.owner, top.hidden
			}
			return b, true
		}
		start, cut := r.chainStart(q)
		b.start = start
		path := r.text(start, q-1)
		switch {
		case cut:
			return bound{}, false
		case path == "exports" || path == "module.exports" || path == "window" || path == "globalThis" || path == "self":
		case path == "module" && name == "exports":
			b.name = "default"
		case path == "this":
			b.owner = r.thisClass()
		case strings.HasSuffix(path, ".prototype"):
			b.owner = strings.TrimSuffix(path, ".prototype")
		default:
			b.owner = path
		}
		return b, true
	case ':':
		q := p - 1
		if r.kind(q) != tokWord || r.kind(q-1) != '{' && r.kind(q-1) != ',' || r.lang == "typescript" && r.inType(q) {
			return bound{}, false
		}
		b := bound{name: r.word(q), start: q, hidden: true}
		if top.kind == inObject && int(r.t[q].up) == top.open {
			b.owner, b.hidden = top.owner, top.hidden
		}
		return b, true
	case tokWord:
		if r.word(p) == "default" {
			return bound{name: "default", start: p}, true
		}
	case '(', ',':
		open := int(r.t[k].up)
		if r.kind(open) != '(' {
			return bound{}, false
		}
		if name := r.routes[r.f.line(int(r.t[open].start))]; name != "" {
			return bound{name: name, start: k, route: true}, true
		}
		q := open - 1
		if !r.js || r.kind(p) != '(' || depth > 2 || r.kind(q) != tokWord || !isWrapper(r.word(q)) || r.word(q-1) == "new" {
			return bound{}, false
		}
		if r.kind(q-1) == tokMember {
			if r.word(q-2) != "React" {
				return bound{}, false
			}
			q -= 2
		}
		return r.binding(q, depth+1)
	}
	return bound{}, false
}

// thisClass returns the class that this means at the place of the reader.
func (r *reader) thisClass() string {
	for i := len(r.scopes) - 1; i > 0; i-- {
		if s := r.scopes[i]; s.class != "" {
			return s.class
		} else if s.sym >= 0 && r.syms[s.sym].Owner != "" {
			return r.syms[s.sym].Owner
		}
	}
	return ""
}

// object opens an object literal of JavaScript that has a name, so that the functions in
// it get it as their owner.
func (r *reader) object(i int) {
	if r.kind(i-1) != '=' && r.kind(i-1) != ':' && (r.word(i-1) != "default" || r.kind(i-2) == tokMember) {
		return
	}
	b, ok := r.binding(i, 0)
	if !ok || len(b.name) > maxNameBytes {
		return
	}
	owner := joinName(b.owner, b.name)
	if b.name == "default" {
		owner = b.owner
	}
	r.push(scope{kind: inObject, sym: -1, owner: owner, open: i, end: r.closing(i), hidden: b.hidden})
}

// defines reads the function whose name is at i and whose parameters open at open, if it
// is one: methods of JavaScript and all functions of the languages with types in front.
func (r *reader) defines(i, open int) bool {
	top := r.top()
	prev := r.kind(i - 1)
	if r.js {
		direct := int(r.t[i].up) == top.open
		inBody := top.kind == inClass && direct
		if !inBody && (notCalled[r.lang][r.word(i)] || r.kind(int(r.t[i].up)) != '{' || !r.memberStart(i)) {
			return false
		}
		body, expr, result, ok := r.bodyAfter(r.after(open))
		if !ok || expr {
			return false
		}
		s := &Symbol{Kind: KindMethod, Name: r.word(i), hidden: true, Owner: ""}
		if direct && (inBody || top.kind == inObject) {
			s.Owner, s.hidden = top.owner, top.hidden
		}
		if s.Owner == "" {
			s.Kind = KindFunction
		}
		r.addFunction(s, i, open, body, false, result)
		return true
	}
	if !r.typed() || notCalled[r.lang][r.word(i)] && !(r.c && r.word(i) == "operator") {
		return false
	}
	if first := r.anonymous(i); first >= 0 {
		return r.anonymousClass(first, i, open)
	}
	// The name, with the class in front of it in C++.
	start := i
	name, owner := r.word(i), ""
	if r.c {
		if prev == '~' {
			name, start = "~"+name, i-1
		} else if name == "operator" {
			name += r.text(i+1, open)
		}
		first := start
		for n := 0; n < 5 && r.kind(start-1) == tokScope; n++ {
			q := start - 2
			if r.kind(q) == '>' {
				for m := 0; m < 30 && q > 0 && r.kind(q) != '<'; m++ {
					q--
				}
				q--
			}
			if r.kind(q) != tokWord {
				break
			}
			owner = joinName(r.word(q), owner)
			start = q
		}
		if first != start && r.kind(start-1) == tokScope {
			start--
		}
	}
	typeTok := start - 1
	class := top.owner[strings.LastIndexByte(top.owner, '.')+1:]
	hasType := false
	switch k := r.kind(typeTok); k {
	case tokWord:
		hasType = !notType[r.word(typeTok)] || r.word(typeTok) == "operator"
	case '>', ']', '*', '&', '?':
		hasType = true
	case tokOther:
		hasType = r.text(typeTok, typeTok+1) == "&&"
	case ')':
		b := r.before(typeTok)
		hasType = r.lang == "java" && r.decorator(b) || r.c && r.kind(b-1) == tokWord && (strings.HasPrefix(r.word(b-1), "__") || r.t[start].first)
	}
	switch {
	case top.kind == inFunction:
		// Only C# has functions in functions. In C the one before was not closed: a brace is
		// missing, or stands in another branch of the preprocessor.
		s := r.syms[top.sym]
		unclosed := r.c && hasType && (r.t[top.open].match < 0 || r.column(typeTok) == 0 && r.f.lineStart(int(s.from)))
		if !unclosed && !(r.lang == "csharp" && hasType && int(r.t[i].up) == top.open) {
			return false
		}
	case int(r.t[i].up) != top.open && !(r.c && top.kind == inFile):
		return false
	case !hasType && owner == "" && name != class && !(r.c && top.kind != inClass && strings.ToUpper(name) != name):
		return false
	}
	close := r.after(open)
	body, expr, _, ok := r.bodyAfter(close)
	if !ok {
		return false
	}
	if top.kind == inFunction && r.c {
		s := r.syms[top.sym]
		from, _ := r.headerStart(start)
		if from > 0 {
			s.to = r.t[from-1].end
		}
		r.scopes = r.scopes[:len(r.scopes)-1]
		top = r.top()
	}
	s := &Symbol{Kind: KindFunction, Name: name}
	if top.kind != inFunction {
		s.Owner, s.hidden = joinName(top.owner, owner), top.hidden
	}
	if s.Owner != "" && (top.kind == inClass || owner != "") {
		s.Kind = KindMethod
	}
	if top.kind == inClass {
		r.noteVirtual(i, open)
	}
	_, head := r.headerStart(start)
	r.addFunction(s, start, open, body, expr, [2]int{head, start})
	return true
}

// noteVirtual notes a method of C++ or C# in whose place a class below can put another. Its
// body can stand elsewhere.
func (r *reader) noteVirtual(i, open int) {
	if r.lang != "cpp" && r.lang != "csharp" {
		return
	}
	_, n := r.headerStart(i)
	for end := min(r.after(open)+maxSteps, len(r.t)); n < end && r.kind(n) != '{' && r.kind(n) != ';'; n++ {
		if n == open {
			n = r.after(n)
		}
		if w := r.word(n); w == "virtual" || w == "abstract" || w == "override" {
			r.addField(field{class: r.top().class, name: "virtual " + r.word(i), at: r.t[i].start})
			return
		}
	}
}

// anonymous returns where the name starts in new Foo(1) of Java when i is its last word,
// else -1.
func (r *reader) anonymous(i int) int {
	if r.lang == "java" {
		if start, _ := r.chainStart(i); r.word(start-1) == "new" {
			return start
		}
	}
	return -1
}

// anonymousClass reads new Foo(1) { ... }, whose name goes from first to i.
func (r *reader) anonymousClass(first, i, open int) bool {
	body := r.after(open)
	if r.kind(body) != '{' {
		return false
	}
	r.call(i, open, KindCall)
	name, owner := r.anonymousName(r.word(i)), r.thisClass()
	end := r.closing(body)
	sym := r.addSymbol(&Symbol{Kind: KindClass, Name: name, Owner: owner, hidden: true}, first-1, first-1, body, end)
	name = joinName(owner, name)
	r.addBase(base{class: name, name: r.text(first, i+1), at: r.t[i].start})
	r.push(scope{kind: inClass, sym: sym, owner: name, class: name, open: body, end: end, hidden: true})
	return true
}

func (r *reader) column(i int) int {
	if i < 0 || i >= len(r.t) {
		return -1
	}
	at := int(r.t[i].start)
	return at - int(r.f.lines[r.f.line(at)-1])
}

func (f *FileInfo) lineStart(offset int) bool { return int(f.lines[f.line(offset)-1]) == offset }

// assignPattern notes the names to which ({ a, b: [c] } = d) and for ([a, b] of c) give
// another value.
func (r *reader) assignPattern(i int) {
	if p := r.kind(i - 1); p != 0 && strings.IndexByte("(;{},", p) < 0 && !r.t[i].first {
		return
	}
	n, up := r.after(i), int(r.t[i].up)
	if r.kind(n) != '=' && (r.kind(i-1) != '(' || r.word(n) != "of") || r.top().kind == inFunction && i <= r.top().open || r.kind(up) == '(' && r.kind(r.after(up)) == tokFat {
		return // the value of a parameter
	}
	r.bindings(i, "", 0, func(name int, _ string, _ bool) { r.assign(name, "") })
}

// memberStart reports whether a name stands where a member of an object starts.
func (r *reader) memberStart(i int) bool {
	for p := i - 1; ; p-- {
		switch r.kind(p) {
		case '{', ',':
			return true
		case '*':
			continue
		case tokWord:
			if w := r.word(p); w == "async" || w == "get" || w == "set" || w == "static" {
				continue
			}
		}
		return false
	}
}

// implRust opens the block of an impl. The word in front of a type is no block.
func (r *reader) implRust(i int) bool {
	if p := r.kind(i - 1); p != 0 && strings.IndexByte(";{}]", p) < 0 && r.word(i-1) != "unsafe" {
		return false
	}
	n := i + 1
	if next := r.angles(n, len(r.t)); next > n {
		n = next
	}
	if r.kind(n) == '!' {
		n++
	}
	end := r.typeEnd(n, len(r.t))
	if end == n {
		return false
	}
	name, trait := r.typeText(n, end), ""
	n = end
	if r.word(n) == "for" {
		if end = r.typeEnd(n+1, len(r.t)); end == n+1 {
			return false
		}
		name, trait = r.typeText(n+1, end), name
		n = end
	}
	open, _, _, ok := r.bodyAfter(n)
	if !ok {
		return false
	}
	class := typeName(name)
	class = joinName(r.top().owner, class[strings.LastIndexByte(class, '.')+1:])
	if trait != "" {
		r.addBase(base{class: class, name: trait, at: r.t[i].start})
	}
	r.push(scope{kind: inClass, sym: -1, owner: class, class: class, open: open, end: r.closing(open)})
	r.jump = open - 1
	return true
}
