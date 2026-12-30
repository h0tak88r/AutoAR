package codegraph

import (
	"slices"
	"strings"
)

// Python and Ruby, whose blocks are read by their indentation: a block of Python ends
// before the next line that is not further in, one of Ruby with an end that is as far
// in as its first word.

func (r *reader) readIndented() {
	r.scopes = []scope{{kind: inFile, sym: -1, open: -1, end: len(r.t), indent: -1}}
	r.routes, r.declared = r.routeNames(), -1
	python := r.lang == "python"
	decorator := -1 // the first one in front of the next declaration
	for i := 0; i < len(r.t); i++ {
		if r.ends(i) {
			break
		}
		for len(r.scopes) > 1 && r.top().end < i {
			r.scopes = r.scopes[:len(r.scopes)-1]
		}
		starts := r.kind(i-1) == ';' || r.compound && r.kind(i-1) == ':' && r.t[i-1].up < 0
		closes := strings.IndexByte(")]}", r.kind(i)) >= 0
		if r.t[i].first && r.t[i].up < 0 && !closes && !(i > 0 && r.text(i-1, i) == `\`) {
			starts = true
			indent := r.column(i)
			for top := r.top(); len(r.scopes) > 1 && top.end == len(r.t); top = r.top() {
				if python && top.indent < indent || !python && !(r.word(i) == "end" && indent <= top.indent) {
					break
				}
				r.leave(i, python)
			}
		}
		if python && starts && r.kind(i) == '@' {
			if decorator < 0 {
				decorator = i
			}
			continue
		}
		if python && starts {
			r.compound = compoundWords[r.word(i)]
			r.pythonAssign(i)
		} else if k := r.kind(i); !python && (k == '{' || k == tokResult) {
			r.blockParams(i + 1)
			i = max(i, r.jump)
		}
		if r.kind(i) != tokWord {
			continue
		}
		if python {
			at := decorator
			if starts && r.word(i) != "async" {
				decorator = -1
			}
			r.pythonWord(i, at, starts)
		} else {
			r.rubyWord(i, starts)
		}
		i = max(i, r.jump)
	}
	for len(r.scopes) > 1 {
		r.leave(len(r.t), true)
	}
}

var compoundWords = words("if elif else for while with try except finally def class case async")

// leave ends the innermost block before the token i, or in Ruby with it.
func (r *reader) leave(i int, before bool) {
	s := r.top()
	if s.sym >= 0 && s.end == len(r.t) && !s.single {
		sym := r.syms[s.sym]
		if before {
			i--
		}
		sym.to = max(r.t[i].end, sym.from)
		if sym.body.End = int(sym.to); !before {
			sym.body.End = int(r.t[i].start)
		}
	}
	r.scopes = r.scopes[:len(r.scopes)-1]
}

// openBlock starts a block whose end is not known.
func (r *reader) openBlock(s *Symbol, kind byte, from, head, body int, class string) {
	top := r.top()
	if top.kind == inClass || top.kind == inModule {
		if s.Owner == "" {
			s.Owner = top.owner
		}
		if s.Kind == KindFunction {
			s.Kind = KindMethod
		}
	}
	if len(s.Name) > maxNameBytes {
		return
	}
	s.fixed = r.lang == "python" && strings.HasPrefix(s.Name, "__") && !strings.HasSuffix(s.Name, "__")
	sym := r.addSymbol(s, from, head, body, len(r.t)-1)
	r.push(scope{kind: kind, sym: sym, owner: class, class: class, open: body, end: len(r.t), indent: r.column(r.lineFirst(head))})
}

// lineFirst goes back to the first token of a line.
func (r *reader) lineFirst(i int) int {
	for n := 0; i > 0 && !r.t[i].first && n < 10; n++ {
		i--
	}
	return i
}

func (r *reader) pythonWord(i, decorator int, starts bool) {
	w, prev := r.word(i), r.kind(i-1)
	from := i
	if r.word(i-1) == "async" {
		from, starts = i-1, true
	}
	if decorator >= 0 {
		from = decorator
	}
	if starts {
		switch w {
		case "def":
			r.pythonDef(i, from)
			return
		case "class":
			name := r.word(i + 1)
			n := i + 2
			if r.kind(n) == '[' { // type parameters
				n = r.after(n)
			}
			body := n
			if r.kind(n) == '(' {
				body = r.after(n)
			}
			if name == "" || r.kind(body) != ':' {
				return
			}
			class := joinName(r.top().owner, name)
			if r.kind(n) == '(' {
				for _, part := range r.split(n+1, body-1) {
					if end := r.typeEnd(part[0], part[1]); end == part[1] {
						r.addBase(base{class: class, name: r.typeText(part[0], end), at: r.t[i].start})
					}
				}
			}
			r.openBlock(&Symbol{Kind: KindClass, Name: name}, inClass, from, i, body, class)
			r.declared = i + 1
			return
		case "import", "from":
			r.importPython(i, w)
			return
		case "async":
			return
		}
	}
	if i == r.declared {
		return
	}
	member := prev == tokMember
	if r.kind(i+1) == '(' {
		if w == "for" || w == "as" || w == "case" {
			r.pythonVariable(i, w, starts)
		}
		if member || !notCalled["python"][w] && w != "as" {
			r.call(i, i+1, KindCall)
		}
		return
	}
	if !member {
		r.pythonVariable(i, w, starts)
	}
	r.pythonReference(i, decorator >= 0 || prev == '@')
}

func (r *reader) pythonDef(i, from int) {
	name, paren := r.word(i+1), i+2
	if r.kind(paren) == '[' {
		paren = r.after(paren)
	}
	r.declared = i + 1
	if name == "" || r.kind(paren) != '(' || r.t[paren].match < 0 {
		return
	}
	n := r.after(paren)
	s := &Symbol{Kind: KindFunction, Name: name}
	if r.kind(n) == tokResult {
		end := r.typeEnd(n+1, len(r.t))
		s.results = clipType(r.typeText(n+1, end))
		for n = end; n < len(r.t) && r.kind(n) != ':' && !r.t[n].first; {
			n++
		}
	}
	if r.kind(n) != ':' {
		return
	}
	top := *r.top()
	params := r.params(paren)
	head := i
	if r.word(i-1) == "async" {
		head = i - 1
	}
	if top.kind == inClass && len(params) > 0 && !strings.Contains(r.text(from, head), "staticmethod") {
		params[0].receiver = true
	}
	r.openBlock(s, inFunction, from, head, n, "")
	r.setParams(s, params, "")
	r.jump = paren // calls in the default values stay
}

// pythonName notes a name that gets a value, in the body of a class as a field.
func (r *reader) pythonName(i int, expr string) {
	if top := r.top(); top.kind == inClass {
		r.addField(field{class: top.class, name: r.word(i), expr: expr, at: r.t[i].start})
	} else {
		r.assign(i, expr)
	}
}

// pythonTargets calls add for the names in the tokens i to end that get a value there: a
// and b in a, (*b, c.d, e[f]).
func (r *reader) pythonTargets(i, end int, add func(name int)) {
	for n := i; n < end; n++ {
		p, next := r.kind(n-1), r.kind(n+1)
		switch r.kind(n) {
		case '(', '[':
			if n > i && (p == tokWord || p == ')' || p == ']') {
				n = r.after(n) - 1
			}
		case tokWord:
			if p != tokMember && next != tokMember && next != '[' && next != '(' {
				add(n)
			}
		}
	}
}

// pythonAssign notes the names in a = b, (c, d) = x, from the first token of a statement.
func (r *reader) pythonAssign(i int) {
	parts := []int{i}
	for n := i; n < len(r.t) && r.kind(n) != ';' && (n == i || !r.t[n].first || r.text(n-1, n) == `\`); n = r.after(n) {
		if r.kind(n) == '=' {
			parts = append(parts, n+1)
		} else if r.kind(n) == ':' || r.word(n) == "lambda" {
			break
		}
	}
	value := parts[len(parts)-1]
	for n, start := range parts[:len(parts)-1] {
		if end := parts[n+1] - 1; end == start+1 && r.kind(start) == tokWord {
			r.pythonName(start, r.value(value))
		} else {
			r.pythonTargets(start, end, func(name int) { r.pythonName(name, "") })
		}
	}
}

// pythonCase notes the names that the pattern of a case gives a value.
func (r *reader) pythonCase(i int) {
	end := i + 1
	for n := 0; n < maxHeadTokens && end < len(r.t) && !r.t[end].first && r.kind(end) != ':' && r.word(end) != "if" && r.kind(end) != '='; n++ {
		end = r.after(end)
	}
	if r.kind(end) != ':' && r.word(end) != "if" {
		return // a variable with this name
	}
	for n := i + 1; n < end; n++ {
		if next := r.kind(n + 1); r.kind(n) == tokWord && r.kind(n-1) != tokMember && next != tokMember && next != '(' && next != '=' && !noCapture[r.word(n)] {
			r.pythonName(n, "")
		}
	}
}

var noCapture = words("None True False _ as")

// pythonLambda notes the parameters of a lambda, which are known up to the end of it.
func (r *reader) pythonLambda(i int) {
	colon := i + 1
	for n := 0; n < maxHeadTokens && colon < len(r.t) && r.kind(colon) != ':'; n++ {
		colon = r.after(colon)
	}
	if r.kind(colon) != ':' || colon == i+1 {
		return
	}
	end, open := colon+1, 0
scan:
	for ; end < len(r.t) && (!r.t[end].first || r.t[end].up >= 0); end = r.after(end) {
		switch k := r.kind(end); {
		case r.word(end) == "lambda":
			open++
		case (k == ':' || k == ',') && open > 0: // of the parameters of the inner one
			if k == ':' {
				open--
			}
		case k == ',' || k == ':' || k == ';' || k == '=' || k == ')' || k == ']' || k == '}' || r.word(end) == "for":
			break scan
		}
	}
	for n, part := range r.split(i+1, colon) {
		if p, ok := r.param(part[0], part[1]); ok {
			expr := ""
			if n == 0 && r.top().kind == inClass {
				expr = "this"
			}
			r.addVar(p.name, variable{expr: expr, from: r.t[i].start, to: r.t[end-1].end, at: -1})
		}
	}
}

// pythonVariable notes what gives a name a value and is no plain assignment.
func (r *reader) pythonVariable(i int, w string, starts bool) {
	switch next := r.kind(i + 1); {
	case w == "for":
		in := i + 1
		for n := 0; n < maxHeadTokens && in < len(r.t) && r.word(in) != "in"; n++ {
			in = r.after(in)
		}
		if r.word(in) != "in" {
			return
		}
		expr := ""
		if in == i+2 {
			expr = r.elementOf(in + 1)
		}
		r.pythonTargets(i+1, in, func(name int) {
			if up := int(r.t[i].up); up >= 0 { // a comprehension keeps its names
				r.addVar(r.word(name), variable{expr: expr, from: r.t[up].start, to: r.t[r.after(up)-1].end, at: r.t[name].start})
			} else {
				r.pythonName(name, expr)
			}
		})
	case w == "global" && starts:
		from, _ := r.functionRange()
		for n := i + 1; r.kind(n) == tokWord && !r.t[n].first; n += 2 {
			if r.globals == nil {
				r.globals = map[string]int32{}
			}
			r.globals[r.word(n)] = from
		}
	case w == "lambda":
		r.pythonLambda(i)
	case w == "case" && starts:
		r.pythonCase(i)
	case w == "as" && (next == '(' || next == '['):
		r.pythonTargets(i+1, r.after(i+1), func(name int) { r.pythonName(name, "") })
	case w == "as" && next == tokWord && r.kind(i+2) != tokMember && r.kind(i+2) != '[':
		expr := ""
		if start, cut := r.chainStart(max(i-2, 0)); r.kind(i-1) == ')' {
			if b := r.before(i - 1); b < i-1 && r.kind(b-1) == tokWord {
				if start, cut = r.chainStart(b - 1); !cut {
					expr, _ = r.chain(start, i)
				}
			}
		}
		r.pythonName(i+1, expr)
	case next == tokOther && r.text(i+1, i+2) == ":=":
		r.assign(i, r.value(i+2))
	case !starts:
	case w == "self" && next == tokMember && (r.kind(i+3) == '=' || r.kind(i+3) == ':'):
		n, expr := r.annotationPython(i + 3)
		if expr == "" && r.kind(n) == '=' {
			expr = r.value(n + 1)
		}
		if class := r.thisClass(); class != "" {
			r.addField(field{class: class, name: r.word(i + 2), expr: expr, at: r.t[i].start})
		}
	case next == ':' && !notCalled["python"][w]:
		n, expr := r.annotationPython(i + 1)
		if expr == "" && r.kind(n) == '=' {
			expr = r.value(n + 1)
		}
		r.pythonName(i, expr)
	}
}

func (r *reader) annotationPython(n int) (end int, expr string) {
	if r.kind(n) != ':' {
		return n, ""
	}
	if end = r.typeEnd(n+1, len(r.t)); end == n+1 {
		return n, ""
	}
	return end, "{" + r.typeText(n+1, end) + "}"
}

// pythonReference notes a function that is used as a value: an argument, a decorator, or
// what is assigned.
func (r *reader) pythonReference(i int, decorates bool) {
	next := r.kind(i + 1)
	last := next == 0 || r.t[i+1].first
	if next != ',' && next != ')' && next != ']' && next != '}' && !last || notCalled["python"][r.word(i)] {
		return
	}
	start, cut := r.chainStart(i)
	if cut {
		return
	}
	switch p := r.kind(start - 1); {
	case p == '@' && decorates, p == '(', p == ',', p == '=', p == ':' && !r.t[start].first, p == '[', r.word(start-1) == "return":
		r.call(i, -1, KindRef)
	}
}

// importPython reads import a.b as c and from a import b as c.
func (r *reader) importPython(i int, w string) {
	at := r.t[i].start
	from, to := r.functionRange()
	name := func(n int) (string, int) {
		start := n
		for n < len(r.t) && (r.kind(n) == tokMember || r.kind(n) == tokOther && strings.Trim(r.text(n, n+1), ".") == "" || r.kind(n) == tokWord && r.word(n) != "import" && (n == start || r.kind(n-1) != tokWord)) {
			n++
		}
		return strings.Join(strings.Fields(r.text(start, n)), ""), n
	}
	n := i + 1
	if w == "import" {
		for {
			var im Import
			im.Path, n = name(n)
			im.Alias = im.Path
			if r.word(n) == "as" {
				im.Alias = r.word(n + 1)
				n += 2
			}
			r.importAs(im, at, from, to)
			if r.kind(n) != ',' {
				break
			}
			n++
		}
		r.jump = max(n-1, i)
		return
	}
	module, n := name(n)
	if r.word(n) != "import" {
		return
	}
	n++
	if r.kind(n) == '*' {
		r.addImport(r.f, Import{Alias: "*", Path: module}, int(at))
		r.jump = n
		return
	}
	end := n
	if r.kind(n) == '(' {
		end = r.after(n) - 1
		n++
	} else {
		for end < len(r.t) && r.kind(end) != ';' && (!r.t[end].first || r.text(end-1, end) == `\`) {
			end++
		}
	}
	for _, part := range r.split(n, end) {
		p := part[0]
		if r.kind(p) == tokOther {
			p++
		}
		im := Import{Alias: r.word(p), Name: r.word(p), Path: module}
		if r.word(p+1) == "as" {
			im.Alias = r.word(p + 2)
		}
		if im.Name != "" {
			r.importAs(im, at, from, to)
		}
	}
	r.jump = max(end-1, i)
}

// beforeValue are words of Ruby behind which a value stands.
var beforeValue = words("return if unless elsif while until and or not then do else when in puts")

func (r *reader) rubyWord(i int, starts bool) {
	w, prev := r.word(i), r.kind(i-1)
	member := prev == tokMember || prev == tokScope
	if !member && prev != ':' && r.kind(i+1) != ':' {
		switch w {
		case "def":
			r.rubyDef(i)
			return
		case "class", "module":
			if starts {
				r.rubyClass(i, w)
			}
			return
		case "include", "extend", "prepend":
			if top := r.top(); top.kind == inClass || top.kind == inModule {
				if top.single {
					w = "extend"
				}
				var names []string
				for n := i + 1; r.kind(n) == tokWord && !r.t[n].first; {
					end := r.typeEnd(n, len(r.t))
					if end == n {
						break
					}
					names = append(names, r.typeText(n, end))
					if n = end; r.kind(n) != ',' {
						break
					}
					n++
				}
				for _, name := range slices.Backward(names) { // of one line the first one is asked first
					r.addBase(base{class: top.class, name: name, at: r.t[i].start, how: w})
				}
				return
			}
		case "require", "require_relative":
			n := i + 1
			if r.kind(n) == '(' {
				n++
			}
			r.addImport(r.f, Import{Path: r.quoted(n)}, int(r.t[i].start))
			return
		case "do":
			r.blockParams(i + 1)
			return
		case "for", "in":
			if starts {
				r.rubyPattern(i)
				return
			}
		}
	}
	if i == r.declared {
		return
	}
	next := r.kind(i + 1)
	touches := func(n int) bool { return r.t[n].end == r.t[n+1].start }
	if prev == ':' && touches(i-1) && !((r.kind(i-2) == tokWord || r.kind(i-2) == tokQuote) && touches(i-2)) { // :name
		if r.rubyNames(i) {
			r.addCall(rawCall{name: w, expr: "this", kind: KindRef, at: r.t[i].start, pos: Span{int(r.t[i].start), int(r.t[i].end)}, splat: true})
		}
		return
	}
	if next == '(' && r.t[i].end == r.t[i+1].start {
		if member || !notCalled["ruby"][w] {
			r.call(i, i+1, KindCall)
		}
		return
	}
	if !member {
		r.rubyVariable(i, w, starts)
		if notCalled["ruby"][w] || next == ':' && touches(i) {
			return
		}
	}
	// A call without brackets.
	if next == tokMember || next == tokScope || next == '=' && r.text(i+2, i+3) != "=" || w == "" || w[0] == '@' || w[0] == '$' || w[0] >= 'A' && w[0] <= 'Z' {
		return
	}
	start, _ := r.chainStart(i)
	value := r.t[start].first || strings.HasSuffix(w, "?") || strings.HasSuffix(w, "!")
	switch k := r.kind(start - 1); k {
	case tokMember, tokScope, ')', ']', '}':
	case tokWord: // behind a keyword, or the first argument of a call without brackets
		value = value || !renames[r.word(start-1)] && !renames[r.word(start-2)]
	default:
		value = true
	}
	if value {
		c := r.call(i, -1, KindCall)
		if n := len(r.calls); n > 0 && r.calls[n-1].at == c.at {
			last := &r.calls[n-1]
			last.bare = true
			if i+1 < len(r.t) && !strings.Contains(r.f.Content[r.t[i].end:r.t[i+1].start], "}") { // not the end of "#{name}"
				last.args = r.bareArgs(i + 1)
			}
			if len(last.args) > 0 {
				last.pos.End = last.args[len(last.args)-1].End
			}
		}
	}
}

var renames = words("alias undef")

// rubyPattern notes the names of for a, b in c and of in [a, { b: }].
func (r *reader) rubyPattern(i int) {
	for n := i + 1; n < len(r.t) && !r.t[n].first && n < i+maxHeadTokens; n++ {
		w := r.word(n)
		if w == "in" || w == "then" || w == "if" || w == "unless" {
			return
		}
		if next := r.kind(n + 1); w != "" && (w[0] < 'A' || w[0] > 'Z') && r.kind(n-1) != tokMember && next != tokMember && next != '(' {
			r.assign(n, "")
		}
	}
}

// rubyNames reports whether the symbol at i names a method, as in before_action :login,
// if: :admin? and method(:login).
func (r *reader) rubyNames(i int) bool {
	if r.word(i-3) == "method" && r.kind(i-4) != tokMember {
		return true
	}
	if r.top().kind == inFunction {
		return false
	}
	if up := int(r.t[i].up); r.kind(up) == '[' && r.kind(up-1) == ':' { // only: [:show]
		return false
	}
	line := r.word(r.lineFirst(i))
	if r.kind(i-2) == ':' {
		option := r.word(i - 3)
		return option == "if" || option == "unless" || option == "with" && line == "rescue_from"
	}
	return line == "validate" || line == "helper_method" || strings.HasSuffix(line, "_action") || strings.HasSuffix(line, "_filter") ||
		strings.HasPrefix(line, "before_") || strings.HasPrefix(line, "after_") || strings.HasPrefix(line, "around_")
}

var endsArgs = words("do if unless and or while until rescue then end")

// bareArgs returns the arguments of a call without brackets, to the end of the line.
func (r *reader) bareArgs(i int) []Span {
	if i >= len(r.t) || r.t[i].first || r.kind(i) == tokWord && notCalled["ruby"][r.word(i)] && r.word(i) != "self" && r.word(i) != "nil" ||
		strings.IndexByte(";)]}{=?.,<>*&", r.kind(i)) >= 0 || r.kind(i) == tokOther || r.kind(i) == ':' && i+1 < len(r.t) && r.t[i].end < r.t[i+1].start {
		return nil
	}
	var args []Span
	start := i
	add := func(end int) {
		if start < end {
			args = append(args, Span{int(r.t[start].start), int(r.t[end-1].end)})
		}
	}
list:
	for n := 0; i < len(r.t) && !(r.t[i].first && r.kind(i-1) != ','); i++ {
		if n++; n > maxHeadTokens {
			return nil
		}
		switch r.kind(i) {
		case '(', '[', '{':
			i = r.after(i) - 1
		case ',':
			add(i)
			start = i + 1
		case ')', ']', '}', ';':
			break list
		case tokWord:
			if endsArgs[r.word(i)] {
				break list
			}
		}
	}
	add(i)
	return args
}

// blockParams notes the parameters of a block, or of a lambda, in front of the token i.
func (r *reader) blockParams(i int) {
	from, to := r.functionRange()
	if up := i - 1; r.kind(up) == '{' && r.t[up].match >= 0 {
		from, to = r.t[up].start, r.t[r.t[up].match].end
	}
	end := i
	switch {
	case r.kind(i) == tokOther && r.text(i, i+1) == "|":
		for end++; r.kind(end) != 0 && r.kind(end) != tokOther && end < i+30; {
			end++
		}
	case r.kind(i-1) != tokResult:
		return
	case r.kind(i) == '(':
		end = r.after(i) - 1
	default:
		for ; r.kind(end) == tokWord && r.word(end) != "do" || r.kind(end) == ','; end++ {
		}
		end--
	}
	if body := end + 1; r.kind(i-1) == tokResult && r.kind(body) == '{' {
		from, to = r.t[i].start, r.t[r.after(body)-1].end
	}
	for n := i; n <= end; n++ {
		if r.kind(n) == tokWord && r.kind(n-1) != '=' {
			r.addVar(r.word(n), variable{from: from, to: to, at: r.t[n].start, loose: true})
		}
	}
	r.jump = max(r.jump, end)
}

func (r *reader) rubyVariable(i int, w string, starts bool) {
	next, n := r.kind(i+1), i+2
	op := next == '=' || next == tokOther && r.text(i+1, i+2) == "||="
	switch {
	case op && w[0] == '@':
		if class := r.thisClass(); class != "" {
			r.addField(field{class: class, name: strings.TrimLeft(w, "@"), expr: r.value(n), at: r.t[i].start})
		}
	case op && !notCalled["ruby"][w]:
		r.assign(i, r.value(n))
	case next == ',' && starts:
		for n := i; n < i+20 && r.kind(n) == tokWord; n += 2 {
			if r.kind(n+1) != '=' && r.kind(n+1) != ',' {
				break
			}
			r.assign(n, "")
		}
	case next == tokFat && r.t[i].up < 0: // rescue E => e
		if r.kind(i+2) == tokWord {
			r.assign(i+2, "")
		}
	}
}

func (r *reader) rubyDef(i int) {
	n := i + 1
	if r.kind(n+1) == tokMember { // def self.name
		n += 2
	}
	name := r.word(n)
	if name == "" || r.t[n].first {
		return
	}
	r.declared = n
	n++
	s := &Symbol{Kind: KindFunction, Name: name}
	if r.kind(n) == '=' && r.t[n].start == r.t[n-1].end && (r.kind(n+1) == '(' || r.kind(n+1) == tokWord) {
		s.Name += "=" // a setter
		n++
	}
	var params []param
	body := n - 1
	if r.kind(n) == '(' && r.t[n].start == r.t[n-1].end {
		params = r.params(n)
		body = r.after(n) - 1
		n = body + 1
	} else {
		end := n
		for end < len(r.t) && !r.t[end].first && r.kind(end) != ';' && r.kind(end) != '=' {
			end++
		}
		for _, part := range r.split(n, end) {
			if p, ok := r.param(part[0], part[1]); ok {
				params = append(params, p)
			}
		}
		if end > n && r.kind(end) != '=' {
			body, n = end-1, end
		}
	}
	first := r.lineFirst(i)
	before := len(r.syms)
	r.openBlock(s, inFunction, first, first, body, "")
	if len(r.syms) == before {
		return
	}
	r.setParams(s, params, "")
	// On one line: def a = b, and def a; b; end.
	last := n
	for r.kind(last) != 0 && !r.t[last].first {
		last++
	}
	last--
	if top := r.top(); top.kind == inFunction && (r.kind(n) == '=' && !r.t[n].first || r.word(last) == "end" && last >= n) {
		if top.end = max(last, body); r.kind(n) == '=' {
			s.body.Start = int(r.t[n].end)
		}
		s.to = r.t[top.end].end
		if s.body.End = int(s.to); r.word(last) == "end" {
			s.body.End = int(r.t[last].start)
		}
	}
	r.jump = r.declared
}

func (r *reader) rubyClass(i int, w string) {
	n := i + 1
	name := r.word(n)
	for n++; r.kind(n) == tokScope && len(name) <= maxNameBytes; n += 2 {
		name += "." + r.word(n+1)
	}
	if name == "" {
		s := *r.top() // class << self
		s.indent, s.single = r.column(r.lineFirst(i)), true
		for n = i + 1; r.kind(n) != 0 && !r.t[n].first; n++ {
			if r.word(n) == "end" { // of the same line
				s.end = n
				break
			}
		}
		r.push(s)
		return
	}
	body := n - 1
	kind, k := KindClass, byte(inClass)
	if w == "module" {
		kind, k = KindModule, inModule
	}
	owner := r.top().owner
	class := joinName(owner, name)
	if r.kind(n) == '<' && !r.t[n].first {
		if end := r.typeEnd(n+1, len(r.t)); end > n+1 {
			r.addBase(base{class: class, name: r.typeText(n+1, end), at: r.t[i].start})
			body = end - 1
			n = end
		}
	}
	if dot := strings.LastIndexByte(name, '.'); dot >= 0 {
		owner, name = joinName(owner, name[:dot]), name[dot+1:]
	}
	before := len(r.syms)
	r.openBlock(&Symbol{Kind: kind, Name: name, Owner: owner}, k, i, i, body, class)
	if len(r.syms) == before {
		return
	}
	last := n
	for r.kind(last) != 0 && !r.t[last].first {
		last++
	}
	if last--; r.word(last) == "end" && last > n-1 {
		s := r.syms[len(r.syms)-1]
		r.top().end = last
		s.to = r.t[last].end
		s.body.End = int(r.t[last].start)
	}
	r.jump = n - 1
}
