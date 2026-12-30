package codegraph

import (
	"path"
	"slices"
	"strconv"
	"strings"
)

// params reads the parameters of the function whose bracket opens at paren.
func (r *reader) params(paren int) []param {
	end := int(r.t[paren].match)
	if end < 0 {
		return nil
	}
	var params []param
	for _, part := range r.split(paren+1, end) {
		if p, ok := r.param(part[0], part[1]); ok {
			params = append(params, p)
		}
	}
	return params
}

// param reads one parameter from the tokens i to end. It reports false for what is none.
func (r *reader) param(i, end int) (param, bool) {
	var p param
	stop := end // in front of the default value
	for n := i; n < end; n++ {
		if k := r.kind(n); k == '=' {
			p.optional, stop = true, n
			break
		} else if k == '(' || k == '[' || k == '{' {
			n = r.after(n) - 1
		}
	}
	colon := func() int {
		for n := i; n < stop; n++ {
			if k := r.kind(n); k == ':' {
				return n
			} else if k == '(' || k == '[' || k == '{' {
				n = r.after(n) - 1
			}
		}
		return stop
	}
	typed := func(from, to int) string {
		if t := r.typeText(from, to); t != "" {
			return "{" + t + "}"
		}
		return ""
	}
	switch r.lang {
	case "javascript", "typescript":
		for r.kind(i) == '@' {
			if i += 2; r.kind(i) == '(' {
				i = r.after(i)
			}
		}
		for i+1 < stop && r.kind(i+1) == tokWord && typeWords[r.word(i)] {
			p.field = true
			i++
		}
		if r.text(i, i+1) == "..." {
			p.variadic = true
			i++
		}
		c := colon()
		p.expr = typed(c+1, stop)
		if r.kind(c-1) == '?' {
			p.optional = true
			c--
		}
		if p.name = r.pattern(i, c); r.kind(i) == '{' || r.kind(i) == '[' {
			p.pattern = [2]int{i, c}
		}
		p.receiver = p.name == "this"
	case "python":
		switch r.text(i, i+1) {
		case "*":
			p.variadic = true
			for r.kind(i) == '*' {
				i++
			}
		case "/":
			return p, false
		}
		c := colon()
		p.name, p.expr = r.word(i), typed(c+1, stop)
		if p.name == "" { // a * alone
			return p, false
		}
	case "ruby":
		switch r.text(i, i+1) {
		case "*", "&":
			p.variadic = true
			i++
			if r.kind(i) == '*' {
				i++
			}
		}
		if p.name = r.word(i); r.kind(i+1) == ':' {
			p.optional = true
		}
	case "php":
		for n := i; n < stop; n++ {
			w := r.word(n)
			p.field = p.field || w == "private" || w == "public" || w == "protected"
			p.variadic = p.variadic || r.text(n, n+1) == "..."
			if strings.HasPrefix(w, "$") {
				p.name = w
				p.expr = typed(i, n)
			}
		}
	case "rust":
		c := colon()
		last := r.word(c - 1)
		if last == "self" {
			p.receiver = true
			return p, true
		}
		p.expr = typed(c+1, stop)
		p.name = strings.Join(strings.Fields(strings.TrimPrefix(r.text(i, c), "mut ")), " ")
		if r.kind(c-1) == ')' && r.kind(c-3) == '(' { // State(app): State<App>
			p.name = r.word(c - 2)
			if a := strings.IndexByte(p.expr, '<'); a > 0 && strings.HasSuffix(p.expr, ">}") {
				p.expr = "{" + p.expr[a+1:len(p.expr)-2] + "}"
			}
		} else if r.kind(c-1) == tokWord { // pub name, ref name
			p.name = last
		} else {
			p.pattern = [2]int{i, c}
		}
	default:
		n := stop - 1
		for n > i && r.kind(n) == ']' {
			n = r.before(n) - 1
		}
		if r.kind(n) == ')' && r.c { // int (*name)(int)
			for m := i; m < n; m++ {
				if r.kind(m) == '(' && r.kind(m+1) == '*' {
					p.name = r.word(m + 2)
				}
			}
			if p.name == "" {
				p.name = "_"
			}
			return p, true
		}
		if r.text(n, n+1) == "..." && r.c {
			p.name, p.variadic = "...", true
			return p, true
		}
		p.name = r.word(n)
		if n == i || r.kind(n) != tokWord || r.kind(n-1) == tokScope || r.kind(n-1) == tokMember {
			if p.name == "void" || n < i {
				return p, false
			}
			p.name, n = "_", n+1 // a type alone
		}
		p.receiver = r.lang == "java" && p.name == "this"
		p.variadic = r.text(n-1, n) == "..." || r.lang == "csharp" && r.word(i) == "params"
		p.expr = typed(i, n)
	}
	if p.name == "" {
		p.name = "_"
	}
	return p, true
}

// blockEnd returns the end of the block around a token. What stands in the brackets of a
// loop or a catch belongs to the block behind them.
func (r *reader) blockEnd(i int) int32 {
	up := r.t[i].up
	for n := 0; up >= 0 && r.t[up].kind != '{'; n++ {
		if n == 50 {
			return r.t[i].end
		}
		if body := r.after(int(up)); r.t[up].kind == '(' && r.kind(body) == '{' && headWords[r.word(int(up)-1)] {
			up = int32(body)
			break
		}
		up = r.t[up].up
	}
	if up >= 0 && r.t[up].match >= 0 {
		return r.t[r.t[up].match].start
	}
	return int32(len(r.src))
}

var headWords = words("for foreach catch using try await")

// functionRange returns the place of the function around the reader. That of the file
// starts in front of it, where no function does.
func (r *reader) functionRange() (from, to int32) {
	for i := len(r.scopes) - 1; i > 0; i-- {
		if s := r.scopes[i]; s.kind == inFunction {
			return r.syms[s.sym].from, r.syms[s.sym].to
		}
	}
	return -1, int32(len(r.src))
}

// declareVar notes a variable that is declared at the token i. In the body of a class it
// is a field.
func (r *reader) declareVar(i int, expr, made string) {
	top := r.top()
	if top.kind == inClass && int(r.t[i].up) == top.open {
		r.addField(field{class: top.class, name: strings.TrimPrefix(r.word(i), "$"), expr: expr, at: r.t[i].start})
		return
	}
	r.addVar(r.word(i), variable{expr: expr, made: made, from: r.t[i].end, to: r.blockEnd(i), at: r.t[i].start})
}

// declareWords notes the names in the brackets at the token i as variables of which nothing
// is known.
func (r *reader) declareWords(i int) {
	for n, end := i+1, r.after(i); n < end; n++ {
		if r.kind(n) == tokWord {
			r.declareVar(n, "", "")
		}
	}
}

// madeAs returns the value when it is a new object of just the type that is declared.
func madeAs(typ, value string) string {
	if name := strings.Trim(typ, "{}*& "); name != "" && (value == "{new "+name+"}" || value == name+"()") {
		return value
	}
	return ""
}

// madeAgain notes that a variable whose declaration has its type gets another value.
func (r *reader) madeAgain(i int) {
	vs := r.vars[r.word(i)]
	for n := max(len(vs)-maxSteps, 0); n < len(vs); n++ {
		if at := r.t[i].start; vs[n].from <= at && at < vs[n].to && at != vs[n].at {
			vs[n].made = ""
		}
	}
}

// pattern returns the names of a parameter that is taken apart, without their values.
func (r *reader) pattern(i, end int) string {
	if r.kind(i) != '{' && r.kind(i) != '[' {
		return strings.Join(strings.Fields(r.text(i, end)), " ")
	}
	var names []string
	for _, part := range r.split(i+1, r.after(i)-1) {
		n := part[0]
		for n < part[1] && r.kind(n) != '=' {
			n = r.after(n)
		}
		names = append(names, strings.Join(strings.Fields(r.text(part[0], n)), " "))
	}
	return r.text(i, i+1) + strings.Join(names, ", ") + r.text(r.after(i)-1, r.after(i))
}

// bindings calls add for each name that the pattern of JavaScript at the token i gives a
// value, with what is known of it when the whole is value, and whether it has another one
// for the case that this is missing.
func (r *reader) bindings(i int, value string, depth int, add func(name int, expr string, other bool)) {
	if depth > 2*maxSteps {
		return
	}
	object := r.kind(i) == '{'
	end := r.after(i) - 1
	for n := i + 1; n < end; n++ {
		at, named, other := n, false, false
		stop := n
		for ; stop < end && r.kind(stop) != ','; stop = r.after(stop) {
			switch k := r.kind(stop); {
			case k == ':' && object && !named && !other:
				at, named = stop+1, true
			case k == '=':
				other = true
			}
		}
		expr := ""
		if object && value != "" && !other && r.kind(n) == tokWord {
			expr = value + "." + r.word(n)
		}
		if r.text(at, at+1) == "..." {
			at, expr = at+1, ""
		}
		switch r.kind(at) {
		case tokWord:
			add(at, expr, other)
		case '{', '[':
			r.bindings(at, expr, depth+1, add)
		}
		n = stop
	}
}

// patternRust calls add for each name that a pattern in the tokens i to end gives a value.
func (r *reader) patternRust(i, end int, add func(name int)) {
	if i >= end {
		return
	}
	level := r.t[i].up
	for n := i; n < end; n++ {
		switch next := r.kind(n + 1); {
		case r.t[n].up == level && (r.kind(n) == ':' || r.word(n) == "if"): // its type, or what it asks for
			return
		case r.kind(n) != tokWord || next == '(' || next == '{' || next == tokScope || next == '!' || r.kind(n-1) == tokScope || r.kind(n-1) == tokMember:
		case next == ':' && r.t[n].up != level: // a field in front of its own pattern
		default:
			if w := r.word(n); !typeWords[w] && !patternWords[w] && (w[0] < 'A' || w[0] > 'Z') {
				add(n)
			}
		}
	}
}

var patternWords = words("box true false _ self")

// bindRust notes the names of a pattern, which are known from the token i to an offset.
func (r *reader) bindRust(i, end int, to int32) {
	r.patternRust(i, end, func(n int) {
		r.addVar(r.word(n), variable{from: r.t[i].start, to: to, at: r.t[n].start})
	})
}

// closureRust notes the parameters of the closure whose first bar is at i.
func (r *reader) closureRust(i int) {
	p := r.kind(i - 1)
	if i == r.bar || i-1 != r.bar && p != 0 && strings.IndexByte("(,={;}[", p) < 0 && p != tokFat && r.word(i-1) != "move" && r.word(i-1) != "return" && r.word(i-1) != "else" {
		return
	}
	bar := i + 1
	for ; r.text(bar, bar+1) != "|"; bar = r.after(bar) {
		if k := r.kind(bar); bar > i+maxHeadTokens || k == 0 || k == ';' || k == '}' {
			return
		}
	}
	r.bar = bar
	to := r.exprEndRust(bar + 1)
	for _, part := range r.split(i+1, bar) {
		r.bindRust(part[0], part[1], to)
	}
}

// exprEndRust returns where the block or the expression at the token i ends.
func (r *reader) exprEndRust(i int) int32 {
	if r.kind(i) == tokResult { // the type of the result
		for i < len(r.t) && r.kind(i) != '{' && r.kind(i) != ';' {
			i++
		}
	}
	if r.kind(i) == '{' {
		return r.t[r.after(i)-1].end
	}
	return r.t[r.exprStop(i)].end
}

// armRust notes the names of the pattern in front of the => at i, which are known in its
// arm of the match.
func (r *reader) armRust(i int) {
	start := i
back:
	for n := 0; start > 0 && n < maxHeadTokens; n++ {
		p := start - 1
		switch k := r.kind(p); k {
		case ',', ';', '{', '(', '[':
			break back
		case '}': // that of the arm before, or of a pattern with fields
			if next := r.kind(start); next != tokFat && next != tokOther && r.word(start) != "if" || r.kind(r.before(p)-1) != tokWord {
				break back
			}
			p = r.before(p)
		case ')', ']':
			p = r.before(p)
		}
		start = p
	}
	r.bindRust(start, i, r.exprEndRust(i+1))
}

// assign notes an assignment that declares nothing.
func (r *reader) assign(i int, expr string) {
	from, to := r.rangeOf(r.word(i))
	r.addVar(r.word(i), variable{expr: expr, from: from, to: to, at: r.t[i].start, loose: true})
}

// rangeOf is functionRange, or the file for a name that Python has as global there.
func (r *reader) rangeOf(name string) (from, to int32) {
	from, to = r.functionRange()
	if of, ok := r.globals[name]; ok && of == from {
		return -1, int32(len(r.src))
	}
	return from, to
}

// importAs notes an import. One that stands in a function gives its name the value from
// one offset to another; from is -1 for a file.
func (r *reader) importAs(im Import, at, from, to int32) {
	if of, ok := r.globals[im.Alias]; ok && of == from {
		from = -1
	}
	n := len(r.f.Imports)
	if from >= 0 {
		im.from, im.to = from, to
	}
	r.addImport(r.f, im, int(at))
	if from < 0 || im.Alias == "" || im.Alias == "*" {
		return
	}
	expr := ""
	if n < len(r.f.Imports) {
		if same := slices.IndexFunc(r.f.Imports[:n], func(o Import) bool { return o.Alias == im.Alias && o.Path == im.Path && o.Name == im.Name }); same >= 0 {
			n = same
		}
		expr = "<" + strconv.Itoa(n) + ">"
	}
	r.addVar(im.Alias, variable{expr: expr, from: from, to: to, at: at, loose: true})
}

// variable notes the variable or field that is declared or assigned at the word i, with
// what is known of its value.
func (r *reader) variable(i int) {
	top := r.top()
	if top.kind == inFunction && i <= top.open {
		return // in the header, which setParams reads
	}
	w, prev, next := r.word(i), r.kind(i-1), r.kind(i+1)
	starts := prev == 0 || prev == ';' || prev == '{' || prev == '}' || r.js && r.t[i].first && prev != tokMember && prev != tokOther || prev == ')' || prev == ':'
	direct := top.kind == inClass && int(r.t[i].up) == top.open
	switch {
	case r.js:
		switch {
		case w == "const" || w == "let" || w == "var":
			r.letJS(i)
		case w == "this" && starts && next == tokMember && r.kind(i+3) == '=':
			if class := r.thisClass(); class != "" {
				r.addField(field{class: class, name: r.word(i + 2), expr: r.value(i + 4), at: r.t[i].start})
			}
		case w == "module" && starts && r.word(i+2) == "exports" && r.kind(i+3) == '=':
			r.exports["default"] = r.value(i + 4)
		case direct && (next == ':' || next == '=' || next == '?' || next == '!'):
			n, expr := r.annotation(i + 1)
			if r.kind(n) == '=' {
				r.binds[n] = i
				if expr == "" {
					expr = r.value(n + 1)
				}
			}
			r.declareVar(i, expr, "")
		case next == '=' && prev == ':' && (r.binds[i+1] > 0 || r.kind(int(r.t[i].up)) == '('): // the type in let a: T = 1
		case next == '=' && starts:
			r.assign(i, r.value(i+2))
		case prev == '(' && r.word(i-2) == "catch":
			r.addVar(w, variable{from: r.t[i].start, to: r.blockEnd(i), at: r.t[i].start})
		case prev == '(' && r.word(i-2) == "for" && (r.word(i+1) == "of" || r.word(i+1) == "in"):
			r.assign(i, "")
		}
	case r.lang == "php":
		switch {
		case !strings.HasPrefix(w, "$"):
		case direct:
			expr := ""
			if t := r.word(i - 1); t != "" && !typeWords[t] && t != "var" {
				expr = "{" + t + "}"
			} else if next == '=' {
				expr = r.value(i + 2)
			}
			r.declareVar(i, expr, "")
		case w == "$this" && next == tokMember && r.kind(i+3) == '=':
			if class := r.thisClass(); class != "" {
				r.addField(field{class: class, name: r.word(i + 2), expr: r.value(i + 4), at: r.t[i].start})
			}
		case next == '=':
			r.assign(i, r.value(i+2))
		case r.word(i-1) == "as" || prev == tokFat && r.kind(i+1) == ')', prev == tokWord && r.kind(i+1) == ')': // foreach, catch
			expr := ""
			if start, _ := r.chainStart(i - 2); r.word(i-1) == "as" && next != tokFat {
				if expr, _ = r.chain(start, i-1); expr != "" {
					expr += "[]"
				}
			} else if prev == tokWord && r.word(i-1) != "as" {
				expr = "{" + r.word(i-1) + "}"
			}
			r.assign(i, expr)
		case r.kind(int(r.t[i].up)) == '[' || r.word(int(r.t[i].up)-1) == "list": // [$a, $b] = c, foreach (c as [$a, $b])
			if up := int(r.t[i].up); r.kind(r.after(up)) == '=' || r.word(up-1) == "as" {
				r.assign(i, "")
			}
		}
	case r.lang == "rust":
		if w != "let" && w != "for" {
			return
		}
		n := i + 1
		for r.word(n) == "mut" || r.kind(n) == '&' {
			n++
		}
		stop := n
		for steps := 0; steps < maxHeadTokens && stop < len(r.t) && r.kind(stop) != '=' && r.word(stop) != "in" && r.kind(stop) != ';'; steps++ {
			stop = r.after(stop)
		}
		if w == "for" && r.word(stop) != "in" { // impl A for B, for<'a>
			return
		}
		to := r.blockEnd(i)
		if w == "for" || r.word(i-1) == "if" || r.word(i-1) == "while" || r.text(i-1, i) == "&&" { // the names are those of the next block
			for body, steps := stop, 0; steps < maxHeadTokens && body < len(r.t) && r.kind(body) != ';'; body, steps = r.after(body), steps+1 {
				if r.kind(body) == '{' {
					to = r.t[r.after(body)-1].end
					break
				}
			}
		}
		if name := n; r.kind(n) == tokWord && (r.kind(n+1) == '=' || r.kind(n+1) == ':' || r.word(n+1) == "in" || r.kind(n+1) == ';') {
			expr := ""
			switch {
			case r.word(n+1) == "in":
				if expr = r.value(n + 2); expr == "" {
					expr, _ = r.chain(n+2, len(r.t))
				}
				if expr != "" {
					expr += "[]"
				}
			default:
				n, expr = r.annotation(n + 1)
				if expr == "" && r.kind(n) == '=' {
					expr = r.value(n + 1)
				}
			}
			r.addVar(r.word(name), variable{expr: expr, from: r.t[name].end, to: to, at: r.t[name].start})
			return
		}
		r.bindRust(n, stop, to)
	default:
		if r.lang == "cpp" && w == "auto" { // auto& [a, b] = c
			open := i + 1
			for r.kind(open) == '&' || r.text(open, open+1) == "&&" {
				open++
			}
			if r.kind(open) == '[' {
				r.declareWords(open)
				return
			}
		}
		if next == '=' || r.word(i-1) == "out" || r.word(i-1) == "ref" {
			r.madeAgain(i)
		}
		r.typedVariable(i, w, prev)
	}
}

// annotation reads the type behind a name, if there is one, and returns the token behind.
func (r *reader) annotation(n int) (end int, expr string) {
	for r.kind(n) == '?' || r.kind(n) == '!' {
		n++
	}
	if r.kind(n) != ':' {
		return n, ""
	}
	if end = r.typeEnd(n+1, len(r.t)); end > n+1 && (r.kind(end) == '=' || r.kind(end) == ';' || r.kind(end) == ',' || r.kind(end) == ')' || r.t[min(end, len(r.t)-1)].first) {
		return end, "{" + r.typeText(n+1, end) + "}"
	}
	for steps := 0; steps < 100 && end < len(r.t); steps++ { // the type of an object or a function
		switch k := r.kind(end); k {
		case '=', ';', ')', '}':
			return end, ""
		case '(', '[', '{':
			end = r.after(end)
		default:
			end++
		}
	}
	return end, ""
}

// letJS reads const, let and var, with all that they declare.
func (r *reader) letJS(i int) {
	for n := i + 1; ; {
		last := n // token of this declaration
		switch r.kind(n) {
		case tokWord:
			end, typ := r.annotation(n + 1)
			switch {
			case r.kind(end) == '=':
				if end > n+1 {
					r.binds[end] = n
				}
				if module, _ := r.require(end + 1); module != "" {
					from, to := r.rangeJS(i)
					r.importAs(Import{Alias: r.word(n), Path: module}, r.t[n].start, from, to)
				} else if value := r.value(end + 1); typ == "" {
					r.declareJS(i, n, value, "", r.t[n].start)
				} else {
					r.declareJS(i, n, typ, madeAs(typ, value), r.t[n].start)
				}
				last = r.exprStop(end + 1)
			case r.word(end) == "of" || r.word(end) == "in":
				r.declareJS(i, n, r.elementOf(end+1), "", r.t[n].start)
				return
			default:
				if typ == "" {
					typ = exprNull
				}
				r.declareJS(i, n, typ, "", r.t[n].start)
				last = end - 1
			}
		case '{', '[':
			end, value := r.annotation(r.after(n))
			module := ""
			switch {
			case r.kind(end) == '=':
				if module, _ = r.require(end + 1); module != "" {
					value = "<>"
				} else if value == "" {
					value = r.value(end + 1)
				}
				last = r.exprStop(end + 1)
			case r.word(end) == "of" || r.word(end) == "in":
				value = r.elementOf(end + 1)
			}
			r.bindings(n, value, 0, func(name int, expr string, other bool) {
				at := r.t[name].start
				if key, ok := strings.CutPrefix(expr, "<>."); ok && !strings.Contains(key, ".") {
					from, to := r.rangeJS(i)
					r.importAs(Import{Alias: r.word(name), Path: module, Name: key}, at, from, to)
					return
				} else if ok {
					expr = ""
				}
				if other { // the value in the pattern is one of two
					at = -1
				}
				r.declareJS(i, name, expr, "", at)
			})
		}
		if last == n || r.kind(last+1) != ',' {
			if r.kind(n) != tokWord || r.kind(n+1) != ',' {
				return
			}
		}
		n = last + 2
	}
}

// elementOf returns what is known of the elements of the expression at the token i.
func (r *reader) elementOf(i int) string {
	expr, _ := r.chain(i, len(r.t))
	if expr != "" {
		expr += "[]"
	}
	return expr
}

// declareJS notes the variable at the token name, which const, let or var at i declares.
func (r *reader) declareJS(i, name int, expr, made string, at int32) {
	from, to := r.rangeJS(i)
	if from < 0 {
		to = int32(len(r.src))
	}
	r.addVar(r.word(name), variable{expr: expr, made: made, from: from, to: to, at: at, loose: r.word(i) == "var" && expr != ""})
}

// rangeJS returns where the names can be used that const, let or var at the token i
// declares: in the block around it, or for var in the function. from is -1 when that is
// the file.
func (r *reader) rangeJS(i int) (from, to int32) {
	up := r.t[i].up
	for n := 0; up >= 0 && n < maxDepth; n++ {
		open := int(up)
		if r.t[up].kind == '(' && r.word(i) != "var" && headWords[r.word(open-1)] {
			end := r.after(open)
			for steps := 0; steps < maxHeadTokens && end < len(r.t)-1 && r.kind(end) != '{' && r.kind(end) != ';' && r.kind(end) != '}'; steps++ {
				end = r.after(end)
			}
			return r.t[up].start, r.t[r.after(end)-1].end
		}
		if r.t[up].kind == '{' && (r.word(i) != "var" || r.functionBody(open)) {
			if m := r.t[up].match; m >= 0 {
				return r.t[up].start, r.t[m].start
			}
			return r.t[up].start, int32(len(r.src))
		}
		up = r.t[up].up
	}
	return -1, int32(len(r.src))
}

// functionBody reports whether the brace at the token i opens the body of a function of
// JavaScript, and not only a block of its statements.
func (r *reader) functionBody(i int) bool {
	switch r.kind(i - 1) {
	case tokFat, '>', ']':
		return true
	case ')':
		before := r.word(r.before(i-1) - 1)
		return !headWords[before] && before != "if" && before != "while" && before != "switch" && before != "with"
	case tokWord:
		before := r.word(i - 1)
		return before != "else" && before != "do" && before != "try" && before != "finally" && before != "catch"
	}
	return false
}

// quoted returns the text of the literal that starts at i, as it is in the file.
func (r *reader) quoted(i int) string {
	if r.kind(i) != tokQuote || r.kind(i+1) != tokQuote {
		return ""
	}
	return r.f.Content[r.t[i].end:r.t[i+1].start]
}

// require returns the module of require("x") and of await import("x").
func (r *reader) require(i int) (module string, end int) {
	if r.word(i) == "await" {
		i++
	}
	if w := r.word(i); (w == "require" || w == "import") && r.kind(i+1) == '(' && r.kind(i+4) == ')' {
		if next := r.kind(i + 5); next != tokMember && next != '(' {
			return r.quoted(i + 2), i + 5
		}
	}
	return "", i
}

// typedVariable reads Type name in Java, C#, C and C++.
func (r *reader) typedVariable(i int, w string, prev byte) {
	switch prev {
	case 0, ';', '{', '}', '(', ')', ':', ']':
	case ',':
		if w != "var" { // (var a, var b) = c
			return
		}
	case tokWord:
		at := i - 1 // the name of an annotation in front of it
		for n := 0; n < maxSteps && r.kind(at-1) == tokMember; n++ {
			at -= 2
		}
		if p := r.word(i - 1); p != "instanceof" && p != "is" && p != "else" && p != "do" && p != "case" && p != "out" && r.kind(at-1) != '@' {
			return
		}
	default:
		return
	}
	n := r.typeEnd(i, len(r.t))
	if n == i || r.kind(n) != tokWord {
		return
	}
	expr := "{" + r.typeText(i, n) + "}"
	base := strings.TrimRight(strings.Trim(expr, "{}"), "*& ")
	inferred := expr == "{var}" || expr == "{auto}"
	for steps := 0; steps < 20; steps++ {
		name := n
		switch next := r.kind(n + 1); {
		case next == '=' || next == ';' || next == ',' || next == ')' || next == '[' || next == ':' || next == '{' && r.c || next == tokOther && r.text(n+1, n+2) == "&&":
		case r.word(n+1) == "in":
		default:
			return
		}
		value, made := expr, ""
		if inferred {
			value = ""
			switch {
			case r.kind(n+1) == '=':
				value = r.value(n + 2)
				if typ := strings.TrimSuffix(strings.TrimPrefix(value, "{new "), "}"); value == "{new "+typ+"}" { // which it keeps
					value, made = "{"+typ+"}", value
					if r.lang == "cpp" {
						value = "{" + typ + "*}"
					}
				}
			case r.kind(n+1) == ':' || r.word(n+1) == "in":
				if value, _ = r.chain(n+2, len(r.t)); value != "" {
					value += "[]"
				}
			}
		} else if r.kind(n+1) == '[' {
			value = "{" + strings.Trim(expr, "{}") + "[]}"
		} else if r.kind(n+1) == '=' {
			made = madeAs(expr, r.value(n+2))
		}
		r.declareVar(name, value, made)
		if r.kind(int(r.t[name].up)) == '(' {
			return
		}
		for n++; n < len(r.t) && r.kind(n) != ','; { // int a = 1, *b
			switch r.kind(n) {
			case ';', ')', '}', ':':
				return
			case '(', '[', '{':
				n = r.after(n)
			default:
				n++
			}
		}
		if expr = "{" + base + "}"; inferred {
			expr = ""
		}
		for n++; r.kind(n) == '*' || r.kind(n) == '&'; n++ {
			expr = "{" + base + "*}"
		}
		if r.kind(n) != tokWord {
			return
		}
	}
}

func (r *reader) statementEnd(i int) int {
	for i < len(r.t) && r.kind(i) != ';' {
		i++
	}
	return i
}

// importJS reads import and export.
func (r *reader) importJS(i int, w string) bool {
	at := int(r.t[i].start)
	n := i + 1
	export := w == "export"
	if !export && (r.kind(n) == '(' || r.kind(n) == tokMember) {
		return false
	}
	if r.word(n) == "type" && r.kind(n+1) != '=' && r.word(n+1) != "from" && !(export && r.kind(n+1) == tokWord) {
		n++
	}
	var found []Import
	if r.kind(n) == tokWord && !export { // the default
		found = append(found, Import{Alias: r.word(n), Name: "default"})
		if n++; r.kind(n) == ',' {
			n++
		}
	}
	switch r.kind(n) {
	case '*':
		im := Import{Alias: "*"}
		if n++; r.word(n) == "as" {
			im.Alias = r.word(n + 1)
			n += 2
		}
		found = append(found, im)
	case '{':
		end := r.after(n)
		for _, part := range r.split(n+1, end-1) {
			p := part[0]
			if r.word(p) == "type" && r.kind(p+1) == tokWord {
				p++
			}
			im := Import{Alias: r.word(p), Name: r.word(p)}
			if r.word(p+1) == "as" {
				im.Alias = r.word(p + 2)
			}
			if im.Name != "" {
				found = append(found, im)
			}
		}
		n = end
	}
	path := ""
	if r.word(n) == "from" {
		path = r.quoted(n + 1)
		n += 3
	} else if r.kind(n) == tokQuote && !export {
		path = r.quoted(n)
		found = []Import{{}}
		n += 2
	}
	switch {
	case path != "":
		for _, im := range found {
			im.Path, im.export = path, export
			r.addImport(r.f, im, at)
		}
	case export && r.kind(i+1) == '{': // export { a as b }
		for _, im := range found {
			r.exports[im.Alias] = im.Name
		}
	case export && r.word(i+1) == "default":
		if next := r.word(i + 2); next != "function" && next != "class" && next != "async" && next != "abstract" {
			r.exports["default"] = r.value(i + 2)
		} else if next := r.word(i + 3); next != "" && next != "extends" && next != "function" {
			r.exports["default"] = next
		} else if next == "function" {
			r.exports["default"] = r.word(i + 4)
		}
		return false
	default:
		return false
	}
	r.jump = max(n-1, i)
	return true
}

// importJava reads package and import.
func (r *reader) importJava(i int, w string) {
	end := r.statementEnd(i)
	n := i + 1
	static := r.word(n) == "static"
	if static {
		n++
	}
	name := strings.Join(strings.Fields(r.text(n, end)), "")
	r.jump = end
	if w == "package" {
		r.f.Package = name
		return
	}
	module, last := path.Ext(name), ""
	last = strings.TrimPrefix(module, ".")
	module = strings.TrimSuffix(name, module)
	im := Import{Alias: last, Path: module, Name: last}
	if last == "*" {
		im.Name = ""
	}
	if static {
		im.Path = "static " + module
	}
	r.addImport(r.f, im, int(r.t[i].start))
}

// usingCSharp reads a using directive.
func (r *reader) usingCSharp(i int) {
	end := r.statementEnd(i)
	r.jump = end
	n := i + 1
	static := r.word(n) == "static"
	if static {
		n++
	}
	im := Import{Alias: "*"}
	if r.kind(n+1) == '=' {
		im.Alias = r.word(n)
		n += 2
	}
	im.Path = strings.Join(strings.Fields(r.text(n, end)), "")
	if im.Alias != "*" {
		if dot := strings.LastIndexByte(im.Path, '.'); dot > 0 {
			im.Path, im.Name = im.Path[:dot], im.Path[dot+1:]
		}
	}
	if static {
		im.Path = "static " + im.Path
	}
	r.addImport(r.f, im, int(r.t[i].start))
}

// usePHP reads use A\B, A\C as D and use A\{B, C}.
func (r *reader) usePHP(i int) {
	end := r.statementEnd(i)
	r.jump = end
	n := i + 1
	if r.word(n) == "function" || r.word(n) == "const" {
		n++
	}
	prefix := ""
	if r.kind(n+1) == '{' {
		prefix = r.word(n)
		end = r.after(n+1) - 1
		n += 2
	}
	for _, part := range r.split(n, end) {
		full := strings.Trim(prefix+r.word(part[0]), `\`)
		at := strings.LastIndexByte(full, '\\')
		im := Import{Alias: full[at+1:], Name: full[at+1:], Path: full[:max(at, 0)]}
		if r.word(part[0]+1) == "as" {
			im.Alias = r.word(part[0] + 2)
		}
		if im.Path == "" {
			im.Path = `\`
		}
		r.addImport(r.f, im, int(r.t[part[0]].start))
	}
}

// useRust reads the names of a use, those in braces included.
func (r *reader) useRust(i int) {
	from, to := int32(-1), int32(0)
	if r.top().kind == inFunction && r.t[i].up >= 0 {
		from, to = r.t[r.t[i].up].start, r.blockEnd(i)
	}
	end := r.statementEnd(i)
	r.jump = end
	inline := 0 // modules around the reader that are written in this file
	for _, s := range r.scopes {
		if s.kind == inModule {
			inline++
		}
	}
	var prefixes []string // of the braces around a name
	module := ""
	for n := i + 1; n < end; n++ {
		switch r.kind(n) {
		case '{':
			if len(prefixes) == maxSteps {
				return
			}
			prefixes = append(prefixes, module)
		case '}':
			if len(prefixes) == 0 {
				return
			}
			module = prefixes[len(prefixes)-1]
			prefixes = prefixes[:len(prefixes)-1]
		case ',':
			if module = ""; len(prefixes) > 0 {
				module = prefixes[len(prefixes)-1]
			}
		case '*':
			r.addImport(r.f, Import{Alias: "*", Path: module}, int(r.t[n].start))
		case tokWord:
			w := r.word(n)
			if r.kind(n+1) == tokScope {
				if module = module + "::" + w; len(module) > maxNameBytes {
					return
				}
				module = strings.TrimPrefix(module, "::")
				n++
				continue
			}
			im := Import{Alias: w, Name: w, Path: module}
			for up := 0; up < inline && strings.HasPrefix(im.Path+"::", "super::"); up++ { // still this file
				im.Path = strings.TrimPrefix(strings.TrimPrefix(im.Path, "super"), "::")
			}
			if im.Path == "" && module != "" {
				im.Path = "self"
			}
			if w == "self" { // use a::b::{self}
				at := strings.LastIndex(module, "::")
				im.Path, im.Name = module[:max(at, 0)], strings.TrimPrefix(module[max(at, 0):], "::")
				im.Alias = im.Name
			}
			if r.word(n+1) == "as" {
				im.Alias = r.word(n + 2)
				n += 2
			}
			r.importAs(im, r.t[min(n, len(r.t)-1)].start, from, to)
		}
	}
}
