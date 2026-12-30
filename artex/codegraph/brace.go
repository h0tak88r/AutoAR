package codegraph

import "strings"

// The languages whose blocks stand in braces: JavaScript, TypeScript, Java, PHP, C, C++,
// Rust and C#. One pass over the tokens finds the headers of classes and functions, the
// variables whose type is visible, imports and calls.

func words(list string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(list) {
		m[w] = true
	}
	return m
}

// notCalled are words with a bracket behind them that call nothing.
var notCalled = func() map[string]map[string]bool {
	js := words("if for while switch catch return typeof function await void delete in of instanceof new do else yield case throw super import async with constructor")
	c := words("if for while switch catch return sizeof defined alignof _Alignof alignas _Alignas typeof __typeof__ decltype noexcept static_assert _Static_assert " +
		"__attribute__ __declspec __asm__ asm throw new delete else do case int char void long short unsigned signed float double bool auto goto operator requires " +
		"explicit co_return co_await co_yield static_cast dynamic_cast const_cast reinterpret_cast typeid va_arg offsetof __builtin_expect and or not")
	return map[string]map[string]bool{
		"javascript": js, "typescript": js, "c": c, "cpp": c,
		"java":   words("if for while switch catch return synchronized try new throw else do case assert super this int long char byte short float double boolean"),
		"csharp": words("if for foreach while switch catch return using lock fixed when typeof sizeof nameof default checked unchecked new throw else do case base this await in is as and or not yield where var int string bool object"),
		"php": words("if elseif for foreach while switch catch match return function fn isset empty unset list array exit die echo print and or xor not new clone throw else do case use declare include include_once require require_once " +
			"yield static self parent"),
		"rust": words("if for while match return fn loop else in as let mut ref move impl where unsafe async await dyn use pub crate Some Ok Err None Box"),
		"python": words("if for while return and or not in is lambda print del assert yield await elif else except with raise from import exec async class def pass " +
			"int str float bool list dict set tuple bytes object super"),
		"ruby": words("if unless while until case when return and or not yield super puts raise defined? def class module end then do else elsif begin rescue ensure in lambda proc print p require require_relative alias undef break next redo retry self nil true false __method__"),
	}
}()

var classWords = map[string]map[string]string{
	"javascript": {"class": KindClass},
	"typescript": {"class": KindClass, "interface": KindInterface, "enum": KindEnum, "namespace": KindModule, "module": KindModule},
	"java":       {"class": KindClass, "interface": KindInterface, "enum": KindEnum, "record": KindClass},
	"csharp":     {"class": KindClass, "interface": KindInterface, "enum": KindEnum, "struct": KindStruct, "record": KindClass, "namespace": "package"},
	"php":        {"class": KindClass, "interface": KindInterface, "enum": KindEnum, "trait": KindTrait, "namespace": "package"},
	"c":          {"struct": KindStruct, "union": KindStruct, "enum": KindEnum},
	"cpp":        {"class": KindClass, "struct": KindStruct, "union": KindStruct, "enum": KindEnum, "namespace": KindModule},
	"rust":       {"struct": KindStruct, "union": KindStruct, "enum": KindEnum, "trait": KindTrait, "mod": KindModule, "impl": "impl"},
}

func (r *reader) typed() bool { return r.c || r.lang == "java" || r.lang == "csharp" }

func (r *reader) readBraces() {
	r.scopes = []scope{{kind: inFile, sym: -1, open: -1, end: len(r.t)}}
	r.routes = r.routeNames()
	r.binds, r.declared, r.bar = map[int]int{}, -1, -1
	assigned := false // an = stands before in this statement of the scope
	for i := 0; i < len(r.t); i++ {
		if r.ends(i) {
			return
		}
		for len(r.scopes) > 1 && r.top().end < i {
			r.scopes = r.scopes[:len(r.scopes)-1]
		}
		switch k := r.kind(i); k {
		case ';', '}':
			assigned = false
		case '=':
			assigned = assigned || int(r.t[i].up) == r.top().open
		case '{':
			assigned = false
			if r.js {
				r.object(i)
				r.assignPattern(i)
			} else if r.c && r.kind(i-1) == tokQuote && r.word(i-3) == "extern" { // extern "C" {
				r.push(scope{kind: inFile, sym: -1, open: i, end: r.closing(i)})
			} else if top := r.top(); r.lang == "java" && top.kind == inClass && int(r.t[i].up) == top.open && r.word(i-1) != "static" && (r.kind(i-1) == tokWord || r.kind(i-1) == ')') {
				r.push(scope{kind: inClass, sym: -1, owner: top.owner, class: top.class, open: i, end: r.closing(i), hidden: top.hidden}) // a constant of an enum
			}
		case tokFat, tokResult:
			if r.js || r.lang == "csharp" || r.lang == "java" {
				r.arrow(i)
			} else if r.lang == "rust" && k == tokFat {
				r.armRust(i)
			}
		case tokOther:
			if r.lang == "rust" && r.text(i, i+1) == "|" {
				r.closureRust(i)
			}
		case '#', '[':
			if r.js && k == '[' {
				r.assignPattern(i)
			}
			if end := r.attribute(i); end > i {
				i = end - 1
			}
		case '<':
			if r.js && r.kind(i-1) != tokWord && r.kind(i+1) == tokWord && r.word(i + 1)[0] <= 'Z' && r.t[i].end == r.t[i+1].start {
				r.call(i+1, -1, KindRef) // <Component
			}
		case tokWord:
			r.atWord(i, assigned)
			i = max(i, r.jump)
		}
	}
}

// attribute returns the end of an attribute that starts at i, or i: #[...] of Rust and
// PHP, [...] of C# and [[...]] of C++.
func (r *reader) attribute(i int) int {
	switch {
	case r.kind(i) == '#' && (r.lang == "rust" || r.lang == "php"):
		if r.kind(i+1) == '!' {
			i++
		}
		if r.kind(i+1) == '[' {
			return r.after(i + 1)
		}
	case r.kind(i) == '[' && (r.lang == "csharp" && r.top().kind != inFunction && strings.IndexByte(";{}]", max(r.kind(i-1), 1)) >= 0 || r.c && r.kind(i+1) == '['):
		return r.after(i)
	}
	return i
}

func (r *reader) atWord(i int, assigned bool) {
	w, prev := r.word(i), r.kind(i-1)
	member := prev == tokMember
	if !member && r.declare(i, w) {
		return
	}
	if i == r.declared {
		return
	}
	open := i + 1
	if r.c && w == "operator" { // operator==(a, b), operator()(a)
		for n := i + 2; n < i+5; n++ {
			if r.kind(n) == '(' && r.defines(i, n) {
				return
			}
		}
	}
	if r.lang == "rust" && r.kind(open) == tokScope && r.kind(open+1) == '<' {
		open++
	}
	if r.kind(open) == '<' {
		if n := r.angles(open, len(r.t)); r.kind(n) == '(' {
			open = n
		}
	}
	if r.js && r.kind(open) == tokMember && r.kind(open+1) == '(' {
		open++
	}
	if r.kind(open) == '(' {
		if (!assigned && !member || r.anonymous(i) >= 0) && r.defines(i, open) { // a class of Java without a name can be a value
			return
		}
		if !member && notCalled[r.lang][w] || r.lang == "java" && prev == '@' || r.prototype(i, assigned) {
			if r.lang == "rust" && (w == "let" || w == "for") { // let (a, b) = c;
				r.variable(i)
			}
			if r.js && w == "catch" && (r.kind(open+1) == '{' || r.kind(open+1) == '[') {
				end := r.after(r.after(open)) - 1 // of the block
				r.bindings(open+1, "", 0, func(name int, _ string, _ bool) {
					r.addVar(r.word(name), variable{from: r.t[open].start, to: r.t[end].end, at: r.t[name].start})
				})
			}
			if r.top().kind == inClass {
				r.noteVirtual(i, open)
			}
			if r.js && (w == "super" || w == "import" && r.kind(open+1) == tokQuote) || r.lang == "java" && (w == "super" || w == "this") || r.lang == "csharp" && prev == ':' && (w == "base" || w == "this") || r.lang == "php" && r.word(i-1) == "new" {
				r.call(i, open, KindCall)
			}
			return
		}
		if !member {
			r.variable(i)
		}
		if r.typed() && r.kind(i-1) == tokWord && r.top().kind == inFunction && !notType[r.word(i-1)] && !typeWords[r.word(i-1)] {
			if r.lang == "cpp" { // Foo x(1): the constructor of Foo
				r.addVar(w, variable{expr: "{" + r.word(i-1) + "}", from: r.t[i].start, to: r.blockEnd(i), at: r.t[i].start})
				r.construct(i-1, open, false)
			}
			return
		}
		if top := r.top(); r.lang == "cpp" && top.kind == inFunction && i < top.open && (prev == ':' || prev == ',') { // Foo() : Base(1), n(2) {
			r.construct(i, open, true)
			return
		}
		if r.c && !assigned && r.declares(i) {
			return
		}
		r.call(i, open, KindCall)
		return
	}
	if r.word(i-1) == "new" && r.kind(i+1) != '[' && r.kind(i+1) != tokMember && r.kind(i+1) != tokScope {
		r.call(i, -1, KindCall) // new Foo; new Foo { a = 1 }
		return
	}
	if !member {
		r.variable(i)
	}
	r.reference(i)
}

// prototype reports whether a name with a bracket behind it declares a function without a
// body, or an entry of an enum.
func (r *reader) prototype(i int, assigned bool) bool {
	top := r.top()
	if p := r.kind(i - 1); r.lang == "typescript" && (r.t[i].first || p == '{' || p == ';' || p == ',') && strings.IndexByte(":=<&", max(r.kind(int(r.t[i].up)-1), 1)) >= 0 && r.inType(i) {
		return true
	}
	if assigned || int(r.t[i].up) != top.open || top.kind == inFunction || r.kind(i-1) == '@' {
		return false
	}
	if top.kind == inClass {
		return r.lang != "php"
	}
	if !r.c {
		return false
	}
	start, _ := r.chainStart(i)
	switch r.kind(start - 1) {
	case tokWord:
		return !notType[r.word(start-1)]
	case '*', '&', '>':
		return true
	}
	return false
}

// declares reports whether a name of C with a bracket behind it stands outside of functions
// and of initialisers: a prototype behind a macro, or the macro itself.
func (r *reader) declares(i int) bool {
	top, up := r.top(), int(r.t[i].up)
	for n := 0; n < maxDepth && up > top.open && int(r.t[up].up) != top.open; n++ {
		up = int(r.t[up].up)
	}
	return top.kind != inFunction && (up == top.open || r.lang == "c" && (r.kind(up) == '(' || classWords["c"][r.word(up-1)] != ""))
}

// reference notes a name that is used as a value: an argument, or what is assigned.
func (r *reader) reference(i int) {
	switch r.lang {
	case "php":
		return
	case "java":
		if r.kind(i-1) != tokScope {
			return
		}
	case "rust": // a type, or a name in a pattern: Some((a, b)) =>
		if w := r.word(i); w[0] >= 'A' && w[0] <= 'Z' {
			return
		}
		for up, n := int(r.t[i].up), 0; (r.kind(up) == '(' || r.kind(up) == '{') && n < maxSteps; up, n = int(r.t[up].up), n+1 {
			if next := r.kind(r.after(up)); next == tokFat || next == '=' {
				return
			} else if next != ')' {
				break
			}
		}
	}
	n := i + 1
	if r.js && r.kind(n) == tokMember && r.word(n+1) == "bind" && r.kind(n+2) == '(' { // the same function
		n = r.after(n + 2)
	}
	switch next := r.kind(n); {
	case next == ',' || next == ')' || next == ';' || next == '}' || next == ']' || next == 0:
	case r.js && r.t[n].first && next != tokMember && next != '(' && next != '=':
	default:
		return
	}
	start, cut := r.chainStart(i)
	if w := r.word(i); cut || start == i && (notCalled[r.lang][w] || w == "this" || w == "self") {
		return
	}
	if up := int(r.t[i].up); r.js && r.kind(i+1) == ')' && start == up+3 && r.kind(up) == '(' && r.kind(up+1) == tokNumber && r.kind(up+2) == ',' && r.kind(i+2) == '(' {
		r.call(i, i+2, KindCall) // (0, a.b)(c), as Babel writes a.b(c)
		return
	}
	if up := int(r.t[i].up); r.js && (r.kind(up) == '{' || r.kind(up) == '[') && r.kind(r.after(up)) == '=' {
		return // const { a } = b
	}
	switch p := r.kind(start - 1); {
	case p == '(' || p == ',' || p == '=' || p == ':' || p == '[' || p == '{' && r.js || p == tokOther && r.text(start-1, start) == "+=":
	case p == '&' && r.c && (r.kind(start-2) == '(' || r.kind(start-2) == ',' || r.kind(start-2) == '='):
	case p == tokWord && (r.word(start-1) == "return" || r.word(start-1) == "default"):
	default:
		return
	}
	r.call(i, -1, KindRef)
}

// declare reads what a keyword declares. It reports true when the word is done with.
func (r *reader) declare(i int, w string) bool {
	if kind := classWords[r.lang][w]; kind != "" && r.kind(i-1) != tokScope && r.classDecl(i, w, kind) {
		return true
	}
	switch r.lang {
	case "javascript", "typescript":
		switch w {
		case "function":
			r.functionWord(i)
			return true
		case "import", "export":
			return r.importJS(i, w)
		}
	case "php":
		switch w {
		case "function", "fn":
			r.functionWord(i)
			return true
		case "use":
			if r.top().kind == inClass {
				r.addBases(i+1, r.top().class)
			} else if r.kind(i-1) != ')' {
				r.usePHP(i)
			}
			return true
		case "insteadof": // of the traits that have the name this one gives it
			r.addBase(base{class: r.top().class, name: r.word(i - 3), at: r.t[i].start, how: "gives " + r.word(i-1)})
			return true
		}
	case "rust":
		switch w {
		case "fn":
			r.functionWord(i)
			return true
		case "use":
			r.useRust(i)
			return true
		case "macro_rules":
			if r.kind(i+1) == '!' { // no code of this place
				r.jump = r.after(min(i+3, len(r.t)-1)) - 1
			}
			return true
		}
	case "java":
		if (w == "import" || w == "package") && r.top().kind == inFile {
			r.importJava(i, w)
			return true
		}
	case "csharp":
		if w == "using" && r.top().kind != inFunction && r.kind(i+1) != '(' {
			r.usingCSharp(i)
			return true
		}
	case "cpp":
		if w == "using" {
			return true
		}
	}
	return false
}
