package sourceintel

import (
	"cmp"
	"maps"
	"regexp"
	"strings"
)

// Which function a sink is in, and which request parameter reaches it. Both are read
// line by line, as the routes are. This is no parser: what it cannot tell stays
// empty, and whoever uses it checks the code first.

const (
	maxBlockDepth = 50 // nested classes and functions that are followed
	maxBodyWait   = 3  // lines between a declaration and the brace of its body
	maxSignature  = 15 // lines of the arguments of a function that are read
)

// codeBlock is a class or a function that a line is in. The first one of a file is
// the file itself.
type codeBlock struct {
	name, owner string // owner is the class of a method, or the receiver type in Go
	line        int    // of its declaration
	class       bool
	inline      bool // the handler written in the declaration of its route
	handles     bool // it handles a route
	at          int  // its indentation in Python, else the brace depth before it
	body        int  // the same of its body, -1 in Python until its first line
	open        bool // its body has started
	waited      int
	parens      int // parentheses of the declaration that are still open
	vars        map[string]input
	// params are the parameters of the path, where the framework passes them as
	// arguments. All blocks of one handler share them.
	params map[string]bool
}

// notDeclared are words that can stand in the place of a type in front of a call, in
// the languages of moreLanguages.
var notDeclared = map[string]bool{
	"return": true, "else": true, "case": true, "goto": true, "throw": true, "new": true, "delete": true, "using": true, "typedef": true,
	"await": true, "yield": true, "co_return": true, "co_await": true, "co_yield": true,
}

// input is what a variable holds of the request.
type input struct {
	name  string // of the parameter
	whole bool   // it holds many, by their names. name is then the one of the value itself
	body  bool   // read from the body of the request
}

const paramName = `([A-Za-z_$][\w$.\-\[\]]{0,63})`

var (
	reParamName = regexp.MustCompile(`^` + paramName + `$`)
	reIdent     = regexp.MustCompile(`[A-Za-z_$][\w$]*`)
	reInText    = regexp.MustCompile(`^[A-Za-z_]\w*`)
	reClassDecl = regexp.MustCompile(`^\s*(?:(?:export|default|public|final|abstract|static)\s+)*class\s+(\w+)`)
	reGoFunc    = regexp.MustCompile(`^func\s+(?:\(\s*(?:\w+\s+)?\*?(\w+)[^)]*\)\s*)?(\w+)`)
	rePHPFunc   = regexp.MustCompile(`\bfunction\s+&?(\w+)\s*\(`)
	// function name(, name = (a, b) => with an optional wrapper around it, and a
	// method or a property of an object.
	reJSFunc = regexp.MustCompile(`\bfunction\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(` +
		`|(?:\b(?:const|let|var)\s+|\bexports\.)([A-Za-z_$][\w$]*)\s*(?::[^=]{1,80})?=\s*(?:[\w$.]{1,40}\(\s*)?(?:async\s*)?(?:function\b|\([^()]*\)\s*(?::[^=]{1,80})?=>|[A-Za-z_$][\w$]*\s*=>)` +
		`|^\s*(?:(?:public|private|protected|static|async)\s+)*([A-Za-z_$][\w$]*)\s*(?:[:=]\s*(?:async\s*)?(?:function\b|\([^()]*\)\s*(?::[^=]{1,80})?=>)|\([^()]*\)\s*(?::[^{;]{1,80})?\{)`)
	funcDecls  = map[string]*regexp.Regexp{"python": rePyDef, "java": reJavaMethodDecl, "php": rePHPFunc, "javascript": reJSFunc}
	jsKeywords = map[string]bool{"if": true, "for": true, "while": true, "switch": true, "catch": true, "with": true, "return": true, "function": true}

	requestParams = map[string]*regexp.Regexp{
		"go": regexp.MustCompile(`(?:\.(?:FormValue|PostFormValue|PathValue|Query|DefaultQuery|PostForm|DefaultPostForm|Param|Params|QueryParam|FormParam|GetHeader)\(` +
			`|\bQuery\(\)\.Get\(|\bHeader\.Get\(|\bURLParam\(\s*\w+\s*,|\bVars\(\s*\w+\s*\)\[)\s*"` + paramName + `"`),
		"python": regexp.MustCompile(`\brequest\.(?:args|form|forms|values|json|query|params|cookies|headers|files|GET|POST|COOKIES|META|FILES|data|query_params|path_params|match_info|get_json\([^()]*\))(?:\.(?:get|getlist|pop)\(|\[)\s*["']` + paramName + `["']`),
		"javascript": regexp.MustCompile(`\b(?:req|request|ctx|c)\.(?:req\.|request\.)?(?:(?:query|body|params|cookies|headers)(?:\??\.([A-Za-z_$][\w$]*)|(?:\?\.)?\[\s*["']` + paramName + `["']|\(\s*["']` + paramName + `["'])|(?:param|header)\(\s*["']` + paramName + `["'])` +
			`|\b(?:searchParams|formData)\.get\(\s*["']` + paramName + `["']`),
		"java": regexp.MustCompile(`\.(?:getParameter|getHeader)\(\s*"` + paramName + `"`),
		"php": regexp.MustCompile(`\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\[\s*["']` + paramName + `["']|(?:\$(?:this->)?request|\brequest\(\))->(?:input|get|query|post|cookie|header|route|file)\(\s*["']` + paramName + `["']` +
			`|\brequest\(\s*["']` + paramName + `["']|\bfilter_input\(\s*INPUT_\w+\s*,\s*["']` + paramName + `["']|\$request->([A-Za-z_]\w*)\s*(?:[;,.)\]}"]|$)`),
	}
	// The right side of data = request.get_json() and its like, to the end.
	requestBodies = map[string]*regexp.Regexp{
		"go":         regexp.MustCompile(`^\s*(?:mux\.Vars\(\w+\)|\w+\.URL\.Query\(\))\s*$`),
		"python":     regexp.MustCompile(`^\s*(?:await\s+)?request\.(?:args|form|values|json|GET|POST|query_params|get_json\([^()]*\)|json\(\)|form\(\))(?:\s+or\s+\{\})?\s*$`),
		"javascript": regexp.MustCompile(`^\s*(?:await\s+)?(?:req|request|ctx|c)\.(?:req\.|request\.)?(?:query|body|params|json\(\)|query\(\))\s*;?\s*$`),
		"php":        regexp.MustCompile(`^\s*(?:\$_(?:GET|POST|REQUEST)|(?:\$request|request\(\))->(?:all|validated)\(\))\s*;?\s*$`),
	}
	// A variable, with the field that is read from it: x["field"], x.get("field"),
	// x.field or x.getField().
	reVariable = regexp.MustCompile(`\$?([A-Za-z_]\w*)(?:\s*(?:\??\.(?:[gG]et|pop)\(|(?:\?\.)?\[)\s*["']([\w.\-]+)["']|\s*(?:\??\.|->)([A-Za-z_]\w*))?`)
	// @RequestParam("name") String variable
	reJavaArg     = regexp.MustCompile(`@(RequestParam|PathVariable|RequestHeader|CookieValue|QueryParam|PathParam|FormParam|RequestBody)\b\s*(?:\(([^()]*)\))?\s*(?:final\s+)?[\w.<>\[\], ?]+?\s+(\w+)\s*(?:[,)]|$)`)
	reJavaArgName = regexp.MustCompile(`(?:^\s*|\b(?:value|name)\s*=\s*)"` + paramName + `"`)
	// const { a, b: c } = req.body
	reJSUnpack = regexp.MustCompile(`\{([^{}]*)\}\s*=\s*(?:await\s+)?(?:req|request|ctx|c)\.(?:req\.|request\.)?(?:query|body|params|cookies|headers|json\(\))`)
	// json.NewDecoder(r.Body).Decode(&in), c.ShouldBindJSON(&in)
	reGoDecode = regexp.MustCompile(`\.(?:Decode|(?:Should)?Bind\w*|BodyParser|ReadJSON)\(\s*&(\w+)`)
	// item: Item, which the framework fills from the body
	rePyModelArg = regexp.MustCompile(`^\s*\w+\s*:\s*[A-Z]\w*\s*(?:=|$)`)
	// Arguments that the framework fills with something else than input.
	rePyNoInput = regexp.MustCompile(`:\s*(?:\w+\.)*(?:Request|Response|BackgroundTasks|WebSocket|(?:Async)?Session|\w*Dep)\s*(?:=|$)`)
	reAssign    = regexp.MustCompile(`^\s*(?:(?:const|let|var|final|public|private|static)\s+)*(?:[\w<>\[\],.?]+\s+)?\$?([A-Za-z_]\w*)\s*(?:,\s*\$?\w+\s*)*(?::\s*[\w<>\[\]|. ]+)?\s*(:|\.|\+)?=([^=>].*)$`)
	// The same with the types of C, C# and Rust, and @name of Ruby.
	reAssignMore = regexp.MustCompile(`^\s*(?:(?:const|static|volatile|unsigned|struct|readonly|let|mut)\s+)*(?:[A-Za-z_][\w<>\[\],.?:]*[\s*&]+)?[*&@]*([A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*)?(?::\s*[\w<>\[\]:&' ]+)?(\|\||\+)?=([^=>~].*)$`)
	// What stands as far out in Ruby as the def or the class around it, or ends a heredoc.
	reRubyInDef = regexp.MustCompile(`^(?:(?:rescue|ensure|else)\b|(?:private|protected|public)$|[A-Z_]+$)`)
	// The key of data[:key], data.fetch(:key) and data.dig(:key).
	reRubyKey = regexp.MustCompile(`^\w+(?:\[|&?\.(?:fetch|dig)\()\s*[:"'](\w+)`)
	// Code that reads the body of the request and nothing else of it.
	reFromBody = regexp.MustCompile(`\b(?:PostFormValue|PostForm|DefaultPostForm|FormParam|Decode|(?:Should)?BindJSON|BodyParser|ReadJSON|json)\(` +
		`|\brequest\.(?:form|forms|json|get_json|data|files|POST|FILES)\b|\b[rR]eq(?:uest)?\.(?:Form|Body|InputStream|ReadF)|\.body\b|\bformData\b|\$_(?:POST|FILES)\b|\bINPUT_POST\b|->(?:post|file)\(`)
)

// flowReader walks the lines of one file.
type flowReader struct {
	lang     string
	more     *language // of moreLanguages, else nil
	indented bool      // blocks end by their indentation
	params   *regexp.Regexp
	bodies   *regexp.Regexp
	inline   map[int]string             // line of a route whose handler is written in place -> its name
	places   map[int]map[string]bool    // line of a function that handles a route -> path parameters
	args     map[int]map[string]input   // the same -> its other arguments, see routeSeen
	handlers map[string]map[string]bool // the same by name, when the route does not tell the line
	stack    []*codeBlock
	depth    int
	body     int // the first line after the arguments of the last function
}

// attributeSinks sets the function and the request parameter of the sinks of a file,
// which come in the order of its lines. lines are those of codeLines. plain, for the
// languages of moreLanguages only, are the same without the text of the strings.
func attributeSinks(lang string, lines, plain []string, routes []SourceRoute, sinks []SourceSink) {
	if len(sinks) == 0 {
		return
	}
	if lang == "typescript" {
		lang = "javascript"
	}
	f := &flowReader{lang: lang, inline: map[int]string{}, places: map[int]map[string]bool{}, args: map[int]map[string]input{}, handlers: map[string]map[string]bool{}}
	f.indented, f.params, f.bodies = lang == "python", requestParams[lang], requestBodies[lang]
	shape := lines // what the declarations and the braces are read from
	if l, ok := moreLanguages[lang]; ok {
		f.more, f.indented, f.params, f.bodies = &l, l.indented, l.params, l.bodies
		shape = plain
	}
	for i := range routes {
		r := &routes[i]
		h := handlerOf(*r)
		if h.inline {
			f.inline[r.Line], r.seen.at = h.name, r.Line
		}
		if r.seen.at > 0 {
			f.places[r.seen.at] = withKeys(f.places[r.seen.at], r.Params)
			f.args[r.seen.at] = r.seen.args
		} else if h.name != "" {
			f.handlers[h.name] = withKeys(f.handlers[h.name], r.Params)
		}
	}
	f.push(&codeBlock{at: -1, open: true})
	for i, line := range lines {
		if len(sinks) == 0 {
			break
		}
		text := ""
		if f.more != nil {
			text = plain[i]
		}
		f.enter(i, shape)
		if i >= f.body {
			f.follow(line, text)
		}
		if sinks[0].Line == i+1 {
			function, at := f.function()
			in := f.param(line, text)
			for ; len(sinks) > 0 && sinks[0].Line == i+1; sinks = sinks[1:] {
				sinks[0].Function, sinks[0].Param = function, in.name
				sinks[0].seen.at, sinks[0].seen.body = at, in.body
			}
		}
		f.leave(i, shape[i])
	}
}

func withKeys(set map[string]bool, keys []string) map[string]bool {
	if set == nil {
		set = map[string]bool{}
	}
	for _, k := range keys {
		set[k] = true
	}
	return set
}

func (f *flowReader) push(b *codeBlock) {
	b.vars = map[string]input{}
	maps.Copy(b.vars, f.args[b.line])
	params, handles := f.places[b.line]
	if !handles {
		params, handles = f.handlers[b.name]
	}
	b.handles = handles
	if f.lang == "python" || f.lang == "php" || f.lang == "java" || f.lang == "csharp" || f.lang == "rust" {
		b.params = params
	}
	if len(f.stack) < maxBlockDepth {
		f.stack = append(f.stack, b)
	}
}

func (f *flowReader) top() *codeBlock { return f.stack[len(f.stack)-1] }

func (f *flowReader) pop() { f.stack = f.stack[:len(f.stack)-1] }

// enter opens the class or function that line i declares.
func (f *flowReader) enter(i int, lines []string) {
	line := lines[i]
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || f.indented && !f.enterPython(line, trimmed) {
		return
	}
	b := f.declared(i, line)
	if b == nil {
		return
	}
	b.line = i + 1
	if f.indented {
		b.at, b.body, b.open = indentOf(line), -1, true
	} else {
		if trimmed[0] == line[0] {
			// At the left margin nothing is open, whatever the braces before it say.
			f.stack, f.depth = f.stack[:1], 0
		}
		b.at, b.body = f.depth, f.depth+1
	}
	if b.owner == "" && !b.inline {
		b.owner = f.class()
	}
	f.push(b)
	switch {
	case f.lang == "ruby":
		f.body = i + 1 // the declaration is no part of it
	case (f.lang == "python" || f.lang == "php") && !b.class && !b.inline:
		f.body = i + f.arguments(b, lines[i:min(len(lines), i+maxSignature)])
	}
}

func indentOf(line string) int { return len(line) - len(strings.TrimLeft(line, " \t")) }

// enterPython closes the blocks that end before a line. It reports false for a line
// that starts no statement: text, or the end of a call that started further in.
// Ruby takes the same way.
func (f *flowReader) enterPython(line, trimmed string) bool {
	if strings.IndexByte(`"')]}`, trimmed[0]) >= 0 || f.lang == "ruby" && reRubyInDef.MatchString(trimmed) {
		return false
	}
	for f.top().at >= indentOf(line) {
		f.pop()
	}
	return true
}

// class returns the innermost class the reader is in.
func (f *flowReader) class() string {
	for i := len(f.stack) - 1; i > 0; i-- {
		if f.stack[i].class {
			return f.stack[i].name
		}
	}
	return ""
}

func (f *flowReader) declared(i int, line string) *codeBlock {
	if name := f.inline[i+1]; name != "" {
		return &codeBlock{name: name, inline: true}
	}
	if f.lang == "go" {
		if m := reGoFunc.FindStringSubmatch(line); m != nil {
			return &codeBlock{name: m[2], owner: m[1]}
		}
		return nil
	}
	if f.more != nil {
		return f.declaredMore(line)
	}
	if m := reClassDecl.FindStringSubmatch(line); m != nil {
		return &codeBlock{name: m[1], class: true}
	}
	if name := firstGroup(funcDecls[f.lang].FindStringSubmatch(line)); name != "" && !(f.lang == "javascript" && jsKeywords[name]) {
		return &codeBlock{name: name}
	}
	return nil
}

// declaredMore is declared for the languages of moreLanguages.
func (f *flowReader) declaredMore(line string) *codeBlock {
	if re := f.more.classDecl; re != nil {
		if name := firstGroup(re.FindStringSubmatch(line)); name != "" {
			return &codeBlock{name: name, class: true}
		}
	}
	if f.more.funcDecl == nil {
		return nil
	}
	name := firstGroup(f.more.funcDecl.FindStringSubmatch(line))
	if name == "" || notDeclared[reIdent.FindString(line)] {
		return nil
	}
	b := &codeBlock{name: name}
	if i := strings.LastIndex(name, "::"); i >= 0 {
		b.owner, b.name = name[:i], name[i+2:]
	}
	return b
}

// leave closes the blocks that end on a line. Python ones end before the next line
// that is not further in.
func (f *flowReader) leave(i int, line string) {
	if f.indented {
		return
	}
	opens, closes := strings.Count(line, "{"), strings.Count(line, "}")
	if f.more == nil {
		opens, closes = braceDeltaForLang(line, f.lang)
	}
	f.depth = max(f.depth+opens-closes, 0)
	for len(f.stack) > 1 {
		b := f.top()
		if !b.open {
			b.open = f.depth > b.at
			over := f.over(b, line, opens > 0)
			if b.parens <= 0 {
				b.waited++
			}
			if !b.open && !over && b.waited <= maxBodyWait && i < b.line+maxSignature {
				return
			}
		}
		if b.open && f.depth > b.at {
			return
		}
		f.pop()
	}
}

// over reports whether a declaration whose body did not start ends with this line:
// at a semicolon, with a body of one line, at the end of the call that declares a
// route, or, for an arrow function, at the end of its expression.
func (f *flowReader) over(b *codeBlock, line string, braces bool) bool {
	if f.more == nil {
		line = codeOf(line)
	}
	code := strings.TrimSpace(line)
	b.parens += strings.Count(code, "(") - strings.Count(code, ")")
	switch {
	case strings.HasSuffix(code, ";"):
		return true
	case b.parens > 0:
		return false
	case b.inline && f.lang != "java": // there it is the method under an annotation
		return true
	}
	return braces || strings.Contains(code, "=>") && !strings.HasSuffix(code, "=>")
}

// function names the function the reader is in, with the line of its declaration:
// the innermost one that handles a route, else the innermost one.
func (f *flowReader) function() (name string, line int) {
	var in *codeBlock
	for i := len(f.stack) - 1; i > 0; i-- {
		b := f.stack[i]
		if b.class {
			continue
		}
		if b.handles {
			in = b
			break
		}
		if in == nil {
			in = b
		}
	}
	switch {
	case in == nil:
		return "", 0
	case in.owner != "":
		return in.owner + "." + in.name, in.line
	}
	return in.name, in.line
}

// follow notes the variables that a line fills from the request. plain is as for param.
func (f *flowReader) follow(line, plain string) {
	b, at := f.top(), f.depth
	if f.indented {
		at = indentOf(line)
		if b.body < 0 && at < len(line) {
			b.body = at
		}
	}
	vars := b.vars
	switch f.lang {
	case "go":
		if m := reGoDecode.FindStringSubmatch(line); m != nil {
			vars[m[1]] = input{whole: true, body: reFromBody.MatchString(m[0])}
		}
	case "java":
		for _, m := range reJavaArg.FindAllStringSubmatch(line, -1) {
			in := input{name: m[3], body: m[1] == "FormParam"}
			if n := reJavaArgName.FindStringSubmatch(m[2]); n != nil {
				in.name = n[1]
			}
			if m[1] == "RequestBody" {
				in = input{whole: true, body: true}
			}
			vars[m[3]] = in
		}
	case "javascript":
		if m := reJSUnpack.FindStringSubmatch(line); m != nil {
			body := reFromBody.MatchString(m[0][strings.LastIndexByte(m[0], '}'):])
			for _, part := range strings.Split(m[1], ",") {
				part, _, _ = strings.Cut(part, "=")
				if ids := reIdent.FindAllString(part, 2); len(ids) > 0 && !strings.Contains(part, "...") {
					vars[ids[len(ids)-1]] = input{name: ids[0], body: body}
				}
			}
		}
	}
	assign := reAssign
	if f.more != nil {
		assign = reAssignMore
	}
	if m := assign.FindStringSubmatch(line); m != nil {
		f.assign(m[1], m[3], plain[max(len(plain)-len(m[3]), 0):], m[2] != "" && m[2] != ":" || at > b.body)
	}
	if f.more == nil || f.more.fills == nil {
		return
	}
	left := 100 + len(line) // bytes: a call holds all that is nested in it
	for _, v := range f.more.fills(line) {
		if v.in != (input{}) {
			vars[v.name] = v.in
		} else if left -= len(v.from); left >= 0 {
			f.assign(v.name, v.from, "", v.keeps || at > b.body)
		}
	}
}

// assign notes that a variable gets the value of code, for which plain is as for param.
// With keeps it can also hold what it held: a branch may not run, as with a default.
func (f *flowReader) assign(name, code, plain string, keeps bool) {
	vars := f.top().vars
	if f.bodies != nil && f.bodies.MatchString(code) {
		vars[name] = input{whole: true, body: reFromBody.MatchString(code)}
	} else if in := f.param(code, plain); in != (input{}) {
		vars[name] = in
	} else if !keeps {
		for _, b := range f.stack {
			if _, ok := b.vars[name]; ok || b.params[name] {
				b.vars[name] = input{}
			}
		}
	}
}

// param returns the first request parameter that code reads, directly or in a
// variable. Without one it returns a variable that holds many, without a name. plain is
// the same code without the text of its strings, "" when codeOf has to tell.
func (f *flowReader) param(code, plain string) input {
	var direct [][]int
	if f.params != nil {
		direct = f.params.FindAllStringSubmatchIndex(code, -1)
	}
	for _, m := range direct {
		for g := 2; g < len(m); g += 2 {
			// The trim of req.body.trim() is no parameter.
			if m[g] >= 0 && !strings.HasPrefix(code[m[g+1]:], "(") {
				return input{name: code[m[g]:m[g+1]], body: reFromBody.MatchString(code[m[0]:m[g]])}
			}
		}
	}
	unmasked := plain == ""
	if unmasked {
		code = codeOf(code)
		plain = code
	}
	var many input
	for end := 0; end < len(plain); end++ {
		if !isWord(plain[end]) || plain[end] <= '9' { // no name starts here
			continue
		}
		start := end
		for end < len(plain) && isWord(plain[end]) {
			end++
		}
		name := plain[start:end]
		if unmasked { // the words in the key of a["b-c"] are no names
			end = start + len(reVariable.FindString(plain[start:])) - 1
		}
		if start > 0 && plain[start-1] == '$' {
			start--
		}
		if start > 0 && strings.IndexByte(`.>$"'`, plain[start-1]) >= 0 {
			continue // the id of user.id is not the variable id
		}
		if f.lang == "ruby" && (start > 0 && plain[start-1] == ':' || strings.HasPrefix(plain[end:], ":")) {
			continue // nor is :id or the id of id: 1
		}
		in := f.variable(name)
		if in.whole {
			// The name of a field can be a string, which plain does not have.
			rest := code[start:]
			m := reVariable.FindStringSubmatch(rest)
			field := cmp.Or(m[2], m[3])
			if key := reRubyKey.FindStringSubmatch(rest); key != nil && f.lang == "ruby" {
				m[3], field = "", key[1]
			}
			if m[3] != "" && strings.HasPrefix(rest[len(m[0]):], "(") {
				// A call: a getter, or a method that says nothing about the field.
				in.name, field = "", ""
				if getter, ok := strings.CutPrefix(m[3], "get"); ok && getter != "" {
					field = strings.ToLower(getter[:1]) + getter[1:]
				}
			}
			if field != "" {
				in = input{name: field, body: in.body}
			}
		}
		if in.name != "" {
			return in
		}
		many = cmp.Or(many, in)
	}
	return many
}

func (f *flowReader) variable(name string) input {
	for i := len(f.stack) - 1; i >= 0; i-- {
		b := f.stack[i]
		if in, ok := b.vars[name]; ok {
			return in
		}
		if b.params[name] {
			return input{name: name}
		}
	}
	return input{}
}

// arguments notes the arguments that a request fills: those of a function that
// handles a route, that takes the request first as a Django view does, or that a PHP
// controller has. It returns how many lines they take.
func (f *flowReader) arguments(b *codeBlock, signature []string) int {
	_, args, _ := strings.Cut(strings.Join(signature, "\n"), "(")
	view := b.handles
	if f.lang == "php" && strings.HasSuffix(b.owner, "Controller") {
		view = !strings.Contains(signature[0], "private") && !strings.Contains(signature[0], "protected")
	}
	depth, start, i := 0, 0, 0
	for ; i < len(args) && depth >= 0; i++ {
		switch args[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		}
		if depth > 0 || depth == 0 && args[i] != ',' {
			continue
		}
		arg := args[start:i]
		start = i + 1
		class := ""
		if f.lang == "php" { // Type $name
			class, arg, _ = strings.Cut(arg, "$")
		}
		switch name := reIdent.FindString(arg); {
		case name == "request":
			view = true
		case name == "" || name == "self" || name == "cls" || strings.Contains(arg, "Depends("),
			strings.HasSuffix(strings.TrimSpace(class), "Request"), rePyNoInput.MatchString(arg):
		case view && rePyModelArg.MatchString(arg):
			b.vars[name] = input{name: name, whole: true}
		case view:
			b.vars[name] = input{name: name}
		}
	}
	return 1 + strings.Count(args[:i], "\n")
}

func firstGroup(m []string) string {
	for _, g := range m[min(1, len(m)):] {
		if g != "" {
			return g
		}
	}
	return ""
}

// codeOf returns a line without the text of its string literals. What is put into
// them, as {x}, ${x} or $x, stays, and so does the name of a field, as in x["name"].
func codeOf(line string) string {
	var b strings.Builder
	quote, depth, field := byte(0), 0, false
	end := 0 // of what b holds without the spaces behind it
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quote == 0:
			if c == '"' || c == '\'' || c == '`' {
				before := b.String()[:end]
				field = strings.HasSuffix(before, "[") || strings.HasSuffix(before, "et(") || strings.HasSuffix(before, "pop(")
				quote = c
				if !field {
					c = ' '
				}
			}
			b.WriteByte(c)
		case c == '\\':
			i++
		case c == quote:
			if !field {
				c = ' '
			}
			quote, depth = 0, 0
			b.WriteByte(c)
		case field:
			b.WriteByte(c)
		case c == '{':
			depth++
			b.WriteByte(' ')
		case c == '}' && depth > 0:
			depth--
			b.WriteByte(' ')
		case depth > 0:
			b.WriteByte(c)
		case c == '$':
			if name := reInText.FindString(line[i+1:]); name != "" {
				b.WriteString(" $" + name)
			}
		}
		if n := b.Len(); n > 0 && b.String()[n-1] != ' ' {
			end = n
		}
	}
	return b.String()
}

// codeLines returns the lines of a file with spaces in the place of what is no code:
// comments, docstrings and the further lines of a long Python string.
func codeLines(lang string, lines []string) []string {
	if _, ok := moreLanguages[lang]; ok {
		return strings.Split(Mask(lang, strings.Join(lines, "\n"), false), "\n")
	}
	out := make([]string, len(lines))
	python, php := lang == "python", lang == "php"
	open := "" // the end of the comment or the string the reader is in
	if php {
		open = "<?" // or of the page around the code
	}
	text := false
	for n, line := range lines {
		start := len(line) - len(strings.TrimLeft(line, " \trRuUbB"))
		code := []byte(line)
		blank := func(from, to int) {
			for ; from < min(to, len(code)); from++ {
				code[from] = ' '
			}
		}
		for i := 0; i < len(line); i++ {
			rest := line[i:]
			switch {
			case open != "" && strings.HasPrefix(rest, open):
				if open == "*/" {
					blank(i, i+2)
				}
				i += len(open) - 1
				open, text = "", false
			case open != "":
				width := 1
				if rest[0] == '\\' && open != "*/" && open != "<?" && !(open == "`" && lang == "go") {
					width = 2
				}
				if text {
					blank(i, i+width)
				}
				i += width - 1
			case python && (strings.HasPrefix(rest, `"""`) || strings.HasPrefix(rest, "'''")):
				open, text = rest[:3], i == start
				i += 2
			case rest[0] == '"' || rest[0] == '\'' || rest[0] == '`':
				open = rest[:1]
			case php && strings.HasPrefix(rest, "?>"):
				open = "<?"
				i++
			case python && rest[0] == '#', php && rest[0] == '#' && !strings.HasPrefix(rest, "#["),
				!python && strings.HasPrefix(rest, "//"):
				end := len(line)
				if n := strings.Index(rest, "?>"); php && n >= 0 {
					end = i + n
				}
				blank(i, end)
				i = end - 1
			case !python && strings.HasPrefix(rest, "/*") && (i == 0 || strings.IndexByte(" \t(){},;=>]", line[i-1]) >= 0): // no [/*] of a regular expression
				blank(i, i+2)
				open, text = "*/", true
				i++
			case rest[0] == '\\': // as in a regular expression
				i++
			}
		}
		switch open {
		case `"`, "'":
			open = ""
		case `"""`, "'''":
			text = true
		}
		out[n] = string(code)
	}
	return out
}
