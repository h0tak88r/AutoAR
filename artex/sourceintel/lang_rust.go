package sourceintel

import (
	"path"
	"regexp"
	"slices"
	"strings"
)

// Rust: its routes, dangerous calls and entry points.

const (
	rustAttributes = `(?:#\[[^\]]*\]\s*)*`
	rustFnHead     = `(?:pub(?:\s*\([^)]*\))?\s+)?(?:(?:default|const|async|unsafe|safe|extern(?:\s*"[^"]*")?)\s+)*fn\s+(\w+)`
)

var langRust = language{
	exts:       []string{".rs"},
	funcDecl:   regexp.MustCompile(`^\s*` + rustAttributes + rustFnHead),
	classDecl:  regexp.MustCompile(`^\s*(?:pub(?:\([^)]*\))?\s+)?(?:unsafe\s+)?(?:impl\b\s*(?:<[^{]*?>\s*)?(?:[^{]*?\bfor\s+)?|trait\s+)(?:&\s*)?(?:\w+::)*(\w+)`),
	routes:     rustRoutes,
	sinks:      rustSinks,
	entries:    rustEntries,
	statements: rustStatements,
	fills:      rustFills,
	inputOnly:  map[string]bool{SinkPathTraversal: true, SinkDeserialization: true, SinkSSTI: true},
	params: regexp.MustCompile(`\bmatch_info\(\)\s*\.(?:get|query)\(\s*"` + paramName + `"` +
		`|\b(?:headers|cookies)\(\)\s*\.get\(\s*"` + paramName + `"` +
		`|\breq(?:uest)?\s*\.(?:cookie|param|header)\(\s*"` + paramName + `"`),
	bodies:    regexp.MustCompile(`^\s*(?:(?:web::)?Query::<.*>::from_query\(.*|req(?:uest)?\.(?:query::<.*>\(\)|query\(\)|json(?:::<.*>)?\(\)|body_json(?:::<.*>)?\(\)).*)$`),
	testFile:  regexp.MustCompile(`^(?:tests?|test_.*|.*_tests?)\.rs$`),
	generated: regexp.MustCompile(`^bindings\.rs$|\.pb\.rs$`),
}

var (
	reRustTest = regexp.MustCompile(`^\s*#\[\s*(?:cfg\s*\(\s*(?:all\s*\(\s*)?test\b|(?:\w+::)*test\b|(?:rstest|test_case|bench|quickcheck)\b)`)
	reRustItem = regexp.MustCompile(`\b(?:fn|mod|impl|struct|enum|union|trait|macro_rules)\b`)
	reUnsafe   = regexp.MustCompile(`\bunsafe\s*(?:\{|(?:extern\s*(?:"[^"]*"\s*)?)?fn\b)`)
)

// rustStatements leaves out test code: what a #[cfg(test)] or a #[test] stands in front
// of, up to its closing brace. In an unsafe block only the first call that works on raw
// pointers stays, and outside of one none does.
func rustStatements(code, plain []string) (joined, joinedPlain []string) {
	for i := 0; i < len(code); i++ {
		switch line := strings.TrimSpace(plain[i]); {
		case strings.HasPrefix(line, "#![cfg(test)]"):
			for ; i < len(code); i++ {
				code[i], plain[i] = "", ""
			}
		case reRustTest.MatchString(line):
			i = blankItem(code, plain, i)
		}
	}
	joined, joinedPlain = joinStatements(code, plain)
	t := pairedText(strings.Join(joined, "\n"), strings.Join(joinedPlain, "\n"))
	if !strings.Contains(t.plain, "unsafe") {
		return hideRawCalls(t, nil)
	}
	var blocks [][]int
	end := 0
	for _, m := range reUnsafe.FindAllStringIndex(t.plain, -1) {
		body := m[1] - 1
		if t.plain[body] != '{' {
			body = t.rustBody(m[1])
		}
		if m[0] >= end && body >= 0 {
			end = int(t.pair[body])
			blocks = append(blocks, []int{body, end})
		}
	}
	return hideRawCalls(t, blocks)
}

// blankItem empties the item that an attribute on line i belongs to, and returns its last line.
func blankItem(code, plain []string, i int) int {
	depth, body, item := 0, false, false
	for start := i; i < len(code); i++ {
		line := strings.TrimSpace(plain[i])
		if !body && i > start && strings.HasPrefix(line, "}") {
			return i - 1 // of what is around it
		}
		opens := strings.Count(line, "{")
		depth += opens - strings.Count(line, "}")
		body, item = body || opens > 0, item || !strings.HasPrefix(line, "#") && reRustItem.MatchString(line)
		code[i], plain[i] = "", ""
		if body && depth <= 0 || !body && (strings.HasSuffix(line, ";") || !item && strings.HasSuffix(line, ",")) {
			return i
		}
	}
	return i
}

// hideRawCalls blanks the names of the calls that isRawCall means, but for the first one
// in each block.
func hideRawCalls(t *callText, blocks [][]int) (joined, joinedPlain []string) {
	code, plain := []byte(t.code), []byte(t.plain)
	for c := range t.calls() {
		if !isRawCall(c) || t.declaresFn(c) {
			continue
		}
		for len(blocks) > 0 && blocks[0][1] < c.at {
			blocks = blocks[1:]
		}
		if len(blocks) > 0 && blocks[0][0] < c.at {
			blocks = blocks[1:]
			continue
		}
		for i := c.at; i < c.open; i++ {
			if isWord(code[i]) {
				code[i], plain[i] = ' ', ' '
			}
		}
	}
	return strings.Split(string(code), "\n"), strings.Split(string(plain), "\n")
}

func (t *callText) declaresFn(c call) bool { return t.wordBefore(t.back(c.at)) == "fn" }

// isRawCall reports whether a call works on raw memory, which only unsafe code can do.
func isRawCall(c call) bool {
	switch c.name {
	case "get_unchecked", "get_unchecked_mut":
		return c.close > c.open+1 // a cell has the first one without an argument
	case "from_raw_parts", "from_raw_parts_mut", "transmute", "transmute_copy", "copy_nonoverlapping",
		"from_utf8_unchecked", "from_utf8_unchecked_mut", "set_len":
		return true
	case "copy", "read", "write", "read_unaligned", "write_unaligned", "read_volatile", "write_volatile", "write_bytes":
		return strings.HasSuffix(c.qual, "ptr::")
	}
	return false
}

// rustBody returns the brace of the body of a function from a place in its declaration
// on, or -1.
func (t *callText) rustBody(from int) int {
	for i := from; i < min(len(t.plain), from+maxCallTail); i++ {
		switch t.plain[i] {
		case '{':
			return i
		case '(', '[':
			i = int(t.pair[i])
		case ';', '}', ')':
			return -1
		}
	}
	return -1
}

// rustFunctions returns the functions with a body that are not inside of another one.
func (t *callText) rustFunctions() []function {
	var out []function
	for i := 0; ; {
		n := strings.Index(t.plain[i:], "fn ")
		if n < 0 {
			return out
		}
		at := t.skip(i + n + 3)
		word := i+n > 0 && isWord(t.plain[i+n-1])
		i = at
		if word {
			continue
		}
		for i < len(t.plain) && isWord(t.plain[i]) {
			i++
		}
		name := t.plain[at:i]
		open := t.rustGenerics(i)
		if name == "" || !t.has(open, "(") {
			continue
		}
		if body := t.rustBody(open); body >= 0 {
			out = append(out, function{name: name, at: at, open: open, body: body, close: int(t.pair[body])})
			i = int(t.pair[body])
		}
	}
}

// rustGenerics returns what follows on <T: Fn(u8) -> u8> at i, or i.
func (t *callText) rustGenerics(i int) int {
	i = t.skip(i)
	depth := 0
	for k := i; k < min(len(t.plain), i+maxCallTail); k++ {
		switch {
		case t.plain[k] == '<':
			depth++
		case t.plain[k] == '>' && t.plain[k-1] != '-':
			depth--
		}
		if depth == 0 {
			if k > i {
				return t.skip(k + 1)
			}
			break
		}
	}
	return i
}

// rustScope is a part of the source whose routes share a prefix and a guard: the calls
// on a router, or what is nested in one.
type rustScope struct {
	end     int
	guarded int // routes before this place have the guard
	prefix  string
	key     string // see rustMount
}

// rustMount is where the routes of a variable, a function or a handler hang. The key of
// a variable is the function and its name, as main/api.
type rustMount struct {
	prefix  string
	key     string // what this is in itself
	guarded bool
}

type rustRouter struct {
	t         *callText
	functions []function
	scopes    []rustScope
	routers   map[string]rustMount // by key
	handlers  map[string]rustMount // by the name of a function with its route in an attribute
	routes    []rustRoute
}

type rustRoute struct {
	SourceRoute
	mount     rustMount
	attribute bool
	guards    string
}

const maxRustNest = 10 // scopes in scopes

var (
	rustVerbs     = map[string]bool{"get": true, "post": true, "put": true, "delete": true, "patch": true, "head": true, "options": true, "any": true}
	reRustFn      = regexp.MustCompile(`^` + rustFnHead)
	reRustParam   = regexp.MustCompile(`<(\w+)(?:\.\.)?>`)
	reRustMethods = regexp.MustCompile(`\bmethod\s*=\s*"(\w+)"`)
	reRustMethod  = regexp.MustCompile(`\bMethod::(\w+)`)
	reRustLet     = regexp.MustCompile(`\blet\s+(?:mut\s+)?(\w+)\s*(?::[^=;]*)?=\s*$`)
	reRustRouter  = regexp.MustCompile(`^(?:\w+::)*(\w+)\s*(\()?`)
	reRustRoutes  = regexp.MustCompile(`^(?:\w+::)*routes!\s*[\[(]([^\[\](){}]*)[\])]$`)
	// An argument that the framework only fills for a request with a login: its type.
	reRustGuard = regexp.MustCompile(`^(?:mut\s+)?\w+(?:\(\s*\w+\s*\))?\s*:\s*&?\s*(?:\w+::)*(?:Extension\s*<\s*(?:\w+::)*)?(?:User\s*>?$|\w*(?:Auth(?:[^o]|oriz|$)|Admin|Claims|Identity|Jwt|CurrentUser|LoggedIn|RequireUser))`)
)

func rustRoutes(relPath string, _, code []string) []SourceRoute {
	t := newCallText("rust", wholeLines(code))
	r := &rustRouter{t: t, functions: t.rustFunctions(), routers: map[string]rustMount{}, handlers: map[string]rustMount{}}
	warpEnd := 0
	for c := range t.calls() {
		for len(r.scopes) > 0 && r.scopes[len(r.scopes)-1].end <= c.at {
			r.scopes = r.scopes[:len(r.scopes)-1]
		}
		switch before := t.back(c.at); {
		case before > 1 && t.plain[before-2:before] == "#[":
			if rustVerbs[c.name] || c.name == "route" {
				r.attribute(c)
			}
		case strings.HasSuffix(c.qual, "warp::") || c.qual == "warp::path::":
			if c.at >= warpEnd {
				warpEnd = r.warp(c)
			}
		default:
			r.call(c)
		}
	}
	protected := map[string]bool{}
	for _, f := range r.functions {
		if t.rustGuarded(f.open, nil) {
			protected[f.name] = true
		}
	}
	var out []SourceRoute
	for _, route := range r.routes {
		m := route.mount
		if route.attribute {
			m = r.handlers[route.Handler]
		}
		prefix, guarded := m.prefix, m.guarded
		for range maxRustNest {
			next, ok := r.routers[m.key]
			if !ok || len(prefix) > maxCallTail {
				break
			}
			m = next
			prefix, guarded = m.prefix+prefix, guarded || m.guarded
		}
		if rest := strings.TrimPrefix(route.Path, "/"); rest != "" {
			prefix += "/" + rest
		}
		if len(prefix) > maxRoutePath {
			continue
		}
		route.Path = normalizeRoutePath(prefix)
		if name := route.Handler[strings.LastIndexByte(route.Handler, '@')+1:]; guarded || !route.attribute && protected[name] {
			route.guards += " login_required"
		}
		route.File, route.AuthHint = relPath, guardHint(route.Path, route.guards)
		out = append(out, route.SourceRoute)
	}
	return out
}

// place returns what a call at this place hangs in.
func (r *rustRouter) place(at int) rustMount {
	var m rustMount
	for _, s := range r.scopes {
		m.prefix, m.key = s.prefix, s.key
		m.guarded = m.guarded || at < s.guarded
	}
	if len(r.scopes) == 0 {
		in, _ := functionAt(r.functions, at)
		m.key = in.name
	}
	return m
}

// open starts a scope at a call. guarded is a place as in rustScope.
func (r *rustRouter) open(c call, prefix string, end, guarded int) {
	if len(r.scopes) >= maxRustNest {
		return
	}
	m := r.place(c.at)
	if len(r.scopes) == 0 {
		if let := reRustLet.FindStringSubmatch(r.t.plain[max(0, c.at-maxCallName):c.at]); let != nil {
			m.key += "/" + let[1]
		}
	}
	r.scopes = append(r.scopes, rustScope{end: end, guarded: guarded, prefix: m.prefix + strings.TrimSuffix(prefix, "/"), key: m.key})
}

// mount notes where something hangs. What hangs in two places gets no prefix.
func mount(all map[string]rustMount, key string, m rustMount) {
	if old, ok := all[key]; ok && old != m {
		m = rustMount{}
	}
	all[key] = m
}

func (r *rustRouter) add(at int, method, routePath, handler, guards string) {
	if len(r.routes) >= maxFileRoutes {
		return
	}
	r.routes = append(r.routes, rustRoute{
		SourceRoute: SourceRoute{Method: normalizeHTTPMethod(method), Path: routePath, Line: r.t.line(at), Handler: handler},
		mount:       r.place(at), guards: guards,
	})
}

// attribute reads #[get("/a/{id}")] and #[route("/a", method = "GET")] with the function below.
func (r *rustRouter) attribute(c call) {
	t := r.t
	routePath, guards, found := "", "", false
	var methods []string
	for _, a := range t.args(c) {
		_, ok := textOf(a)
		switch {
		case ok && !found, strings.HasPrefix(a.plain, "uri"):
			routePath, found = firstText(a.code), true
		case strings.HasPrefix(a.plain, "wrap"):
			guards = firstText(a.code)
		case strings.ToUpper(a.plain) == a.plain: // of #[route(GET, uri = "/a")]
			methods = append(methods, a.plain)
		}
	}
	at := t.skip(c.close + 1)
	if !found || !t.has(at, "]") {
		return
	}
	at = t.item(at + 1)
	fn := reRustFn.FindStringSubmatchIndex(t.plain[at:min(len(t.plain), at+maxCallTail)])
	if fn == nil {
		return
	}
	if c.name != "route" {
		methods = []string{c.name}
	}
	rules := t.code[c.open:c.close]
	for _, m := range reRustMethods.FindAllStringSubmatch(rules, 10) {
		methods = append(methods, m[1])
	}
	var params []string
	for _, m := range reRustParam.FindAllStringSubmatch(rules, maxCallArgs) {
		params = append(params, m[1])
	}
	if open := t.rustGenerics(at + fn[3]); t.has(open, "(") && t.rustGuarded(open, params) {
		guards += " login_required"
	}
	for _, m := range methods[:min(len(methods), maxFileRoutes-len(r.routes))] {
		r.add(c.at, m, routePath, t.plain[at+fn[2]:at+fn[3]], guards)
		last := &r.routes[len(r.routes)-1]
		last.attribute, last.Params, last.seen.at = true, params, t.line(at)
	}
}

// item returns the place of what the attributes from i on belong to.
func (t *callText) item(i int) int {
	i = t.skip(i)
	for n := 0; n < maxDecorators && t.has(i, "#["); n++ {
		i = t.skip(int(t.pair[i+1]) + 1)
	}
	return min(i, len(t.plain))
}

// rustGuarded reports whether a function has an argument that stands for a login.
func (t *callText) rustGuarded(open int, params []string) bool {
	return slices.ContainsFunc(t.split(open+1, int(t.pair[open])), func(a argument) bool {
		return reRustGuard.MatchString(a.plain) && !slices.Contains(params, reIdent.FindString(a.plain))
	})
}

func (r *rustRouter) call(c call) {
	t := r.t
	switch c.name {
	case "scope", "new", "nest", "configure", "service", "mount", "resource", "at", "route":
	default:
		return
	}
	args := t.args(c)
	routePath, isPath := textOf(argAt(args, 0))
	rooted := isPath && (routePath == "" || routePath[0] == '/')
	switch {
	case c.name == "scope" && isPath, c.name == "new" && (strings.HasSuffix(c.qual, "App::") || strings.HasSuffix(c.qual, "Router::") || c.qual == "Route::"):
		calls, end := t.chain(c.close + 1)
		guarded := 0
		for _, m := range calls {
			until := 0
			switch m.name {
			case "wrap", "with":
				until = end
			case "layer", "route_layer": // for the routes before it
				until = m.at
			}
			if until > guarded && reGuardName.MatchString(head(t.code[m.open:m.close])) {
				guarded = until
			}
		}
		r.open(c, routePath, end, guarded)
	case c.name == "nest" && isPath && c.method && len(args) == 2:
		m := r.place(c.at)
		m.prefix += strings.TrimSuffix(routePath, "/")
		if ref := reRustRouter.FindStringSubmatch(args[1].plain); ref != nil && !strings.Contains(head(args[1].plain), "::new(") {
			key := ref[1]
			if ref[2] == "" {
				in, _ := functionAt(r.functions, c.at)
				key = in.name + "/" + key
			}
			mount(r.routers, key, m)
		} else {
			r.open(c, routePath, c.close, 0)
		}
	case c.name == "configure" && len(args) == 1:
		if ref := reQualified.FindStringSubmatch(args[0].plain); ref != nil {
			mount(r.routers, ref[2], r.place(c.at))
		}
	case c.name == "service" && len(args) == 1:
		if ref := reQualified.FindStringSubmatch(args[0].plain); ref != nil {
			mount(r.handlers, ref[2], r.place(c.at))
		}
	case c.name == "mount" && isPath && len(args) == 2:
		if list := reRustRoutes.FindStringSubmatch(args[1].plain); list != nil {
			m := r.place(c.at)
			m.prefix += strings.TrimSuffix(routePath, "/")
			for _, name := range strings.Split(list[1], ",") {
				if ref := reQualified.FindStringSubmatch(strings.TrimSpace(name)); ref != nil {
					mount(r.handlers, ref[2], m)
				}
			}
		}
	case len(r.routes) >= maxFileRoutes: // the other ones only add routes
	case c.name == "resource" && isPath, c.name == "at" && rooted && c.method && len(args) == 1:
		calls, _ := t.chain(c.close + 1)
		guards := ""
		for _, m := range calls {
			if m.name == "wrap" {
				guards = head(t.code[m.open:m.close])
			}
		}
		for _, m := range calls {
			switch rest := t.args(m); {
			case m.name == "route" && len(rest) == 1:
				r.methods(m.at, routePath, m.open+1, m.close, guards)
			case m.name == "to" && len(rest) == 1:
				r.add(m.at, "ANY", routePath, handlerName(rest[0]), guards)
			case rustVerbs[m.name] && len(rest) == 1:
				r.add(m.at, m.name, routePath, handlerName(rest[0]), guards)
			}
		}
	case (c.name == "route" || c.name == "at") && rooted && c.method && len(args) == 2:
		from := t.skip(c.open + 1)
		for from < c.close && t.plain[from] != ',' {
			from++
		}
		r.methods(c.at, routePath, from+1, c.close, "")
	}
}

// methods reads what handles a path: get(list).post(create), web::get().to(list), or
// the name of a function.
func (r *rustRouter) methods(at int, routePath string, from, to int, guards string) {
	t := r.t
	from = t.skip(from)
	to = min(to, len(t.plain))
	open := strings.IndexByte(t.plain[min(from, to):to], '(')
	first, ok := call{}, false
	if open >= 0 {
		first, ok = t.callAt(from + open)
	}
	if !ok || first.at != from {
		if a := argAt(t.split(from, to), 0); reQualified.MatchString(a.plain) {
			r.add(at, "ANY", routePath, handlerName(a), guards)
		}
		return
	}
	calls, _ := t.chain(first.close + 1)
	calls = append([]call{first}, calls...)
	for _, m := range calls {
		if len(guards) < maxCallTail && (m.name == "layer" || m.name == "route_layer" || m.name == "wrap" || m.name == "with") {
			guards += " " + head(t.code[m.open:m.close])
		}
	}
	method := "ANY"
	for _, m := range calls {
		args := t.args(m)
		switch {
		case m.close >= to:
			return
		case rustVerbs[m.name] && len(args) == 1:
			r.add(at, m.name, routePath, handlerName(args[0]), guards)
		case rustVerbs[m.name] && len(args) == 0:
			method = m.name
		case m.name == "method" && len(args) == 1:
			method = firstGroup(reRustMethod.FindStringSubmatch(head(args[0].plain)))
		case m.name == "to" && len(args) == 1:
			r.add(at, method, routePath, handlerName(args[0]), guards)
		}
	}
}

// warp reads warp::path("a").and(warp::path::param()).and(warp::get()).and_then(show),
// and returns the end of what it read.
func (r *rustRouter) warp(c call) int {
	t := r.t
	routePath, method, guards := "", "ANY", ""
	known := true
	add := func(part string) {
		if len(routePath) <= maxRoutePath { // a longer one is no path
			routePath += "/" + part
		}
	}
	filter := func(c call) {
		args := t.args(c)
		switch {
		case c.name == "path" && len(args) == 1:
			s, ok := textOf(args[0])
			add(s)
			known = known && ok
		case c.name == "path!":
			start := c.open + 1
			for i := start; i <= min(c.close, len(t.plain)-1); i++ {
				if t.plain[i] != '/' && i < c.close {
					continue
				}
				if a := argAt(t.split(start, i), 0); a.plain != "" {
					if s, ok := textOf(a); ok {
						add(s)
					} else {
						add("{param}")
					}
				}
				start = i + 1
			}
		case c.name == "param":
			add("{param}")
		case rustVerbs[c.name] && len(args) == 0:
			method = c.name
		case !strings.HasPrefix(c.qual, "warp::") && len(guards) < maxCallTail:
			guards += " " + c.name
		}
	}
	filter(c)
	calls, _ := t.chain(c.close + 1)
	end := c.close
	for _, m := range calls {
		args := t.args(m)
		if len(args) != 1 || m.name == "or" {
			break
		}
		end = m.close
		switch m.name {
		case "and":
			if open := strings.IndexByte(t.plain[m.open+1:m.close], '('); open >= 0 {
				if inner, ok := t.callAt(m.open + 1 + open); ok {
					filter(inner)
				}
			}
		case "map", "then", "and_then":
			if handler := handlerName(args[0]); known && routePath != "" {
				at := c.at
				if handler == "inline" {
					at = m.at
				}
				r.add(at, method, routePath, handler, guards)
			}
			return end
		}
	}
	return end
}

var (
	// A value that the source writes down.
	reRustConstant = regexp.MustCompile(`^&?\s*(?:b?r?#*"[^"]*"#*|(?:\w+::)*[A-Z][A-Z0-9_]*|\d\w*)\s*(?:\.\w+\(\))?$`)
	reRustConcat   = regexp.MustCompile(`"\s*(?:\.to_(?:string|owned)\(\)|\.into\(\)|\))?\s*\+\s*&?\s*[A-Za-z_]`)
	reRustHole     = regexp.MustCompile(`\{(\w*)[^{}]*\}`)
	reRustClient   = regexp.MustCompile(`(?i)(?:(?:^|\W)(?:\w*_)?(?:client|http|reqwest)|client::new\(\)|build\(\)\s*\??)\s*\.\s*$`)
	reRustUrl      = regexp.MustCompile(`(?i)ur[il]|endpoint|link|webhook|"https?:`)
	reRustClap     = regexp.MustCompile(`\.\s*(?:about|version|author|subcommand|arg_required_else_help)\(|\bArg::new\(`)
	reRustShell    = regexp.MustCompile(`(?i)^-(?:l?c|Command|enc)$|^/c$`)
)

func rustVaries(a argument) bool {
	return a.plain != "" && !reRustConstant.MatchString(a.plain) && (!isMacro(a.plain) || strings.HasPrefix(a.plain, "format!"))
}

// isMacro reports whether an expression is a macro, as env!("A").
func isMacro(plain string) bool {
	n := strings.IndexFunc(plain, func(r rune) bool { return r > 0x7f || !isWord(byte(r)) })
	return n > 0 && plain[n] == '!' && !strings.HasPrefix(plain[n:], "!=")
}

func rustSinks(line string) []lineSink {
	if !strings.Contains(line, "(") {
		return nil
	}
	t := newLineText("rust", line)
	var out []lineSink
	add := func(kind, symbol string) {
		if !slices.ContainsFunc(out, func(s lineSink) bool { return s.kind == kind }) {
			out = append(out, lineSink{kind, symbol})
		}
	}
	options := reRustClap.MatchString(t.plain) // a command line, not a program
	for c := range t.calls() {
		if t.declaresFn(c) {
			continue
		}
		if isRawCall(c) {
			add(SinkMemorySafety, c.name)
			continue
		}
		owner := c.qual[strings.LastIndex(strings.TrimSuffix(c.qual, "::"), ":")+1:] // the last word of it
		symbol := owner + c.name
		first := func() argument { return argAt(t.args(c), 0) }
		switch owner {
		case "Command::":
			if c.name == "new" && !strings.HasPrefix(c.qual, "clap::") && t.runsVariable(c, options) {
				add(SinkRCE, symbol)
			}
			continue
		case "libc::":
			_, runs := cRunCalls[c.name]
			if runs && slices.ContainsFunc(t.args(c), rustVaries) {
				add(SinkRCE, symbol)
			}
			continue
		case "fs::", "File::", "NamedFile::":
			switch c.name {
			case "read", "read_to_string", "write", "remove_file", "remove_dir_all", "read_dir", "copy", "rename", "open", "open_async", "create":
				if rustVaries(first()) {
					add(SinkPathTraversal, symbol)
				}
			}
			continue
		case "Path::", "PathBuf::":
			if calls, _ := t.chain(c.close + 1); c.name == "new" || c.name == "from" {
				for _, m := range calls {
					if m.name == "join" && rustVaries(argAt(t.args(m), 0)) {
						add(SinkPathTraversal, symbol+".join")
					}
				}
			}
			continue
		case "reqwest::", "blocking::", "ureq::":
			if rustVerbs[c.name] && rustVaries(first()) {
				add(SinkSSRF, symbol)
			}
			continue
		case "bincode::", "serde_yaml::", "rmp_serde::", "serde_pickle::":
			if c.name == "deserialize" || strings.HasPrefix(c.name, "from_") {
				if rustVaries(first()) {
					add(SinkDeserialization, symbol)
				}
			}
			continue
		}
		switch c.name {
		case "format!":
			if a := first(); buildsSQL(a.code) && fillsHole(t.args(c)) {
				add(SinkSQLi, "sql_format_or_concat")
			}
		case "Html", "RawHtml":
			if strings.HasPrefix(first().plain, "format!") {
				add(SinkXSS, symbol)
			}
		case "PreEscaped":
			if rustVaries(first()) {
				add(SinkXSS, symbol)
			}
		case "one_off", "render_str", "render_template", "template_from_str":
			if rustVaries(first()) {
				add(SinkSSTI, symbol)
			}
		case "render":
			if owner == "Template::" && rustVaries(first()) {
				add(SinkSSTI, symbol)
			}
		case "get", "post", "put", "delete", "patch", "head":
			if a := first(); c.method && rustVaries(a) && reRustUrl.MatchString(a.code) && reRustClient.MatchString(t.before(c)) {
				add(SinkSSRF, "client."+c.name)
			}
		}
	}
	if reRustConcat.MatchString(t.plain) && buildsSQL(line) {
		add(SinkSQLi, "sql_format_or_concat")
	}
	return out
}

// fillsHole reports whether format! puts more than constants into its text.
func fillsHole(args []argument) bool {
	if len(args) == 0 {
		return false
	}
	if slices.ContainsFunc(args[1:], rustVaries) {
		return true
	}
	return slices.ContainsFunc(reRustHole.FindAllStringSubmatch(strings.ReplaceAll(args[0].code, "{{", ""), maxCallArgs), func(m []string) bool {
		return m[1] != "" && m[1] > "9" && strings.ToUpper(m[1]) != m[1]
	})
}

// runsVariable reports whether Command::new starts a program that the source does not
// name, or a shell with a command that it does not name.
func (t *callText) runsVariable(c call, options bool) bool {
	program := argAt(t.args(c), 0)
	if rustVaries(program) {
		return !options
	}
	name, ok := textOf(program)
	if !ok || !reCShell.MatchString(name) {
		return false
	}
	calls, _ := t.chain(c.close + 1)
	option := false
	for _, m := range calls {
		args := t.args(m)
		if m.name == "args" && len(args) == 1 {
			if open := strings.IndexByte(args[0].plain, '['); open >= 0 && open < 5 {
				from := m.open + 1 + strings.IndexByte(t.plain[m.open+1:], '[')
				args = t.split(from+1, int(t.pair[from]))
			}
		} else if m.name != "arg" {
			continue
		}
		for _, a := range args {
			if option && rustVaries(a) {
				return true
			}
			s, ok := textOf(a)
			option = option || ok && reRustShell.MatchString(s)
		}
	}
	return false
}

var (
	// An argument that a framework fills from the request: name: Type<...>, or
	// Type(name): Type<...>.
	reRustArg   = regexp.MustCompile(`(\w+|(?:\w+::)*\w+\s*\((?:[^()]|\([^()]*\))*\))\s*:\s*&?\s*(?:mut\s+)?(?:\w+::)*(?:(Path|Query|Json|Form|TypedHeader|Multipart)\s*<|(HeaderMap)\b)`)
	reRustBytes = regexp.MustCompile(`\b(\w+)\s*:\s*web::Bytes\b|\b(body|payload)\s*:\s*(?:\w+::)*Bytes\b`)
	reRustSome  = regexp.MustCompile(`\blet\s+(?:Some|Ok)\s*\(\s*(?:mut\s+)?(\w+)\s*\)\s*=\s*([^=].*)$`)
	reRustInner = regexp.MustCompile(`\blet\s+(?:mut\s+)?(?:(\w+)|\(([^()]*)\))\s*(?::[^=]*)?=\s*(\w+)\.(?:into_inner\(\)|clone\(\)|0\b)`)
	reRustQuery = regexp.MustCompile(`\blet\s+(?:mut\s+)?(\w+)\s*(?::[^=]*)?=\s*(?:req(?:uest)?|parts|uri)(?:\.uri(?:\(\))?)?\.(query_string|query|path)\(\)`)
	rustWords   = map[string]bool{"mut": true, "ref": true, "_": true}
)

func rustFills(line string) []fill {
	var out []fill
	if strings.Contains(line, "fn ") || strings.Contains(line, "|") {
		for _, m := range reRustArg.FindAllStringSubmatch(line, 20) {
			body := m[2] == "Json" || m[2] == "Form" || m[2] == "Multipart"
			_, inside, unpacks := strings.Cut(m[1], "(")
			if !unpacks {
				out = append(out, fill{name: m[1], in: input{whole: true, body: body}})
				continue
			}
			_, fields, named := strings.Cut(inside, "{")
			if named {
				inside = fields
			}
			for _, name := range reIdent.FindAllString(inside, maxCallArgs) {
				if rustWords[name] {
					continue
				}
				in := input{name: name, body: body}
				if !named && m[2] != "Path" {
					in = input{whole: true, body: body}
				}
				out = append(out, fill{name: name, in: in})
			}
		}
		for _, m := range reRustBytes.FindAllStringSubmatch(line, 5) {
			name := firstGroup(m)
			out = append(out, fill{name: name, in: input{name: name, body: true}})
		}
	}
	if !strings.Contains(line, "let ") {
		return out
	}
	if m := reRustSome.FindStringSubmatch(line); m != nil {
		out = append(out, fill{name: m[1], from: m[2]})
	}
	if m := reRustInner.FindStringSubmatch(line); m != nil {
		for _, name := range reIdent.FindAllString(m[1]+" "+m[2], maxCallArgs) {
			if strings.HasPrefix(m[3], "path") && strings.HasSuffix(m[0], "into_inner()") { // named like the parameters of the path
				out = append(out, fill{name: name, in: input{name: name}})
			} else if m[2] != "" {
				out = append(out, fill{name: name, from: m[3]})
			}
		}
	}
	if m := reRustQuery.FindStringSubmatch(line); m != nil {
		out = append(out, fill{name: m[1], in: input{name: m[2]}})
	}
	return out
}

var (
	reRustExport = regexp.MustCompile(`#\[\s*(?:unsafe\s*\(\s*)?(?:no_mangle|export_name\b[^\]]*?)\s*\)?\s*\]|#\[\s*(wasm_bindgen)\b[^\]]*\]`)
	reRustListen = regexp.MustCompile(`\b(?:Tcp|Unix)Listener\b|\bUdpSocket\b`)
	reRustServed = regexp.MustCompile(`\bservice_fn\s*\(\s*(?:\w+::)*(\w+)`)
)

func rustEntries(relPath string, code []string) []Entrypoint {
	t := newCallText("rust", wholeLines(code))
	functions := t.rustFunctions()
	var out []Entrypoint
	add := func(kind, name string, at int) {
		if e := (Entrypoint{Kind: kind, Name: name, File: relPath, Line: t.line(at)}); name != "" && !slices.Contains(out[max(0, len(out)-20):], e) {
			out = append(out, e)
		}
	}
	for _, f := range functions {
		if f.name == "main" && path.Base(relPath) != "build.rs" {
			add(EntryMain, f.name, f.at)
		} else if strings.HasPrefix(f.name, "Java_") {
			add(EntryJNI, f.name, f.at)
		}
	}
	for _, m := range reRustExport.FindAllStringSubmatchIndex(t.plain, -1) {
		at := t.item(m[1])
		text := t.plain[at:min(len(t.plain), at+maxCallName)]
		fn := reRustFn.FindStringSubmatchIndex(text)
		if fn == nil || strings.HasPrefix(text[fn[2]:fn[3]], "Java_") || m[2] < 0 && !strings.Contains(text[:fn[2]], "extern") {
			continue
		}
		if t.rustBody(t.rustGenerics(at+fn[3])) < 0 {
			continue // it stands in another library
		}
		add(EntryExported, text[fn[2]:fn[3]], at+fn[2])
	}
	listens := reRustListen.MatchString(t.plain)
	lambda := strings.Contains(t.plain, "lambda_")
	for c := range t.calls() {
		switch c.name {
		case "fuzz_target!":
			add(EntryFuzzTarget, strings.TrimSuffix(path.Base(relPath), ".rs"), c.at)
		case "accept", "incoming", "recv_from":
			if in, _ := functionAt(functions, c.at); listens && c.method {
				add(EntryNetwork, in.name, in.at)
			}
		case "run":
			if !lambda || c.method || c.qual != "" && !strings.HasPrefix(c.qual, "lambda_") {
				continue
			}
			in, _ := functionAt(functions, c.at)
			if m := reRustServed.FindStringSubmatch(head(t.plain[c.open:c.close])); m != nil {
				add(EntryServerless, m[1], c.at)
			} else if strings.HasPrefix(c.qual, "lambda_") {
				add(EntryServerless, in.name, in.at)
			}
		}
	}
	return out
}
