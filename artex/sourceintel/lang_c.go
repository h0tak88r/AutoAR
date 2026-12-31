package sourceintel

import (
	"regexp"
	"slices"
	"strings"
)

// C and C++: their routes, dangerous calls and entry points.

const (
	cScope    = `(?:\w+(?:<[^<>()]*>)?::)*`
	cOperator = `operator\s*(?:\(\)|\[\]|[^\s\w(]{1,3}|(?:new|delete)(?:\[\])?|[\w:]+[\s*&]*)`
	cPrefix   = `^\s*(?:(?:template\s*<[^;{}]*>|\[\[[^\]]*\]\]|extern\s*"[^"]*"|(?:static\s+|inline\s+)*(?:__attribute__\s*\(\(.{0,80}?\)\)|__declspec\s*\(\s*\w+\s*\)))\s*)*`
)

// A function with its type in front, a method that names its class, a constructor with
// its initializers, a destructor, or an endpoint of oat++. A prototype and a call end
// with a semicolon.
var reCFunc = regexp.MustCompile(cPrefix + `(?:(` + cScope + cOperator + `)|(?:[A-Za-z_][\w:<>,*&\[\]]*[\s*&]+)+(` + cScope + `(?:` + cOperator + `|~?\w+))|((?:\w+(?:<[^<>()]*>)?::)+~?\w+))\s*\([^;{]*(?:\{.*)?$` +
	`|^\s*(?:virtual\s+)?(~\w+)\s*\([^;{]*(?:\{.*)?$` +
	`|^\s*(?:explicit\s+)?(\w+)\s*\([^;{}]*\)\s*(?:noexcept\s*)?:\s*\w+\s*[({][^;]*$` +
	`|^\s*ENDPOINT(?:_ASYNC)?\s*\(\s*"[^"]*"\s*,\s*"[^"]*"\s*,\s*(\w+)`)

var langC = language{
	exts:       []string{".c", ".h"},
	funcDecl:   reCFunc,
	routes:     cRoutes,
	sinks:      cSinks,
	entries:    cEntries,
	statements: cStatements,
	fills:      cFills,
	inputOnly:  map[string]bool{SinkPathTraversal: true},
	params:     reCParams,
	bodies:     reCBodies,
	testFile:   reCTestFile,
	generated:  reCGenerated,
}

var langCPP = language{
	exts:       []string{".cc", ".cpp", ".cxx", ".c++", ".hh", ".hpp", ".hxx", ".h++", ".ipp", ".tpp", ".inl"},
	funcDecl:   reCFunc,
	classDecl:  regexp.MustCompile(`^\s*(?:template\s*<[^;{}]*>\s*)?(?:class|struct)\s+(?:[A-Z][A-Z0-9_]+\s+)?(\w+)\s*(?:final\s*)?(?::[^:]|\{|$)`),
	routes:     cRoutes,
	sinks:      cSinks,
	entries:    cEntries,
	statements: cStatements,
	fills:      cFills,
	inputOnly:  map[string]bool{SinkPathTraversal: true},
	params:     reCParams,
	bodies:     reCBodies,
	testFile:   reCTestFile,
	generated:  reCGenerated,
}

var (
	reCTestFile  = regexp.MustCompile(`(?i)(?:^tests?[_-].*|[_-](?:unit)?tests?)\.(?:c|cc|cpp|cxx|h|hpp)$`)
	reCGenerated = regexp.MustCompile(`\.pb(?:-c)?\.(?:c|cc|h)$|^(?:moc|qrc|ui)_|^(?:lex\.yy|y\.tab)\.|\.tab\.(?:c|cc|h|hh)$`)

	// By framework: CGI, then cpp-httplib, Drogon, Pistache and Crow, libmicrohttpd,
	// libevent, CivetWeb and Mongoose, nginx and Apache.
	reCParams = regexp.MustCompile(`\bgetenv\(\s*"(HTTP_\w+|QUERY_STRING|PATH_INFO|REQUEST_URI)"` +
		`|(?:\.|->)(?:get_param_value|get_header_value|get_file_value|getParameter|getOptionalParameter(?:<[^<>]*>)?|getHeader|getCookie|param)\(\s*":?` + paramName + `"` +
		`|\b(?:url_params|query\(\))\.get\(\s*"` + paramName + `"` +
		`|\bMHD_lookup_connection_value\s*\(\s*[^,()]+,\s*\w+\s*,\s*"` + paramName + `"` +
		`|\b(?:evhttp_find_header|mg_get_header)\s*\(\s*[^,()]+,\s*"` + paramName + `"` +
		`|\b(?:hm|http_msg|http_message|ri|req_info|request_info)->(uri|body|query|query_string|local_uri|request_uri)\b` +
		`|\breq(?:uest)?\.(body|path|target|url|raw_url)\b|\br->(args|unparsed_uri)\b`)
	reCBodies = regexp.MustCompile(`^\s*(?:crow::json::load\(\s*\w+\.body\s*\)|\*?\s*\w+->getJsonObject\(\)|(?:nlohmann::)?json::parse\(\s*\w+(?:\.body|->(?:getBody|body)\(\))\s*\))\s*;?\s*$`)

	reCIfZero     = regexp.MustCompile(`^#\s*if\s+0\b`)
	reCHeader     = regexp.MustCompile(`(?i)\.(?:h|hh|hpp|hxx|h\+\+|ipp|tpp|inl)$`)
	reCServer     = regexp.MustCompile(`(?i)(?:^|_|http|api|web)(?:svr|srv|server|app|router|api)_?$`)
	reCMethod     = regexp.MustCompile(`"(\w+)"_method|\bHTTPMethod::(\w+)|\bHttpMethod::(\w+)`)
	reDrogonVerb  = regexp.MustCompile(`\b(Get|Post|Put|Delete|Patch|Options|Head)\b`)
	reCMethodTest = regexp.MustCompile(`(?i)method\b[^"]{0,30}"(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)"|"(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)"[^"]{0,30}method|MHD_HTTP_METHOD_(\w+)`)
	reCUrl        = regexp.MustCompile(`(?:^|\W)(?:url|uri|local_uri|request_uri)\b`)
	reCWebTypes   = regexp.MustCompile(`\b(?:MHD_Connection|mg_connection|mg_http_message|http_message|mg_request_info)\b`)
	reCOnlyCall   = regexp.MustCompile(`^(?:return\s+|\w+\s*=\s*)?(\w+)\s*\([^;{}]*\)\s*;?$`)
	reCrowType    = regexp.MustCompile(`<(int|uint|float|double|string|str|path)>`)
	reCNamespace  = regexp.MustCompile(`\bnamespace\s+([\w:]+)\s*\{`)
	reCClassBody  = regexp.MustCompile(`\bclass\s+(\w+)[^;{}()]*\{`)
	reCBlueprint  = regexp.MustCompile(`\bBlueprint\s+(\w+)\s*[({]\s*"([^"]*)"`)

	// What can stand between the parameters of a function and its body.
	reCBodyWord   = regexp.MustCompile(`^(?:__\w+|noexcept|throw)$`)
	reCBeforeBody = regexp.MustCompile(`^\s*(?:(?:const|volatile|noexcept|override|final|try|throw|__\w+)\b\s*(?:\([^;{}]*\)\s*)?|&{1,2}\s*)*(?:->[^;{}()]*)?(?::[^:;][^;]*)?$`)
)

// cKeywords stand in front of a parenthesis and are no functions.
var cKeywords = map[string]bool{
	"if": true, "for": true, "while": true, "switch": true, "catch": true, "return": true, "sizeof": true, "defined": true,
	"decltype": true, "alignas": true, "__attribute__": true, "__declspec": true, "noexcept": true, "constexpr": true, "else": true,
}

// cStatements leaves out the directives, macros with all their lines, and what stands
// after #if 0. For the sinks a directive stays, on one line: it can hold a secret.
func cStatements(code, plain []string) (joined, joinedPlain []string) {
	directives := map[int]string{}
	dead := 0 // open conditions, from an #if 0 on
	for i := 0; i < len(code); i++ {
		line := strings.TrimSpace(code[i])
		if !strings.HasPrefix(line, "#") || !strings.HasPrefix(strings.TrimSpace(plain[i]), "#") {
			if dead > 0 {
				code[i], plain[i] = "", ""
			}
			continue
		}
		word := strings.TrimSpace(line[1:])
		switch {
		case dead > 0 && strings.HasPrefix(word, "if"), reCIfZero.MatchString(line):
			dead++
		case dead > 0 && strings.HasPrefix(word, "endif"), dead == 1 && strings.HasPrefix(word, "el"):
			dead--
		}
		first := i
		code[i], plain[i] = "", ""
		for strings.HasSuffix(line, `\`) && i+1 < len(code) {
			i++
			if len(line)+len(code[i]) < maxCodeLineBytes {
				line = line[:len(line)-1] + " " + strings.TrimSpace(code[i])
			} else if !strings.HasSuffix(strings.TrimSpace(code[i]), `\`) {
				line = line[:len(line)-1]
			}
			code[i], plain[i] = "", ""
		}
		if dead == 0 {
			directives[first] = line
		}
	}
	joined, joinedPlain = joinStatements(code, plain)
	for i, line := range directives {
		joined[i], joinedPlain[i] = line, strings.Repeat(" ", len(line))
	}
	return joined, joinedPlain
}

// cFunctions returns the definitions that are not inside of another one.
func (t *callText) cFunctions() []function {
	var out []function
	end := -1
	for c := range t.calls() {
		if c.method || cKeywords[c.name] || c.close == len(t.plain) {
			continue
		}
		// Code for two platforms can open more braces than it closes. A definition at the
		// left margin is no part of another one.
		margin := strings.LastIndexByte(t.plain[max(0, c.at-maxCallName):c.at], '\n')
		if c.at < end && (margin < 0 || isSpace(t.plain[max(0, c.at-maxCallName)+margin+1])) {
			continue
		}
		body := t.cBody(c.close + 1)
		if body < 0 {
			continue
		}
		end = int(t.pair[body])
		out = append(out, function{name: c.qual + c.name, at: c.at, open: c.open, body: body, close: end})
	}
	return out
}

// cBody returns the brace of the body of a function whose parameters end before from, or -1.
func (t *callText) cBody(from int) int {
	members := t.has(t.skip(from), ":")
	for i := from; i < min(len(t.plain), from+maxCallTail); i++ {
		switch c := t.plain[i]; {
		case c == '{' && members && i > 0 && isWord(t.plain[i-1]):
			i = int(t.pair[i]) // a{1}
		case c == '{':
			if reCBeforeBody.MatchString(t.plain[from:i]) {
				return i
			}
			return -1
		case c == '(' && (members || i == from || reCBodyWord.MatchString(t.wordBefore(t.back(i)))):
			i = int(t.pair[i])
		case c == '(' || c == ';' || c == '}' || c == ')' || c == '=' || c == ',' && !members:
			return -1
		}
	}
	return -1
}

func cRoutes(relPath string, _, code []string) []SourceRoute {
	t := newCallText("cpp", wholeLines(code))
	header := reCHeader.MatchString(relPath)
	functions := t.cFunctions()
	var out []SourceRoute
	left := len(t.plain) // bytes of guards: calls in calls hold the same many times
	add := func(at int, methods []string, routePath, handler, guards string) {
		if len(routePath) > maxRoutePath {
			return
		}
		if len(methods) == 0 {
			methods = []string{"ANY"}
		}
		routePath = normalizeRoutePath(routePath)
		guards = guards[:min(len(guards), left)]
		left -= len(guards)
		hint := guardHint(routePath, guards)
		for _, m := range methods[:min(len(methods), maxFileRoutes-len(out))] {
			out = append(out, SourceRoute{
				Method: normalizeHTTPMethod(m), Path: routePath, File: relPath, Line: t.line(at), Handler: handler, AuthHint: hint,
			})
		}
	}
	blueprints := map[string]string{}
	if !header && strings.Contains(t.plain, "Blueprint") {
		for _, m := range reCBlueprint.FindAllStringSubmatch(t.code, -1) {
			blueprints[m[1]] = "/" + m[2]
		}
	}
	var classes *cClasses
	var test call // the last if
	for c := range t.calls() {
		if len(out) >= maxFileRoutes {
			break
		}
		if c.name == "if" {
			test = c
			continue
		}
		// The macros of Drogon and oat++ stand in the class, which is in a header. The
		// other calls would be declarations there.
		switch c.name {
		case "ADD_METHOD_TO", "METHOD_ADD":
			args := t.args(c)
			routePath, ok := textOf(argAt(args, 1))
			if !ok {
				continue
			}
			handler := handlerName(args[0])
			if owner, _, ok := strings.Cut(handler, "@"); ok && c.name == "METHOD_ADD" {
				if classes == nil {
					classes = t.cClasses()
				}
				routePath = classes.namespace(c.at) + "/" + owner + routePath
			}
			methods, guards := drogonRules(args[2:])
			add(c.at, methods, routePath, handler, guards)
			continue
		case "PATH_ADD":
			args := t.args(c)
			if routePath, ok := textOf(argAt(args, 0)); ok {
				if classes == nil {
					classes = t.cClasses()
				}
				handler := ""
				if class := classes.class(c.at); class != "" {
					handler = class + "@asyncHandleHttpRequest"
				}
				methods, guards := drogonRules(args[1:])
				add(c.at, methods, routePath, handler, guards)
			}
			continue
		case "ENDPOINT", "ENDPOINT_ASYNC":
			args := t.args(c)
			method, ok := textOf(argAt(args, 0))
			routePath, isPath := textOf(argAt(args, 1))
			if !ok || !isPath || len(args) < 3 {
				continue
			}
			guards := ""
			if strings.Contains(t.plain[c.open:c.close], "AUTHORIZATION(") {
				guards = "login_required"
			}
			n := len(out)
			add(c.at, []string{method}, routePath, args[2].plain, guards)
			for i := range out[n:] {
				out[n+i].seen.at = out[n+i].Line
			}
			continue
		}
		if header {
			continue
		}
		switch c.name {
		case "CROW_ROUTE", "CROW_BP_ROUTE":
			t.crowRoute(c, blueprints, add)
		case "registerHandler":
			args := t.args(c)
			if routePath, ok := textOf(argAt(args, 0)); ok && len(args) > 1 {
				methods, guards := drogonRules(args[2:])
				add(c.at, methods, routePath, handlerName(args[1]), guards)
			}
		case "Get", "Post", "Put", "Delete", "Patch", "http_get", "http_post", "http_put", "http_delete":
			args := t.args(c)
			i := 0
			if strings.HasSuffix(c.qual, "Routes::") {
				i = 1 // the router is first
			} else if !c.method {
				continue
			}
			routePath, ok := textOf(argAt(args, i))
			if !ok || !strings.HasPrefix(routePath, "/") || len(args) != i+2 {
				continue
			}
			handler := handlerName(args[i+1])
			// The client has methods of the same names, with headers in this place.
			if i == 0 && handler != "inline" && !reCServer.MatchString(t.receiver(c)) {
				continue
			}
			add(c.at, []string{strings.TrimPrefix(c.name, "http_")}, routePath, handler, head(args[i+1].plain))
		case "mg_set_request_handler", "mg_register_http_endpoint", "evhttp_set_cb":
			args := t.args(c)
			if routePath, ok := textOf(argAt(args, 1)); ok && len(args) > 2 && !c.method {
				add(c.at, nil, routePath, handlerName(args[2]), "")
			}
		case "mg_http_match_uri", "mg_match", "mg_vcmp", "mg_strcmp", "mg_vcasecmp", "strcmp", "strcasecmp", "target":
			t.pathTest(c, test, functions, add)
		}
	}
	return out
}

// drogonRules reads what stands behind a handler of Drogon: methods, and the filters
// before the handler as strings, also together in braces.
func drogonRules(args []argument) (methods []string, guards string) {
	for _, a := range args {
		for _, m := range reDrogonVerb.FindAllString(head(a.plain), 10) {
			methods = append(methods, m)
		}
		for _, m := range reString.FindAllStringSubmatch(head(a.code), 10) {
			guards += " " + m[1]
		}
	}
	return methods, guards
}

// receiver returns the name in front of . or -> of a method call.
func (t *callText) receiver(c call) string {
	end := t.back(c.at)
	end = t.back(max(end-1, 0))
	if end > 0 && t.plain[end-1] == '-' {
		end = t.back(end - 1)
	}
	return t.wordBefore(end)
}

type addRoute func(at int, methods []string, routePath, handler, guards string)

// crowRoute reads CROW_ROUTE(app, "/a/<int>").methods("POST"_method)(handler).
func (t *callText) crowRoute(c call, blueprints map[string]string, add addRoute) {
	args := t.args(c)
	routePath, ok := textOf(argAt(args, 1))
	if !ok {
		return
	}
	routePath = blueprints[args[0].plain] + routePath
	handler, guards := "", ""
	var methods []string
	calls, end := t.chain(c.close + 1)
	for _, m := range calls {
		switch rules := head(t.code[m.open:m.close]); m.name {
		case "methods":
			for _, g := range reCMethod.FindAllStringSubmatch(rules, 10) {
				methods = append(methods, firstGroup(g))
			}
		case "CROW_MIDDLEWARES":
			guards = rules
		}
	}
	if open := t.skip(max(end, c.close+1)); t.has(open, "(") {
		handler = handlerName(argAt(t.split(open+1, int(t.pair[open])), 0))
	}
	if len(methods) == 0 {
		methods = []string{"GET"}
	}
	for _, name := range t.crowArgs(c, routePath) {
		routePath = replaceFirst(reCrowType, routePath, "<$1:"+name+">")
	}
	add(c.at, methods, routePath, handler, guards)
}

func replaceFirst(re *regexp.Regexp, s, with string) string {
	m := re.FindStringSubmatchIndex(s)
	if m == nil {
		return s
	}
	return s[:m[0]] + string(re.ExpandString(nil, with, s, m)) + s[m[1]:]
}

// crowArgs returns the names that the function written behind CROW_ROUTE has for the
// parameters of the path: its last arguments. There are none when they do not fit.
func (t *callText) crowArgs(c call, routePath string) []string {
	n := len(reCrowType.FindAllString(routePath, maxCallArgs))
	_, end := t.chain(c.close + 1)
	open := t.skip(max(end, c.close+1))
	if n == 0 || !t.has(open, "(") {
		return nil
	}
	capture := t.skip(open + 1)
	if !t.has(capture, "[") {
		return nil
	}
	open = t.skip(int(t.pair[capture]) + 1)
	if !t.has(open, "(") {
		return nil
	}
	args := t.split(open+1, int(t.pair[open]))
	if len(args) < n {
		return nil
	}
	return lastNames(args[len(args)-n:])
}

// lastNames returns the names of the parameters of a function of C++.
func lastNames(args []argument) []string {
	var out []string
	for _, a := range args {
		if ids := reIdent.FindAllString(a.plain, maxCallArgs); len(ids) > 1 {
			out = append(out, ids[len(ids)-1])
		}
	}
	return out
}

// pathTest reads a route from a comparison of the path of a request: the function that
// it calls when they are equal, else the block of the condition, handles it.
func (t *callText) pathTest(c, test call, functions []function, add addRoute) {
	in, _ := functionAt(functions, c.at)
	before, after := strings.TrimSpace(t.plain[max(0, c.at-10):c.at]), ""
	if c.close < len(t.plain) {
		after = strings.TrimSpace(t.code[c.close+1 : min(len(t.code), c.close+100)])
	}
	args := t.args(c)
	equal, text := false, ""
	switch c.name {
	case "target": // req.target() == "/a"
		var ok bool
		if text, ok = strings.CutPrefix(after, "=="); !ok || !c.method || len(args) > 0 {
			return
		}
		if text = strings.TrimSpace(text); !strings.HasPrefix(text, `"`) {
			return
		}
		equal, text = true, firstText(text)
	case "mg_http_match_uri", "mg_match":
		equal, text = !strings.HasSuffix(before, "!"), firstText(argAt(args, 1).code)
		if c.name == "mg_match" && !reCUrl.MatchString(argAt(args, 0).plain) {
			return
		}
	default:
		if len(args) != 2 || c.method || strings.HasPrefix(c.name, "str") && (in.name == "" || !reCWebTypes.MatchString(t.plain[in.open:in.body])) {
			return
		}
		if !reCUrl.MatchString(head(args[0].plain)) {
			args[0], args[1] = args[1], args[0]
		}
		if !reCUrl.MatchString(head(args[0].plain)) {
			return
		}
		text = firstText(args[1].code)
		equal = strings.HasSuffix(before, "!") || strings.HasSuffix(before, "0 ==") || strings.HasPrefix(after, "== 0")
	}
	if !strings.HasPrefix(text, "/") {
		return
	}
	at, handler := c.at, strings.Replace(in.name, "::", "@", 1)
	var methods []string
	if test.open < c.at && c.at < test.close {
		at = test.at
		if m := reCMethodTest.FindStringSubmatch(t.code[test.open:min(test.close, test.open+1000)]); m != nil {
			methods = []string{firstGroup(m)}
		}
		if equal {
			handler = t.branchHandler(test.close + 1)
		}
	}
	add(at, methods, text, handler, "")
}

// branchHandler returns the only function that a branch calls, or "inline".
func (t *callText) branchHandler(i int) string {
	from := t.skip(i)
	to := from + strings.IndexByte(t.plain[from:min(len(t.plain), from+300)]+";", ';')
	if t.has(from, "{") {
		from, to = from+1, int(t.pair[from])
	}
	if to-from < 300 {
		body := strings.TrimSpace(t.plain[from:min(to, len(t.plain))])
		if m := reCOnlyCall.FindStringSubmatch(body); m != nil && !strings.HasPrefix(m[1], "mg_") && !strings.HasPrefix(m[1], "MHD_") && !cKeywords[m[1]] {
			return m[1]
		}
	}
	return "inline"
}

// cClasses are the namespaces and classes of a file, by where they are.
type cClasses struct {
	t                   *callText
	namespaces, classes [][]int
}

func (t *callText) cClasses() *cClasses {
	return &cClasses{t, reCNamespace.FindAllStringSubmatchIndex(t.plain, 100), reCClassBody.FindAllStringSubmatchIndex(t.plain, 100)}
}

// namespace returns the namespaces around a place as the path that METHOD_ADD makes of them.
func (c *cClasses) namespace(at int) string {
	out := ""
	for _, m := range c.namespaces {
		if m[1] <= at && at < int(c.t.pair[m[1]-1]) {
			out += "/" + strings.ReplaceAll(c.t.plain[m[2]:m[3]], "::", "/")
		}
	}
	return out
}

func (c *cClasses) class(at int) string {
	out := ""
	for _, m := range c.classes {
		if m[1] <= at && at < int(c.t.pair[m[1]-1]) {
			out = c.t.plain[m[2]:m[3]]
		}
	}
	return out
}

// Where the program, the command and the arguments of a call that starts one are. The
// rest of the arguments of the exec family can hold a command for a shell.
var cRunCalls = map[string][]int{
	"system": {0}, "_wsystem": {0}, "popen": {0}, "_popen": {0}, "_wpopen": {0}, "WinExec": {0},
	"execl": {0}, "execlp": {0}, "execle": {0}, "execv": {0}, "execvp": {0}, "execvpe": {0}, "execve": {0},
	"posix_spawn": {1}, "posix_spawnp": {1}, "CreateProcess": {0, 1}, "CreateProcessA": {0, 1}, "CreateProcessW": {0, 1},
	"CreateProcessAsUser": {1, 2}, "CreateProcessAsUserA": {1, 2}, "CreateProcessAsUserW": {1, 2},
	"ShellExecute": {2, 3}, "ShellExecuteA": {2, 3}, "ShellExecuteW": {2, 3}, "ShellExecuteEx": {0}, "ShellExecuteExA": {0}, "ShellExecuteExW": {0},
}

// The place of the path of a call that opens a file.
var cFileCalls = map[string]int{
	"fopen": 0, "fopen64": 0, "freopen": 0, "_wfopen": 0, "fopen_s": 1, "open": 0, "open64": 0, "openat": 1, "opendir": 0, "unlink": 0,
	"CreateFile": 0, "CreateFileA": 0, "CreateFileW": 0, "DeleteFileA": 0, "DeleteFileW": 0,
	"mg_http_serve_file": 2, "newFileResponse": 0, "set_static_file_info": 0,
}

// The place of the format of a function that writes with one.
var cFormatCalls = map[string]int{
	"printf": 0, "wprintf": 0, "printk": 0, "warnx": 0, "g_print": 0, "g_printerr": 0, "fprintf": 1, "fwprintf": 1, "dprintf": 1,
	"sprintf": 1, "asprintf": 1, "syslog": 1, "errx": 1, "snprintf": 2, "swprintf": 2,
}

// The place of the length of a function that copies or reserves that much.
var cSizeCalls = map[string]int{"memcpy": 2, "memmove": 2, "wmemcpy": 2, "bcopy": 2, "malloc": 0, "alloca": 0, "_alloca": 0, "realloc": 1}

var (
	// A value that the source writes down, with what a macro or a cast adds to it, or
	// one of two such values.
	reCConstant  = regexp.MustCompile(`^(?:[^"?]*\?)?(?:\s*(?:\(\s*(?:(?:const\s+)?\w+\s*\*+|[A-Z]+)\s*\)|(?:u8|[uUL])?R?"[^"]*"|[A-Z_][A-Z0-9_]*\b|nullptr|\d\w*|:))+\s*$`)
	reCShell     = regexp.MustCompile(`(?i)^(?:\S*[/\\])?(?:sh|bash|dash|zsh|ksh|cmd|powershell|pwsh)(?:\.exe)?$`)
	reCVariable  = regexp.MustCompile(`^\*?[A-Za-z_][\w.\[\]]*(?:->\w+)*(?:(?:\.|->)(?:c_str|data)\(\))?$`)
	reCNoFormat  = regexp.MustCompile(`(?i)usage|help|banner|version|license|copyright`) // a text of the program
	reCDeclares  = regexp.MustCompile(`^(?:(?:const|struct|unsigned|volatile|void|char)\b|\w+\s+\w+)`)
	reCPointer   = regexp.MustCompile(`^\w+\s*\*+\s*\w*$`)
	reCToBuffer  = regexp.MustCompile(`^(?:s|sn|as|sw)printf$`)
	reCAnyText   = regexp.MustCompile(`%[-+ #0]*(?:\*|\d+)?(?:l|h|w)?[sS]`)
	reCAnyScan   = regexp.MustCompile(`%l?[sS\[]`)
	reCReads     = regexp.MustCompile(`\b(?:ntohl|ntohs|be\d\dtoh|le\d\dtoh|atoi|atol|atoll|strtou?ll?|(?:std::)?sto(?:i|l|ul|ull))\s*\(`)
	reCWideCast  = regexp.MustCompile(`\(\s*(?:size_t|uint64_t|u64|unsigned\s+long(?:\s+long)?)\s*\)|static_cast<\s*(?:std::)?(?:size_t|uint64_t)`)
	reCCast      = regexp.MustCompile(`^\(\s*(?:(?:const|unsigned|struct)\s+)*\w+\s*\**\s*\)$`)
	reCFixedSize = regexp.MustCompile(`^(?:\s|\(|\)|[-+*/]|\d\w*|[A-Z_][A-Z0-9_]*\b|sizeof\b)*$`)
	reCStream    = regexp.MustCompile(`\b[iof]*fstream(?:\s+\w+)?\s*[({]\s*([^,(){}]+(?:\(\))?)`)
	reCClient    = regexp.MustCompile(`\bhttplib::(?:SSL)?Client(?:\s+\w+)?\s*[({]\s*([^,(){}]+(?:\(\))?)`)
	reCAdjacent  = regexp.MustCompile(`"\s*(?:\\\s*)?"`)
	reCConcat    = regexp.MustCompile(`"\s*\)?\s*(?:\+|<<)\s*[A-Za-z_]`)
	reCLog       = regexp.MustCompile(`\b(?:cout|cerr|clog|q(?:Debug|Info|Warning|Critical)|\w*LOG\w*)\b`)
)

func cSinks(line string) []lineSink {
	if !strings.ContainsAny(line, "({\"") || strings.HasPrefix(strings.TrimSpace(line), "#") {
		return nil
	}
	t := newLineText("cpp", line)
	var out []lineSink
	add := func(kind, symbol string) {
		if !slices.ContainsFunc(out, func(s lineSink) bool { return s.kind == kind }) {
			out = append(out, lineSink{kind, symbol})
		}
	}
	varies := func(a argument) bool { return a.plain != "" && !reCConstant.MatchString(a.plain) }
	for c := range t.calls() {
		if c.method || c.qual != "" && c.qual != "std::" {
			switch {
			case c.name == "newFileResponse" || c.name == "set_static_file_info", isFilesystemCall(c):
				if a := argAt(t.args(c), 0); varies(a) {
					add(SinkPathTraversal, c.qual+c.name)
				}
			case c.name == "format" && c.qual == "fmt::":
				if a := argAt(t.args(c), 0); buildsSQL(a.code) && strings.Contains(a.code, "{") {
					add(SinkSQLi, "sql_format_or_concat")
				}
			}
			continue
		}
		run, runs := cRunCalls[c.name]
		file, files := cFileCalls[c.name]
		format, formats := cFormatCalls[c.name]
		size, sizes := cSizeCalls[c.name]
		if !runs && !files && !formats && !sizes && !cOtherCalls[c.name] {
			continue
		}
		args := t.args(c)
		if t.declares(c, args) {
			continue
		}
		if runs {
			shell, _ := textOf(argAt(args, run[0]))
			if len(args) > 2 && strings.HasPrefix(c.name, "exec") && strings.HasSuffix(c.name, "e") {
				args = args[:len(args)-1] // the environment
			}
			for i, a := range args {
				if varies(a) && (slices.Contains(run, i) || i > run[0] && strings.HasPrefix(c.name, "exec") && reCShell.MatchString(shell)) {
					add(SinkRCE, c.name)
				}
			}
		}
		if files && varies(argAt(args, file)) && (!strings.HasPrefix(c.name, "open") || c.name == "opendir" || strings.Contains(t.plain[c.open:c.close], "O_")) {
			add(SinkPathTraversal, c.name)
		}
		if formats && len(args) > format {
			a := args[format]
			if len(args) > format+1 && reCToBuffer.MatchString(c.name) && buildsSQL(a.code) && reCAnyText.MatchString(a.code) {
				add(SinkSQLi, "sql_format_or_concat")
			}
			if len(args) == format+1 && reCVariable.MatchString(a.plain) && varies(a) && !reCNoFormat.MatchString(a.plain) {
				add(SinkMemorySafety, c.name)
			}
		}
		if a := argAt(args, size); sizes && riskySize(a.plain, strings.HasSuffix(c.name, "alloca")) {
			add(SinkMemorySafety, c.name)
		}
		a := argAt(args, 1)
		switch c.name {
		case "gets", "_getws":
			if len(args) == 1 {
				add(SinkMemorySafety, c.name)
			}
		case "strcpy", "strcat", "stpcpy", "wcscpy", "wcscat", "lstrcpy", "lstrcpyA", "lstrcpyW", "lstrcat", "lstrcatA", "lstrcatW":
			if len(args) == 2 && varies(a) {
				add(SinkMemorySafety, c.name)
			}
		case "sprintf", "vsprintf":
			if varies(a) || reCAnyText.MatchString(strings.ReplaceAll(a.code, "%%", "")) {
				add(SinkMemorySafety, c.name)
			}
		case "scanf", "wscanf", "vscanf":
			a = argAt(args, 0)
			fallthrough
		case "sscanf", "fscanf", "swscanf", "vsscanf", "vfscanf":
			if c.name == "sscanf" && !varies(argAt(args, 0)) {
				continue
			}
			if reCAnyScan.MatchString(strings.ReplaceAll(a.code, "%%", "")) {
				add(SinkMemorySafety, c.name)
			}
		case "sqlite3_mprintf", "g_strdup_printf", "format":
			if a = argAt(args, 0); buildsSQL(a.code) && (reCAnyText.MatchString(a.code) || c.name == "format" && strings.Contains(a.code, "{")) {
				add(SinkSQLi, "sql_format_or_concat")
			}
		case "curl_easy_setopt":
			if a.plain == "CURLOPT_URL" && varies(argAt(args, 2)) {
				add(SinkSSRF, "curl_easy_setopt")
			}
		}
	}
	if strings.Contains(t.plain, "fstream") {
		if m := reCStream.FindStringSubmatch(t.plain); m != nil && varies(argument{plain: m[1]}) && !reCDeclares.MatchString(m[1]) {
			add(SinkPathTraversal, "fstream")
		}
	}
	if strings.Contains(t.plain, "httplib::") {
		if m := reCClient.FindStringSubmatch(t.plain); m != nil && varies(argument{plain: m[1]}) && !reCDeclares.MatchString(m[1]) {
			add(SinkSSRF, "httplib::Client")
		}
	}
	if reCConcat.MatchString(t.plain) && buildsSQL(line) && !reCLog.MatchString(t.plain) {
		add(SinkSQLi, "sql_format_or_concat")
	}
	return out
}

// cOtherCalls are the names that cSinks looks at one by one.
var cOtherCalls = map[string]bool{
	"gets": true, "_getws": true, "strcpy": true, "strcat": true, "stpcpy": true, "wcscpy": true, "wcscat": true,
	"lstrcpy": true, "lstrcpyA": true, "lstrcpyW": true, "lstrcat": true, "lstrcatA": true, "lstrcatW": true, "vsprintf": true,
	"scanf": true, "wscanf": true, "vscanf": true, "sscanf": true, "fscanf": true, "swscanf": true, "vsscanf": true, "vfscanf": true,
	"sqlite3_mprintf": true, "g_strdup_printf": true, "format": true, "curl_easy_setopt": true,
}

func isFilesystemCall(c call) bool {
	if !strings.HasSuffix(c.qual, "filesystem::") && c.qual != "fs::" {
		return false
	}
	switch c.name {
	case "remove", "remove_all", "copy", "copy_file", "rename", "create_directory", "create_directories", "directory_iterator", "recursive_directory_iterator":
		return true
	}
	return false
}

// buildsSQL reports whether the strings of code hold a statement, as they are when the
// compiler puts them together.
func buildsSQL(code string) bool {
	return reSQLKeyword.MatchString(reCAdjacent.ReplaceAllString(code, ""))
}

// declares reports whether a call is the declaration of a function: its type stands in
// front, or its first parameter has one.
func (t *callText) declares(c call, args []argument) bool {
	end := c.at
	for end > 0 && (isSpace(t.plain[end-1]) || t.plain[end-1] == '*' || t.plain[end-1] == '&') {
		end--
	}
	if word := t.wordBefore(end); word != "" && !notDeclared[word] && word != "do" && word != "and" && word != "or" && word != "not" {
		return true
	}
	first := argAt(args, 0).plain
	_, sized := cSizeCalls[c.name]
	return reCDeclares.MatchString(first) || !sized && reCPointer.MatchString(first)
}

// riskySize reports whether a length is a product of two variables, which can overflow,
// or a number right from the input. For memory on the stack a length of a string is one.
func riskySize(size string, stack bool) bool {
	if reCReads.MatchString(size) || stack && strings.Contains(size, "strlen") {
		return true
	}
	if !strings.Contains(size, "*") || reCWideCast.MatchString(size) {
		return false
	}
	depth, start := 0, 0
	variables := 0
	var product bool
	factor := func(to int) {
		f := strings.TrimSpace(size[start:to])
		if f != "" && !reCCast.MatchString(f) && !strings.Contains(f, "sizeof") && !reCFixedSize.MatchString(f) {
			variables++
		}
		product = product || variables > 1
	}
	for i := range len(size) {
		switch size[i] {
		case '(', '[':
			depth++
		case ')', ']':
			depth--
		case '*':
			// Without a value in front it reads a pointer.
			if before := strings.TrimSpace(size[start:i]); depth == 0 && before != "" && !strings.HasSuffix(before, "sizeof") && !reCCast.MatchString(before) {
				factor(i)
				start = i + 1
			}
		case '+', '-', '/', '%', ',':
			if depth == 0 {
				factor(i)
				variables, start = 0, i+1
			}
		}
	}
	factor(len(size))
	return product
}

var (
	reCStreamInto = regexp.MustCompile(`^\s*(\w+)\s*<<([^<=].*)$`)
	reCRequest    = regexp.MustCompile(`\breq(?:uest)?(?:\.|->)\s*$`)
	reCHandlerArg = regexp.MustCompile(`\bconst\s+char\s*\*\s*(url|upload_data)\b`)
)

// Methods of a request that give a part of it as it is, and what that is.
var cRequestParts = map[string]string{
	"path": "path", "getPath": "path", "target": "target", "resource": "path", "query": "query", "getQuery": "query",
	"body": "body", "getBody": "body", "evhttp_request_get_uri": "uri",
}

// Where a function that copies has its destination and its first source.
var cCopyCalls = map[string][2]int{
	"strcpy": {0, 1}, "strncpy": {0, 1}, "strlcpy": {0, 1}, "stpcpy": {0, 1}, "memcpy": {0, 1}, "memmove": {0, 1},
	"strcat": {0, 1}, "strncat": {0, 1}, "strlcat": {0, 1}, "sprintf": {0, 1}, "snprintf": {0, 2}, "asprintf": {0, 1},
	"mg_snprintf": {0, 2}, "mg_url_decode": {2, 0},
}

func cFills(line string) []fill {
	if m := reCStreamInto.FindStringSubmatch(line); m != nil {
		return []fill{{name: m[1], from: m[2], keeps: true}}
	}
	if !strings.Contains(line, "(") {
		return nil
	}
	t := newLineText("cpp", line)
	var out []fill
	known := func(name string, body bool) { out = append(out, fill{name: name, in: input{name: name, body: body}}) }
	param := func(buffer, name argument, body bool) {
		if s := firstText(name.code); reParamName.MatchString(s) && buffer.plain != "" {
			out = append(out, fill{name: reIdent.FindString(buffer.plain), in: input{name: s, body: body}})
		}
	}
	for c := range t.calls() {
		if at, ok := cCopyCalls[c.name]; ok && !c.method {
			args := t.args(c)
			if len(args) > max(at[0], at[1]) {
				to := args[at[0]].plain
				if name := reIdent.FindString(to); name != "" {
					var code []string
					for _, a := range args[at[1]:] {
						code = append(code, a.code)
					}
					out = append(out, fill{name: name, from: strings.Join(code, ", "), keeps: strings.Contains(c.name, "cat") || strings.TrimLeft(to, "&") != name})
				}
			}
			continue
		}
		switch c.name {
		case "mg_http_get_var", "mg_get_http_var":
			if args := t.args(c); len(args) > 3 {
				param(args[2], args[1], strings.Contains(args[0].plain, "body"))
			}
		case "mg_get_var":
			if args := t.args(c); len(args) > 4 {
				param(args[3], args[2], false)
			}
		case "sscanf":
			args := t.args(c)
			for _, a := range args[min(2, len(args)):] {
				out = append(out, fill{name: reIdent.FindString(a.plain), from: args[0].code})
			}
		case "CROW_ROUTE", "CROW_BP_ROUTE":
			for _, name := range t.crowArgs(c, firstText(argAt(t.args(c), 1).code)) {
				known(name, false)
			}
		case "PATH", "QUERY", "HEADER", "BODY_STRING", "BODY_DTO":
			if args := t.args(c); len(args) > 1 && strings.Contains(line, "ENDPOINT") {
				name := args[1].plain
				out = append(out, fill{name: name, in: input{name: name, whole: c.name == "BODY_DTO", body: strings.HasPrefix(c.name, "BODY")}})
			}
		default:
			if part := cRequestParts[c.name]; part != "" && (reCRequest.MatchString(t.before(c)) || part == "uri") {
				if m := reAssignMore.FindStringSubmatch(line); m != nil {
					out = append(out, fill{name: m[1], in: input{name: part, body: part == "body"}})
				}
			}
		}
	}
	if at := strings.Index(t.plain, "HttpRequestPtr"); at >= 0 {
		if open := strings.LastIndexByte(t.plain[:at], '('); open >= 0 {
			// The parameters of the path come behind the function for the answer.
			args := t.split(open+1, int(t.pair[open]))
			if i := slices.IndexFunc(args, func(a argument) bool { return strings.Contains(a.plain, "HttpResponsePtr") }); i > 0 {
				for _, name := range lastNames(args[i+1:]) {
					known(name, false)
				}
			}
		}
	}
	if strings.Contains(line, "MHD_Connection") {
		for _, m := range reCHandlerArg.FindAllStringSubmatch(line, 2) {
			known(m[1], m[1] != "url")
		}
	}
	return out
}

// Calls that name a function which something outside calls, and its place in them.
var cRegisterCalls = map[string]struct {
	kind string
	arg  int
}{
	"module_init": {EntryKernel, 0}, "ap_hook_handler": {EntryNetwork, 0}, "evhttp_set_gencb": {EntryNetwork, 1},
	"MHD_start_daemon": {EntryNetwork, 4}, "mg_http_listen": {EntryNetwork, 2},
}

var (
	reCFileOps  = regexp.MustCompile(`\bstruct\s+(?:file_operations|proc_ops)\s+\w+\s*=\s*\{`)
	reCFileOp   = regexp.MustCompile(`\.(\w+)\s*=\s*&?(\w+)`)
	reCNginx    = regexp.MustCompile(`(?:\bclcf->handler|\*h)\s*=\s*(\w+)\s*;`)
	reCSyscall  = regexp.MustCompile(`^(?:COMPAT_)?SYSCALL_DEFINE\d$`)
	reCExported = regexp.MustCompile(`__declspec\s*\(\s*dllexport\s*\)|\bvisibility\s*\(\s*"default"\s*\)`)
)

func cEntries(relPath string, code []string) []Entrypoint {
	t := newCallText("cpp", wholeLines(code))
	var out []Entrypoint
	add := func(kind, name string, at int) {
		if e := (Entrypoint{Kind: kind, Name: name, File: relPath, Line: t.line(at)}); name != "" && !slices.Contains(out[max(0, len(out)-20):], e) {
			out = append(out, e)
		}
	}
	functions := t.cFunctions()
	for i, f := range functions {
		switch {
		case f.name == "main" || f.name == "wmain" || f.name == "WinMain" || f.name == "wWinMain" || f.name == "DllMain":
			add(EntryMain, f.name, f.at)
		case f.name == "LLVMFuzzerTestOneInput":
			add(EntryFuzzTarget, f.name, f.at)
		case strings.HasPrefix(f.name, "Java_"):
			add(EntryJNI, f.name, f.at)
		default:
			// The attribute stands somewhere between the last function and the name.
			from := max(0, f.at-300)
			if i > 0 {
				from = max(from, functions[i-1].at)
			}
			before := t.code[from:f.at]
			before = before[strings.LastIndexAny(t.plain[from:f.at], ";}{")+1:]
			if reCExported.MatchString(before) {
				add(EntryExported, f.name, f.at)
			}
		}
	}
	for c := range t.calls() {
		if r, ok := cRegisterCalls[c.name]; ok && !c.method {
			if name := strings.TrimPrefix(argAt(t.args(c), r.arg).plain, "&"); reParamName.MatchString(name) && name != "NULL" {
				add(r.kind, name, c.at)
			}
			continue
		}
		in, _ := functionAt(functions, c.at)
		switch {
		case c.name == "async_accept", !c.method && (c.name == "accept" && len(t.args(c)) == 3 || c.name == "accept4" || c.name == "recvfrom") && !t.declares(c, t.args(c)):
			add(EntryNetwork, in.name, in.at)
		case c.name == "getenv":
			if s := firstText(argAt(t.args(c), 0).code); s == "QUERY_STRING" || s == "REQUEST_METHOD" {
				add(EntryNetwork, in.name, in.at)
			}
		case reCSyscall.MatchString(c.name):
			add(EntryKernel, argAt(t.args(c), 0).plain, c.at)
		}
	}
	for _, m := range reCFileOps.FindAllStringIndex(t.plain, 100) {
		body := t.plain[m[1]:t.pair[m[1]-1]]
		for _, op := range reCFileOp.FindAllStringSubmatchIndex(body[:min(len(body), 5000)], 50) {
			if field := body[op[2]:op[3]]; field != "owner" && !strings.HasSuffix(field, "llseek") {
				add(EntryKernel, body[op[4]:op[5]], m[1]+op[0])
			}
		}
	}
	if strings.Contains(t.plain, "ngx_") {
		for _, m := range reCNginx.FindAllStringSubmatchIndex(t.plain, 50) {
			add(EntryNetwork, t.plain[m[2]:m[3]], m[2])
		}
	}
	return out
}
