package sourceintel

import (
	"cmp"
	"path"
	"regexp"
	"slices"
	"strings"
)

// Ruby: its routes, dangerous calls and entry points, also in ERB templates.

var langRuby = language{
	exts:      []string{".rb", ".rake", ".ru", ".erb"},
	routes:    rubyRoutes,
	sinks:     rubySinks,
	entries:   rubyEntries,
	funcDecl:  regexp.MustCompile(`^\s*(?:\w+\s+)?def\s+(?:\w+\.)?([A-Za-z_]\w*[?!=]?)|^\s*define_method\b\s*\(?\s*:(\w+)`),
	classDecl: reRubyClass,
	params: regexp.MustCompile(`\bparams(?:\[|\.(?:fetch|require|dig|delete|expect|permit)\()\s*[:"']+` + rubyKey +
		`|\breq(?:uest)?\.(?:headers|params|query|query_parameters|request_parameters|cookies|GET|POST)\[\s*[:"']+` + rubyKey +
		`|(?:^|[^\w.])cookies\[\s*[:"']+` + rubyKey + `|\benv\[\s*["']((?:HTTP_\w+|QUERY_STRING|PATH_INFO))["']`),
	bodies: regexp.MustCompile(`^\s*(?:JSON\.(?:parse|load)\(\s*)?(?:req(?:uest)?\.(?:body\.read|raw_post|query_parameters|request_parameters|params|query|GET|POST)` +
		`|params(?:\.(?:permit!|to_unsafe_h(?:ash)?|to_h|(?:require|permit)\([^()]*\)))*)\s*(?:,[^()]*)?\)?\s*$`),
	indented:  true,
	testFile:  regexp.MustCompile(`(?:_spec|_test|_steps)\.rb$|^(?:spec|test|rails)_helper\.rb$|^test_\w+\.rb$`),
	generated: regexp.MustCompile(`^schema\.rb$|_pb\.rb$`),
}

// The name of a parameter, a symbol or a string.
const rubyKey = `([A-Za-z_][\w\-]{0,63})`

var (
	reRubyClass = regexp.MustCompile(`^\s*(?:class|module)\s+(?:[A-Z]\w*::)*([A-Z]\w*)`)
	// The head of a method, whose name can be the one of a call that is looked for.
	reRubyDef     = regexp.MustCompile(`^\s*(?:\w+\s+)?def\s+[\w.]+[?!=]?\s*(?:\([^()]*\))?`)
	reRubyShell   = regexp.MustCompile("`[^`]*`" + `|%x(?:\([^)]*\)|\[[^\]]*\]|\{[^}]*\})`)
	reRubySafe    = regexp.MustCompile(`((?:"[^"]*"|'[^']*'|[\w.@]*(?:\([^()]*\)|\[[^\[\]]*\]|[\w.?!]+)*))\.html_safe(?:[^\w?]|$)`)
	reRubyLabel   = regexp.MustCompile(`^\s*(?:\w+:\s|:\w+\s*=>)`)
	reRubyURL     = regexp.MustCompile(`(?i)ur[il]|\bparams\b|link`)
	reRubyTarget  = regexp.MustCompile(`\bparams\b|\brequest\.refer|^\s*@?(?:(?:return|redirect|next|target|back|success|cancel|callback|dest|destination|original|previous)_(?:to|ur[il]|page|path)|ur[il]|target)\b`)
	reRubyHelper  = regexp.MustCompile(`^\s*\w+_(?:path|url)\b\s*\(|\bpermit\b|\bslice\b`)
	reRubyInput   = regexp.MustCompile(`\bparams\b|\brequest\.|\bcookies\b`)
	reRubyNoPath  = regexp.MustCompile(`\bFile\.basename\([^()]*\)|\b(?:File|Pathname|Dir|Rails)\.(?:join|expand_path|dirname|new|pwd|tmpdir|root)\b|\b__FILE__\b|\b__dir__\b|\.(?:join|to_s)\b`)
	reRubyNoShell = regexp.MustCompile(`[\w.@]+\.shellescape\b|\bShellwords\.\w*escape\([^()]*\)`)
	reRubyNoHTML  = regexp.MustCompile(`\b(?:I18n\.)?(?:t|translate)\b|\b(?:h|html_escape|sanitize|j|escape_javascript|strip_tags)\([^()]*\)|\bERB::Util\.\w+\([^()]*\)|[\w.@]+\.to_json\b`)
	reRubyNoData  = regexp.MustCompile(`\b(?:File|IO)\.(?:read|binread|open)\b|\bMarshal\.dump\b.*|\b(?:File|Pathname|Rails)\.(?:join|expand_path|dirname|root)\b|\b__FILE__\b|\b__dir__\b|\.(?:join|read|to_s|result)\b|\bERB\.new\b`)
)

// The symbol of a command between backquotes, which are ordinary in a text.
const rubyShell = "shell"

// called reports whether a word is a call of a method with arguments: no variable that
// is set, compared or handed on.
func called(args []argument) bool {
	if len(args) == 0 {
		return false
	}
	first := strings.TrimLeft(args[0].plain, " \t")
	return first != "" && (strings.IndexByte("\"'%@$:[*", first[0]) >= 0 || reWord.FindStringIndex(first) != nil && reWord.FindStringIndex(first)[0] == 0)
}

// rubyArg makes a check of the first argument.
func rubyArg(fixed *regexp.Regexp) func(args []argument) bool {
	return func(args []argument) bool { return called(args) && dynamic(args[0], fixed) }
}

func rubyCommand(args []argument) bool {
	// With a list no shell reads the arguments.
	return called(args) && dynamic(args[0], reRubyNoShell) && !strings.HasPrefix(strings.TrimSpace(args[0].plain), "[")
}

func rubyFromInput(args []argument) bool {
	return called(args) && reRubyInput.MatchString(args[0].plain) && !reRubyLabel.MatchString(args[0].code) && !reRubyHelper.MatchString(args[0].plain)
}

func rubyQuery(args []argument) bool {
	return called(args) && built(args) && strings.ContainsAny(args[0].plain, "\"'%") && !reRubyLabel.MatchString(args[0].code) || rubyFromInput(args)
}

// rubyExecute is for execute, which a browser and a command have, too.
func rubyExecute(args []argument) bool {
	return rubyQuery(args) && (containsAny(args[0].code, sqlVerbs) || rubyFromInput(args))
}

func rubyRemote(args []argument) bool { return called(args) && remote(args) }

func rubyData(args []argument) bool {
	return rubyArg(reRubyNoData)(args) && !slices.ContainsFunc(args, func(a argument) bool { return strings.Contains(a.plain, "permitted_classes") })
}

func rubyRedirect(args []argument) bool {
	return called(args) && remote(args) && reRubyTarget.MatchString(args[0].plain) && !reRubyLabel.MatchString(args[0].code) && !reRubyHelper.MatchString(args[0].plain) &&
		!slices.ContainsFunc(args, func(a argument) bool { return strings.Contains(a.plain, "only_path: true") })
}

var rubyCalls = rubyCallRules()

func rubyCallRules() []callRule {
	const (
		alone = `(?:^|[^\w.:@$])`     // no method of something else
		first = `(?:^|[^\w:])(?:::)?` // no class of a module
		open  = `(?:\s*\(|\s+)`
	)
	var rules []callRule
	add := func(kind, symbol, word, pattern string, bad func([]argument) bool) {
		rules = append(rules, callRule{kind, symbol, word, regexp.MustCompile(pattern), bad})
	}
	for _, name := range []string{"system", "exec", "spawn"} {
		add(SinkRCE, name, name, alone+`(?:Kernel\.|Process\.)?`+name+`\b`+open, rubyCommand)
	}
	add(SinkRCE, "Open3", "Open3.", `\bOpen3\.(?:capture2e?|capture3|popen3|popen2e?|pipeline\w*)`+open, rubyCommand)
	add(SinkRCE, "IO.popen", "IO.popen", `\bIO\.popen`+open, rubyCommand)
	add(SinkRCE, "Kernel.open", "Kernel.open", `\bKernel\.open`+open, rubyCommand)
	add(SinkRCE, "open", "open", alone+`open\b`+open, func(args []argument) bool {
		return len(args) > 0 && strings.HasPrefix(strings.TrimLeft(args[0].code, " \"'"), "|") && dynamic(args[0], nil)
	})
	add(SinkRCE, "eval", "eval", alone+`(?:Kernel\.|binding\.)?eval\b`+open, rubyArg(nil))
	add(SinkRCE, "class_eval", "_eval", `\b(?:instance|class|module)_eval\b`+open, rubyArg(nil))
	add(SinkRCE, "send", "send", `\.(?:public_)?(?:send|__send__)\s*\(`, rubyFromInput)
	add(SinkRCE, "constantize", "constantize", `\bparams\b.*\.(?:safe_)?constantize\b`, nil)
	add(SinkRCE, "const_get", "const_get", `\bconst_get`+open, rubyFromInput)

	for _, name := range []string{
		"where", "having", "order", "reorder", "group", "joins", "pluck", "exists?", "find_by_sql", "count_by_sql", "update_all", "delete_all", "select", "from",
		"exec_query", "select_all", "select_one", "select_rows", "select_value", "select_values",
	} {
		end := `\b`
		if strings.HasSuffix(name, "?") {
			end = ""
		}
		add(SinkSQLi, name, name, `(?:\.|^\s*)`+regexp.QuoteMeta(name)+end+open, rubyQuery)
	}

	add(SinkSQLi, "execute", "execute", `(?:\.|^\s*)execute`+open, rubyExecute)

	for _, class := range []string{"File", "IO"} {
		add(SinkPathTraversal, class, class+".", `\b`+class+`\.(?:read|open|new|readlines|binread|foreach|write|binwrite|delete|unlink)\b`+open, rubyArg(reRubyNoPath))
	}
	add(SinkPathTraversal, "send_file", "send_file", alone+`send_file\b`+open, rubyArg(reRubyNoPath))
	add(SinkPathTraversal, "render file", "render", alone+`render\b`+open+`\s*(?:file:|:file\s*=>)`, rubyArg(reRubyNoPath))

	for _, client := range []string{"Net::HTTP", "RestClient", "HTTParty", "Faraday", "Excon", "Typhoeus", "HTTPClient"} {
		add(SinkSSRF, client, client+".", first+client+`\.(?:get|get_response|get_print|get_content|post|post_form|put|patch|delete|head|request|start|new)\b`+open, rubyRemote)
	}
	add(SinkSSRF, "URI.open", "URI.open", `\bURI\.open\b`+open, rubyRemote)
	add(SinkSSRF, "open", "open", alone+`open\b`+open, func(args []argument) bool {
		return rubyRemote(args) && reRubyURL.MatchString(args[0].plain)
	})

	add(SinkDeserialization, "Marshal.load", "Marshal.", `\bMarshal\.(?:load|restore)\b`+open, rubyData)
	add(SinkDeserialization, "YAML.load", ".", `\b(?:YAML|Psych)\.(?:unsafe_)?load(?:_file|_stream|_documents)?\b`+open, rubyData)
	add(SinkDeserialization, "Oj.load", "Oj.", `\bOj\.load\b`+open, func(args []argument) bool {
		return rubyData(args) && slices.ContainsFunc(args, func(a argument) bool { return strings.Contains(a.plain, ":object") })
	})
	add(SinkDeserialization, "Oj.object_load", "Oj.object_load", `\bOj\.object_load\b`+open, rubyData)

	add(SinkXSS, "raw", "raw", alone+`raw\b`+open, rubyArg(reRubyNoHTML))
	add(SinkXSS, "<%==", "<%==", `<%==`, rubyArg(reRubyNoHTML))

	add(SinkSSTI, "ERB.new", "ERB.new", `\bERB\.new\b`+open, func(args []argument) bool {
		return rubyData(args) && !reRubyNoData.MatchString(args[0].plain)
	})
	add(SinkSSTI, "render inline", "render", alone+`render\b`+open+`\s*(?:inline:|:inline\s*=>)`, rubyArg(nil))
	for _, name := range []string{"erb", "haml", "slim"} {
		add(SinkSSTI, name, name, alone+name+`\b`+open, func(args []argument) bool { return called(args) && built(args) })
	}

	for _, name := range []string{"redirect_to", "redirect"} {
		add(SinkOpenRedirect, name, name, alone+name+`\b`+open, rubyRedirect)
	}
	return rules
}

func rubySinks(line string) []lineSink {
	if strings.Contains(line, "def ") {
		n := len(reRubyDef.FindString(line))
		line = strings.Repeat(" ", n) + line[n:]
	}
	found := findCalls("ruby", line, rubyCalls)
	if !containsAny(line, []string{"`", "%x", ".html_safe"}) && !containsAny(line, sqlVerbs) {
		return found
	}
	plain := Mask("ruby", line, true)
	for _, m := range reRubyShell.FindAllString(plain, maxCallsPerLine) {
		if dynamic(argument{plain: m}, reRubyNoShell) {
			found = append(found, lineSink{SinkRCE, rubyShell})
			break
		}
	}
	if strings.Contains(plain, ".html_safe") {
		for _, m := range reRubySafe.FindAllStringSubmatch(plain, maxCallsPerLine) {
			if dynamic(argument{plain: m[1]}, reRubyNoHTML) {
				found = append(found, lineSink{SinkXSS, "html_safe"})
				break
			}
		}
	}
	if !slices.ContainsFunc(found, func(s lineSink) bool { return s.kind == SinkSQLi }) && builtSQL(line, plain) {
		found = append(found, lineSink{SinkSQLi, "sql_format_or_concat"})
	}
	return found
}

// rubyFrame is what the blocks around a line say about the routes in it.
type rubyFrame struct {
	prefix     string
	module     string // of the controllers: admin/
	controller string
	member     string // the path of one object, in a block of resources
	collection string // and of all of them
	base       string // the prefix without the resources around, for shallow ones
	shallow    bool
	guard      string // an AuthHint, "" when the block says nothing
	off        bool   // a method, or a concern of Rails: no routes of this place
	grape      bool
	api        string // prefix and version of Grape, in front of all
	version    string
}

const (
	maxStatement = 10 // lines
	guardLines   = 3  // of a handler or a filter, where a check of the login is looked for
)

var (
	rubyRouteWords = []string{"get ", "get(", "post ", "post(", "put ", "patch ", "delete ", "map ", "run "}
	reRubyRouteIn  = regexp.MustCompile(`(?:^|/)config/routes(?:\.rb$|/)`)
	reRubyEnd      = regexp.MustCompile(`^\s*(?:end\b|\})`)
	reRubyOpens    = regexp.MustCompile(`(?:\bdo|\{)\s*(?:\|[^|]*\|)?\s*$`)
	reRubyKeyword  = regexp.MustCompile(`^\s*(?:(?:class|module|if|unless|case|begin|while|until|for)\b|(?:\w+\s+)?def\b)|=\s*(?:if|unless|case|begin)\b`)
	reRubyClosed   = regexp.MustCompile(`\bend\s*$|^\s*(?:\w+\s+)?def\s+[\w.?!]+\s*(?:\([^()]*\))?\s*=[^=]`)
	reRubyBlock    = regexp.MustCompile(`\{[^{}]*\}\s*$`)
	reRubyOptional = regexp.MustCompile(`\(\.:format\)|[()]`)
	reRubyInline   = regexp.MustCompile(`(?:\bdo|\{)\s+((?:get|post|put|patch|delete|match|resources?)\b[^{}]*?)\s*(?:\bend|\})$`)
	reRubyCall     = regexp.MustCompile(`^\s*(\w+)\s*\(?`)
	reRubyOption   = regexp.MustCompile(`^\s*(?:(\w+):(?:\s|$)|:(\w+)\s*=>)`)
	reRubyArrow    = regexp.MustCompile(`^\s*([^\s=]+)\s*=>\s*(.+)$`)
	reRubyText     = regexp.MustCompile(`^\s*(?::(\w+)|:?["']((?:[^"'#]|#[^{])*)["'])\s*$`)
	reRubyConst    = regexp.MustCompile(`^\s*((?:[A-Z]\w*::)*[A-Z]\w*)\s*$`)
	reRubyList     = regexp.MustCompile(`%[iIwW]|(\w+)`)
	reRubyAction   = regexp.MustCompile(`^\w+$`)
	reRubyVars     = regexp.MustCompile(`\|([^|]*)\|\s*$`)
	reRubyPathVar  = regexp.MustCompile(`[:*](\w+)`)
	reRubyLocked   = regexp.MustCompile(`(?i)admin|auth|logged|signed|warden|current_user`)
	reRubyGuard    = regexp.MustCompile(`\b(?:authenticate\w*|(?:require|ensure|verify|check)_(?:\w+_)?(?:login|logged_in|log_in|signed_in|signin|sign_in|auth|authentication|authorization|authenticated|authorized|user|admin|api_key|token|jwt)\b[!?]?` +
		`|login_required|protected!|authorize\w*|doorkeeper_authorize!|http_basic_authenticate_with)`)
)

// rubyGuard returns the first check of a login or a role in code.
func rubyGuard(code string) string {
	for _, name := range reRubyGuard.FindAllString(code, 5) {
		if !strings.Contains(name, "authenticity") { // of a form, against CSRF
			return name
		}
	}
	return ""
}

// rubyCall is a statement: a name with its arguments and options.
type rubyCall struct {
	name  string
	args  []string
	opts  map[string]string // to is also what stands behind the path, as in get "/a" => "b#c"
	plain string            // all of it
}

// rubyStatement reads the statement that starts on line i, and returns how many lines it
// takes.
func rubyStatement(code, plain []string, i int) (rubyCall, int) {
	c, p, n := code[i], plain[i], 1
	for n < maxStatement && i+n < len(plain) && len(c) < maxCodeLineBytes {
		if t := strings.TrimRight(p, " \t"); t == "" || strings.IndexByte(",([", t[len(t)-1]) < 0 {
			break
		}
		c, p, n = c+" "+code[i+n], p+" "+plain[i+n], n+1
	}
	m := reRubyCall.FindStringSubmatchIndex(p)
	if m == nil {
		return rubyCall{plain: plain[i]}, 1
	}
	call := rubyCall{name: p[m[2]:m[3]], opts: map[string]string{}, plain: p}
	for _, a := range callArgs(c, p, m[1]) {
		if o := reRubyOption.FindStringSubmatchIndex(a.code); o != nil {
			call.opts[firstGroup(reRubyOption.FindStringSubmatch(a.code))] = a.code[o[1]:]
		} else if o := reRubyArrow.FindStringSubmatch(a.code); o != nil {
			call.args, call.opts["to"] = append(call.args, o[1]), o[2]
		} else {
			call.args = append(call.args, a.code)
		}
	}
	return call, n
}

// rubyText returns the value of a string or a symbol.
func rubyText(code string) (string, bool) {
	m := reRubyText.FindStringSubmatch(code)
	return firstGroup(m), m != nil
}

func (c rubyCall) text(option string) (string, bool) {
	code, ok := c.opts[option]
	if !ok {
		return "", false
	}
	return rubyText(code)
}

// first returns the first argument, "" when it is no literal.
func (c rubyCall) first() string {
	if len(c.args) == 0 {
		return ""
	}
	s, _ := rubyText(c.args[0])
	return s
}

func rubyList(code string) []string {
	var words []string
	for _, m := range reRubyList.FindAllStringSubmatch(code, maxCallArgs) {
		if m[1] != "" {
			words = append(words, m[1])
		}
	}
	return words
}

type rubyRouter struct {
	file   string
	line   int
	rails  bool
	routes []SourceRoute
}

func (r *rubyRouter) add(f rubyFrame, method, routePath, handler string) *SourceRoute {
	if len(routePath) > maxRoutePath || len(r.routes) >= maxFileRoutes {
		return nil
	}
	routePath = reRubyOptional.ReplaceAllString(routePath, "")
	hint := f.guard
	if hint == "" {
		hint = classifyAuthHint(normalizeRoutePath(routePath), "")
	}
	route := SourceRoute{Method: normalizeHTTPMethod(method), Path: routePath, File: r.file, Line: r.line, Handler: handler, AuthHint: hint}
	for _, m := range reRubyPathVar.FindAllStringSubmatch(routePath, maxCallArgs) {
		route.Params = append(route.Params, m[1])
	}
	r.routes = append(r.routes, route)
	return &r.routes[len(r.routes)-1]
}

func rubyRoutes(relPath string, _, code []string) []SourceRoute {
	text := joinLines(code)
	rails := reRubyRouteIn.MatchString(relPath) || strings.Contains(text, "routes.draw")
	if ext := path.Ext(relPath); ext != ".rb" && ext != ".ru" || !rails && !containsAny(text, rubyRouteWords) {
		return nil
	}
	code, plain := strings.Split(text, "\n"), strings.Split(Mask("ruby", text, true), "\n")
	r := &rubyRouter{file: relPath, rails: rails}
	stack := []rubyFrame{{}}
	hidden := 0 // blocks that are too deep to follow
	for i := 0; i < len(plain); i++ {
		line := strings.TrimRight(plain[i], " \t\r")
		if line == "" {
			continue
		}
		if reRubyEnd.MatchString(line) {
			if hidden > 0 {
				hidden--
			} else if len(stack) > 1 {
				stack = stack[:len(stack)-1]
			}
			if !reRubyOpens.MatchString(line) {
				continue
			}
		}
		call, n := rubyStatement(code, plain, i)
		last := strings.TrimRight(call.plain, " \t\r")
		opens := reRubyOpens.MatchString(last) || reRubyKeyword.MatchString(last) && !reRubyClosed.MatchString(last)
		r.line = i + 1
		top := &stack[len(stack)-1]
		inner := *top
		if hidden == 0 && !top.off {
			if r.rails {
				inner = r.readRails(*top, call)
				if m := reRubyInline.FindStringSubmatchIndex(last); m != nil && !opens && n == 1 {
					call, _ = rubyStatement([]string{code[i][m[2]:m[3]]}, []string{last[m[2]:m[3]]}, 0)
					r.readRails(inner, call)
				}
			} else {
				body := last // with the first lines of its block
				for k := i + n; opens && k < min(i+n+guardLines, len(plain)) && !reRubyEnd.MatchString(plain[k]); k++ {
					body += "\n" + plain[k]
				}
				inner = r.readBlock(top, call, opens, body)
			}
		}
		if len(inner.prefix) > maxRoutePath || len(inner.module) > maxRoutePath {
			inner.off = true
		}
		i += n - 1
		if !opens {
			continue
		}
		if hidden > 0 || len(stack) == maxBlockDepth {
			hidden++
		} else {
			stack = append(stack, inner)
		}
	}
	return r.routes
}

type railsAction struct {
	action, method, path string
	member               bool
}

// The seven routes of a resource of Rails.
var railsActions = []railsAction{
	{"index", "GET", "", false}, {"create", "POST", "", false}, {"new", "GET", "/new", false},
	{"show", "GET", "", true}, {"edit", "GET", "/edit", true}, {"update", "PATCH", "", true}, {"destroy", "DELETE", "", true},
}

func singular(s string) string {
	switch {
	case strings.HasSuffix(s, "ies"):
		return s[:len(s)-3] + "y"
	case strings.HasSuffix(s, "sses"), strings.HasSuffix(s, "xes"), strings.HasSuffix(s, "ches"), strings.HasSuffix(s, "shes"), strings.HasSuffix(s, "uses"):
		return s[:len(s)-2]
	case strings.HasSuffix(s, "ss"):
		return s
	}
	return strings.TrimSuffix(s, "s")
}

func plural(s string) string {
	switch {
	case strings.HasSuffix(s, "s"):
		return s
	case strings.HasSuffix(s, "y") && !strings.HasSuffix(s, "ey") && !strings.HasSuffix(s, "ay"):
		return s[:len(s)-1] + "ies"
	}
	return s + "s"
}

// readRails reads a statement of config/routes.rb. It returns what is known inside of its
// block.
func (r *rubyRouter) readRails(f rubyFrame, c rubyCall) rubyFrame {
	inner := f
	if module, ok := c.text("module"); ok {
		inner.module += module + "/"
	}
	place := func(name string) string { // where it is: its name unless there is a path for it
		if p, ok := c.text("path"); ok {
			return joinRoute(f.prefix, p)
		}
		return joinRoute(f.prefix, name)
	}
	switch c.name {
	case "namespace":
		if _, ok := c.opts["module"]; !ok {
			inner.module += c.first() + "/"
		}
		inner.prefix = place(c.first())
		inner.base, inner.controller, inner.member, inner.collection = inner.prefix, "", "", ""
	case "scope":
		inner.prefix = place(c.first())
		inner.base = inner.prefix
		if name, ok := c.text("controller"); ok {
			inner.controller = name
		}
		if reRubyLocked.MatchString(c.opts["constraints"]) {
			inner.guard = AuthHintProtected
		}
	case "controller":
		inner.controller = c.first()
	case "shallow":
		inner.shallow = true
	case "authenticate", "authenticated":
		inner.guard = AuthHintProtected
	case "constraints":
		if reRubyLocked.MatchString(c.plain) {
			inner.guard = AuthHintProtected
		}
	case "concern":
		inner.off = true
	case "member":
		inner.prefix = f.member
	case "collection":
		inner.prefix = f.collection
	case "resources", "resource":
		only, limited := c.opts["only"]
		these, except := rubyList(only), rubyList(c.opts["except"])
		actions := slices.DeleteFunc(slices.Clone(railsActions), func(a railsAction) bool {
			return limited && !slices.Contains(these, a.action) || slices.Contains(except, a.action)
		})
		for _, a := range c.args {
			if name, ok := rubyText(a); ok && name != "" {
				inner = r.resource(f, inner.module, c, actions, name, place(name))
			}
		}
	case "get", "post", "put", "patch", "delete", "match", "options":
		methods := []string{c.name}
		if c.name == "match" {
			if methods = rubyList(c.opts["via"]); len(methods) == 0 {
				methods = []string{"ANY"}
			}
		}
		at := f.prefix
		switch on, _ := c.text("on"); on {
		case "member":
			at = f.member
		case "collection":
			at = f.collection
		}
		for _, a := range c.args {
			name, ok := rubyText(a)
			if !ok {
				continue
			}
			for _, method := range methods {
				r.add(f, method, joinRoute(at, name), railsHandler(f, inner.module, c, name))
			}
		}
	case "root":
		if len(c.args) > 0 {
			c.opts["to"] = c.args[0]
		}
		r.add(f, "GET", cmp.Or(strings.TrimSuffix(f.prefix, "/"), "/"), railsHandler(f, inner.module, c, ""))
	case "mount":
		to, at := c.opts["to"], ""
		if to != "" && len(c.args) > 0 { // mount App => "/path"
			at, _ = rubyText(to)
			to = c.args[0]
		} else if len(c.args) > 0 {
			at, _ = c.text("at")
			to = c.args[0]
		}
		if at != "" {
			name := "inline"
			if m := reRubyConst.FindStringSubmatch(to); m != nil {
				name = m[1]
			}
			r.add(f, "ANY", joinRoute(f.prefix, at), name)
		}
	case "devise_for":
		if name := c.first(); name != "" {
			// The controllers are those of the library when none of its own is named.
			own := reQuotedPair.FindAllStringSubmatch(c.opts["controllers"], maxCallArgs)
			for _, d := range [][3]string{{"POST", "/sign_in", "sessions"}, {"POST", "/password", "passwords"}, {"POST", "", "registrations"}} {
				controller := "devise/" + d[2]
				for _, o := range own {
					if o[1] == d[2] {
						controller = o[2]
					}
				}
				route := r.add(f, d[0], place(name)+d[1], controller+"@create")
				if route != nil && f.guard == "" {
					route.AuthHint = AuthHintPublic
				}
			}
		}
	}
	return inner
}

// sessions: "users/sessions"
var reQuotedPair = regexp.MustCompile(`(\w+)(?::|\s*=>)\s*["']([\w/]+)["']`)

// resource adds the routes of resources :name or resource :name, and returns what is
// known in its block.
func (r *rubyRouter) resource(f rubyFrame, module string, c rubyCall, actions []railsAction, name, at string) rubyFrame {
	inner := f
	many := c.name == "resources"
	word := path.Base(name)
	inner.controller = name
	if !many {
		inner.controller = plural(name)
	}
	if s, ok := c.text("controller"); ok {
		inner.controller = s
	}
	inner.module = module
	inner.shallow = f.shallow || strings.TrimSpace(c.opts["shallow"]) == "true"
	inner.collection, inner.member, inner.prefix = at, at, at
	if many {
		id := "id"
		if s, ok := c.text("param"); ok && reRubyAction.MatchString(s) {
			id = s
		}
		one := at
		if inner.shallow {
			one = joinRoute(f.base, path.Base(at))
		}
		inner.member, inner.prefix = one+"/:"+id, one+"/:"+singular(word)+"_"+id
	}
	for _, a := range actions {
		if !many && a.action == "index" {
			continue
		}
		routePath := inner.collection
		if a.member {
			routePath = inner.member
		}
		r.add(f, a.method, routePath+a.path, module+inner.controller+"@"+a.action)
	}
	return inner
}

// railsHandler names the controller and the action of a route: admin/posts@show.
func railsHandler(f rubyFrame, module string, c rubyCall, name string) string {
	if code, ok := c.opts["to"]; ok {
		to, ok := rubyText(code)
		if !ok {
			if m := reRubyConst.FindStringSubmatch(code); m != nil {
				return m[1]
			}
			return "inline" // a redirect, or a function
		}
		controller, action, ok := strings.Cut(to, "#")
		if !ok {
			if strings.Contains(to, ".") { // of Hanami
				return to
			}
			controller, action = "", to
		}
		if controller == "" {
			controller = f.controller
		}
		if controller == "" || !reRubyAction.MatchString(action) {
			return ""
		}
		return module + controller + "@" + action
	}
	controller, action := f.controller, path.Base(name)
	if s, ok := c.text("controller"); ok {
		controller = s
	} else if dir := strings.Trim(path.Dir(name), "/"); controller == "" && reRubyAction.MatchString(dir) {
		controller = dir // get "posts/list"
	}
	if s, ok := c.text("action"); ok {
		action = s
	}
	if controller == "" || !reRubyAction.MatchString(action) {
		return ""
	}
	return module + controller + "@" + action
}

// readBlock reads a statement of Sinatra, Grape or Rack, where the handler is a block
// behind the route. body is the statement with the first lines of its block.
func (r *rubyRouter) readBlock(f *rubyFrame, c rubyCall, opens bool, body string) rubyFrame {
	inner := *f
	block := opens || reRubyBlock.MatchString(c.plain)
	name := c.first()
	switch c.name {
	case "class":
		return rubyFrame{grape: strings.Contains(c.plain, "Grape::API")}
	case "def":
		inner.off = true
	case "namespace", "map":
		if block && name != "" {
			inner.prefix = joinRoute(f.prefix, name)
		}
	case "resource", "resources", "group", "segment":
		if f.grape && name != "" {
			inner.prefix = joinRoute(f.prefix, name)
		}
	case "route_param":
		if f.grape && name != "" {
			inner.prefix = joinRoute(f.prefix, ":"+name)
		}
	case "prefix":
		if f.grape && !opens {
			f.api = name
		}
	case "version":
		if using, _ := c.text("using"); f.grape && (using == "" || using == "path") {
			inner.version = name
			if !opens {
				f.version = name
			}
		}
	case "before":
		// With a path it is for some routes only.
		if block && name == "" && rubyGuard(body) != "" {
			f.guard = AuthHintProtected
		}
	case "use":
		if strings.Contains(c.plain, "Rack::Auth::") {
			f.guard = AuthHintProtected
		}
	case "run":
		if app := reRubyRun.FindStringSubmatch(c.plain); app != nil && f.prefix != "" {
			r.add(*f, "ANY", f.prefix, app[1])
		}
	case "get", "post", "put", "patch", "delete", "options":
		if !block || !f.grape && !strings.HasPrefix(name, "/") || name == "" && len(c.args) > 0 && !strings.HasPrefix(strings.TrimSpace(c.args[0]), "{") {
			break
		}
		full := f.prefix
		if name != "" {
			full = joinRoute(full, name)
		}
		if f.grape {
			full = joinRoute(joinRoute(f.api, f.version), strings.TrimPrefix(full, "/"))
		}
		g := *f
		if g.guard == "" && (rubyGuard(body) != "" || c.opts["auth"] != "") {
			g.guard = AuthHintProtected
		}
		if route := r.add(g, c.name, full, "inline"); route != nil && !f.grape {
			vars := reRubyVars.FindStringSubmatch(strings.TrimRight(c.plain, " \t\r"))
			for i, v := range rubyList(firstGroup(vars)) { // |name| takes the parameters of the path in their order
				if i < len(route.Params) {
					if route.seen.args == nil {
						route.seen.args = map[string]input{}
					}
					route.seen.args[v] = input{name: route.Params[i]}
				}
			}
		}
		inner.off = true
	}
	return inner
}

// A controller of Rails, by the name that a route has for it: admin/posts.
type railsController struct {
	parents []string // names of classes and of modules that it includes
	filters []railsFilter
}

type railsFilter struct {
	name         string
	skip         bool
	only, except []string
}

// railsGuards are the controllers of a tree. Their checks of the login stand in other
// files than the routes.
type railsGuards map[string]*railsController

const (
	maxRailsFilters = 100 // of one controller
	maxRailsParents = 10
)

var (
	reRailsFile   = regexp.MustCompile(`(?:^|/)controllers/((?:[\w/]+)_controller|concerns/[\w/]+)\.rb$`)
	reRailsParent = regexp.MustCompile(`^\s*class\s+[\w:]+\s*<\s*((?:\w+::)*\w+)`)
	reRailsFilter = regexp.MustCompile(`^\s*(?:(?:prepend_|append_)?before_(?:action|filter)|skip_before_(?:action|filter)|allow_unauthenticated_access|http_basic_authenticate_with|include)\b`)
	reCamelWord   = regexp.MustCompile(`([a-z0-9])([A-Z])|([A-Z])([A-Z][a-z])`)
)

// railsControllerOf returns the name that routes have for the controller in a file.
func railsControllerOf(file string) string {
	m := reRailsFile.FindStringSubmatch(file)
	if m == nil {
		return ""
	}
	return strings.TrimSuffix(m[1], "_controller")
}

// read notes the controller that a file holds.
func (g railsGuards) read(relPath, content string) {
	name := railsControllerOf(relPath)
	if name == "" {
		return
	}
	content = strings.ReplaceAll(content, "\r", "")
	code := cutLines(strings.Split(Mask("ruby", content, false), "\n"))
	plain := cutLines(strings.Split(Mask("ruby", content, true), "\n"))
	c := &railsController{}
	for i := 0; i < len(plain) && len(c.filters) < maxRailsFilters && len(c.parents) < maxRailsParents; i++ {
		if m := reRailsParent.FindStringSubmatch(plain[i]); m != nil {
			c.parents = append(c.parents, railsName(m[1]))
		}
		if !reRailsFilter.MatchString(plain[i]) {
			continue
		}
		call, n := rubyStatement(code, plain, i)
		i += n - 1
		if call.name == "include" {
			for _, a := range call.args {
				if m := reRubyConst.FindStringSubmatch(a); m != nil {
					c.parents = append(c.parents, "concerns/"+railsName(m[1]))
				}
			}
			continue
		}
		f := railsFilter{skip: strings.HasPrefix(call.name, "skip_") || call.name == "allow_unauthenticated_access"}
		f.only, f.except = rubyList(call.opts["only"]), rubyList(call.opts["except"])
		names := call.args
		if strings.HasSuffix(call.name, "with") || strings.HasSuffix(call.name, "access") {
			names = []string{call.name}
		}
		for _, a := range names {
			if f.name = rubyGuard(a); f.name != "" || call.name == "allow_unauthenticated_access" {
				c.filters = append(c.filters, f)
			}
		}
	}
	if _, twice := g[name]; twice { // two applications: the routes can mean either
		c = &railsController{}
	}
	g[name] = c
}

// railsName turns Admin::BlogPostsController into admin/blog_posts.
func railsName(class string) string {
	s := reCamelWord.ReplaceAllString(strings.ReplaceAll(class, "::", "/"), "${1}${3}_${2}${4}")
	return strings.TrimSuffix(strings.ToLower(s), "_controller")
}

// hint tells whether an action runs behind a check. The filters of the parents come first.
func (g railsGuards) hint(controller, action string) string {
	var chain []*railsController
	seen := map[*railsController]bool{}
	var visit func(name, from string, depth int)
	visit = func(name, from string, depth int) {
		c := g[path.Join(path.Dir(from), name)] // in the module of the child, or at the top
		if c == nil {
			c = g[name]
		}
		if c == nil || seen[c] || depth > maxRailsParents {
			return
		}
		seen[c] = true
		for _, p := range c.parents {
			visit(p, name, depth+1)
		}
		chain = append(chain, c)
	}
	visit(controller, "", 0)
	active, skipped := map[string]bool{}, false
	for _, c := range chain {
		for _, f := range c.filters {
			if len(f.only) > 0 && !slices.Contains(f.only, action) || slices.Contains(f.except, action) {
				continue
			}
			switch {
			case !f.skip:
				active[f.name] = true
			case f.name == "": // of any name
				skipped = skipped || len(active) > 0
				clear(active)
			case active[f.name]:
				skipped = true
				delete(active, f.name)
			}
		}
	}
	switch {
	case len(active) > 0:
		return AuthHintProtected
	case skipped:
		return AuthHintPublic
	}
	return AuthHintUnknown
}

// guard sets the AuthHint of the routes to these controllers, where the routes do not
// tell it themselves.
func (g railsGuards) guard(routes []SourceRoute) {
	for i := range routes {
		r := &routes[i]
		controller, action, ok := strings.Cut(r.Handler, "@")
		if !ok || path.Ext(r.File) != ".rb" || r.AuthHint == AuthHintProtected {
			continue
		}
		if hint := g.hint(controller, action); hint != AuthHintUnknown {
			r.AuthHint = hint
			r.RiskHints = dedupeSortedStrings(append(r.RiskHints, deriveRouteRiskHints(*r, nil)...), true)
		}
	}
}

// railsClass is the class of admin/blog_posts: Admin::BlogPostsController.
func railsClass(controller string) string {
	var b strings.Builder
	up := true
	for _, c := range controller + "_controller" {
		switch {
		case c == '_':
			up = true
		case c == '/':
			b.WriteString("::")
			up = true
		case up:
			b.WriteString(strings.ToUpper(string(c)))
			up = false
		default:
			b.WriteRune(c)
		}
	}
	return b.String()
}

var (
	rubyEntryWords = []string{"__FILE__", "$PROGRAM_NAME", "run ", "perform", "task", "handler", "call(", "received", "receive", "subscribed"}
	reRubyProgram  = regexp.MustCompile(`^\s*if\s+(?:__FILE__\s*==\s*(?:\$0|\$PROGRAM_NAME)|(?:\$0|\$PROGRAM_NAME)\s*==\s*__FILE__)`)
	reRubyRun      = regexp.MustCompile(`^\s*run\s*\(?\s*((?:\w+::)*[A-Z]\w*)`)
	reRubyTask     = regexp.MustCompile(`^(\s*)(task|namespace)\b\s*\(?\s*(?:[:"']+([\w:\-]+)|(\w+):)`)
	reRubyParent   = regexp.MustCompile(`^\s*class\s+[\w:]+\s*<\s*([\w:]+)`)
	reRubyJob      = regexp.MustCompile(`^\s*include\s+Sidekiq::(?:Worker|Job)\b`)
	reRubyJobClass = regexp.MustCompile(`(?:Job|Worker|ActiveJob::Base)$`)
	reRubyEntry    = regexp.MustCompile(`^\s*def\s+(?:self\.)?(?:(perform)|(received?|subscribed)|(call)\s*\(\s*_?env\s*\)|(\w+)\s*\(\s*event:\s*,\s*context:)`)
)

func rubyEntries(relPath string, code []string) []Entrypoint {
	text := joinLines(code)
	if path.Ext(relPath) == ".erb" || !containsAny(text, rubyEntryWords) {
		return nil
	}
	code, plain := strings.Split(text, "\n"), strings.Split(Mask("ruby", text, true), "\n")
	var entries []Entrypoint
	class, job, channel := "", false, false
	type namespace struct {
		at   int
		name string
	}
	var spaces []namespace // of Rake, with their indentation
	for i, line := range plain {
		add := func(kind, name string) {
			entries = append(entries, Entrypoint{Kind: kind, Name: name, File: relPath, Line: i + 1})
		}
		if m := reRubyClass.FindStringSubmatch(line); m != nil {
			parent := firstGroup(reRubyParent.FindStringSubmatch(line))
			class, job, channel = m[1]+".", reRubyJobClass.MatchString(parent), strings.HasSuffix(parent, "Channel") || strings.HasSuffix(parent, "Channel::Base")
			continue
		}
		job = job || reRubyJob.MatchString(line)
		if reRubyProgram.MatchString(line) {
			add(EntryMain, "main")
		}
		if m := reRubyRun.FindStringSubmatch(line); m != nil && path.Ext(relPath) == ".ru" {
			add(EntryNetwork, m[1])
		}
		if m := reRubyTask.FindStringSubmatch(code[i]); m != nil && path.Ext(relPath) == ".rake" {
			for len(spaces) > 0 && spaces[len(spaces)-1].at >= len(m[1]) {
				spaces = spaces[:len(spaces)-1]
			}
			name := firstGroup(m[2:])
			if len(spaces) > 0 {
				name = spaces[len(spaces)-1].name + ":" + name
			}
			if len(name) > maxRoutePath {
				continue
			}
			if m[2] == "task" {
				add(EntryJob, name)
			} else if len(spaces) < maxBlockDepth {
				spaces = append(spaces, namespace{len(m[1]), name})
			}
		}
		if m := reRubyEntry.FindStringSubmatch(line); m != nil {
			switch {
			case m[1] != "" && job:
				add(EntryJob, class+m[1])
			case m[2] != "" && channel:
				add(EntryNetwork, class+m[2])
			case m[3] != "":
				add(EntryNetwork, class+m[3])
			case m[4] != "":
				add(EntryServerless, class+m[4])
			}
		}
	}
	return entries
}
