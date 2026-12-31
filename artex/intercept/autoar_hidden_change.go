package intercept

import (
	"encoding/json"
	"path"
	"regexp"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// The check for writes reads the method and the address in the text of a call. It finds
// neither in `python3 race.py`, in a script that sends what a variable says, or in a click
// on the page that the browser shows. Such a call counts as a change of every host that its
// intent has reserved, so that none of them passes on while it runs. It is refused for
// nothing else: a call that only cannot be read runs as in ARTEX.
//
// What is not known to change nothing may change something. A mistake on that side keeps a
// host two minutes longer, one on the other side lets two checks change it at once.

// hidesChange reports whether a call may change a host that its text does not name.
func hidesChange(toolName string, input json.RawMessage, rendered, method string, action statefulAction) bool {
	if method != "" {
		return false // the tool names its method and its address
	}
	if inner, innerInput, ok := UnwrapExtraTool(toolName, input); ok {
		toolName, input = inner, innerInput
	}
	if rendered == "" && noTargetTools[toolName] {
		return false
	}
	if action.mutating && len(action.mutationHosts) == 0 {
		return true
	}
	switch {
	case rendered != "" && len(input) == 0: // a command tool
		return commandHidesChange(rendered, 0)
	case rendered != "": // a script tool, with its parameters
		return pythonHidesChange(rendered)
	case strings.HasPrefix(toolName, browserTools):
		return !quietInBrowser[strings.TrimPrefix(toolName, browserTools)]
	case toolName == "py_exec":
		return pythonHidesChange(declaredFields(input).Code)
	}
	cmd, ok := extractShellCommandText(toolName, input, "")
	if !ok || toolName == "shell_open" && isShellWrapper(path.Base(strings.TrimSpace(cmd))) {
		return false // every other tool says what it sends, and a shell does nothing before it is told to
	}
	return commandHidesChange(cmd, 0)
}

// quietInBrowser are the browser tools that only look, or open an address as a GET does.
var quietInBrowser = strSet(strings.Fields(`snapshot take_screenshot console_messages network_request network_requests navigate navigate_back
	wait_for tabs find hover resize close install pdf_save start_tracing stop_tracing start_video stop_video generate_locator get_config
	verify_element_visible verify_text_visible verify_list_visible verify_value`)...)

// quietProgs work on files and text, or only look a host up.
var quietProgs = strSet(strings.Fields(`: [ alias apktool aapt aapt2 apt apt-get ar arch base32 base64 basename bc binwalk break brotli builtin bunzip2 bzip2
	cat cd checksec chmod chown cksum clear cmp column comm continue cp cut date dd df diff dirname disown dos2unix dpkg du echo egrep env
	exec exiftool exit expand expr false fgrep file fmt fold free getent getopts git grep groups gunzip gzip hash hashid head hexdump history
	hostname iconv id identify jadx jobs join jq kill killall less let ln locale ls lsof md5sum mkdir mkfifo mktemp more mv nl nm nproc
	numfmt objdump od paste pdftotext pgrep pidof ping pip pip3 pkill popd printenv printf ps pushd pwd read readelf readlink realpath
	return rev rg rm rmdir sed seq set sha1sum sha256sum sha512sum shasum shift shopt shuf sleep sort split stat strings sync tac tail tar
	tee test top touch tr trap tree true truncate tty type ulimit umask uname uniq unlink unset unzip uptime wait wc which who whoami
	xargs xmllint xxd xz yes yq zcat zgrep zip zipinfo zstd
	amass anew assetfinder cdncheck dig dnsx findomain gau gauplus gf host masscan naabu nmap nslookup qsreplace searchsploit sslscan
	subfinder testssl testssl.sh tlsx traceroute unfurl uro wafw00f waybackurls waymore whatweb whois`)...)

// readableClients send what their arguments say, unless one of these options is there.
var readableClients = map[string][]string{
	"curl": nil, "curlie": nil, "wget": nil, "wget2": nil, "http": nil, "https": nil, "xh": nil, "httpie": nil, "lwp-request": nil,
	"sqlmap": {"-r", "-l", "-c"}, "ffuf": {"-request", "-config"}, "wfuzz": {"--recipe"}, "httpx": {"-x", "-body", "-rr", "-request"},
	"gobuster": {"-m", "--method"}, "feroxbuster": {"-m", "--methods", "--data"}, "dirsearch": {"-m", "--http-method", "-d", "--data", "--raw"},
	"katana": {"-aff", "-automatic-form-fill"},
}

var (
	curlConfigRe = regexp.MustCompile(`^(?:-[0-46BGIJLMNORSVZafgijklnpqsv#]*K|--config)`)
	methodFlagRe = regexp.MustCompile(`^(?:-[0-46BGIJLMNORSVZafgijklnpqsv#]*X|--request|--method)=?$`)
	awkRunsRe    = regexp.MustCompile(`\bsystem\s*\(|\|\s*(?:"|getline)|"\s*\|`)
)

// commandHidesChange reports whether a command line runs something that may change a host
// and does not say so.
func commandHidesChange(cmd string, depth int) bool {
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(cmd), "")
	if err != nil || depth > 3 || strings.Contains(cmd, "/dev/tcp/") || strings.Contains(cmd, "/dev/udp/") {
		return true
	}
	c := shellReader{depth: depth, declared: map[string]bool{}, options: map[string]bool{}}
	syntax.Walk(f, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.FuncDecl:
			if n.Name != nil {
				c.declared[n.Name.Value] = true // what is in it is read like the rest
			}
		case *syntax.Assign:
			if n.Name != nil && textMatchesMutatingHTTP("curl "+assignedText(n)) {
				c.options[n.Name.Value] = true
			}
		}
		return true
	})
	hides := false
	syntax.Walk(f, func(node syntax.Node) bool {
		if stmt, ok := node.(*syntax.Stmt); ok && !hides {
			if call, ok := stmt.Cmd.(*syntax.CallExpr); ok && len(call.Args) > 0 {
				words := make([]callWord, len(call.Args))
				for i, w := range call.Args {
					words[i] = callWordOf(w)
					words[i].word = w
				}
				hides = c.hides(words, stmt.Redirs)
			}
		}
		return !hides
	})
	return hides
}

func assignedText(a *syntax.Assign) string {
	var parts []string
	if a.Value != nil {
		parts = append(parts, renderWordUnquotedShallow(a.Value))
	}
	if a.Array != nil {
		for _, e := range a.Array.Elems {
			parts = append(parts, renderWordUnquotedShallow(e.Value))
		}
	}
	return strings.Join(parts, " ")
}

// shellReader reads the programs of one command line.
type shellReader struct {
	depth    int
	declared map[string]bool // functions
	options  map[string]bool // variables that hold a method or a body for curl
}

// hides looks at every command that the words may run: behind an option of sudo and the
// like that ARTEX does not know there is more than one.
func (c shellReader) hides(words []callWord, redirs []*syntax.Redirect) bool {
	readings, incomplete := unwrapReadings(words)
	return incomplete || slices.ContainsFunc(readings, func(r wrappedCommand) bool {
		return c.programHides(strings.ToLower(r.prog), r.rest, words, redirs)
	})
}

func (c shellReader) programHides(prog string, rest, words []callWord, redirs []*syntax.Redirect) bool {
	switch {
	case c.declared[prog], quietProgs[prog]:
		return false
	case prog == "" || isCommandWrapperName(prog): // in a variable, or only sudo and the like
		return slices.ContainsFunc(words, func(w callWord) bool { return !w.Literal })
	case prog == "eval":
		payload, ok := extractEvalPayload(prog, rest)
		return !ok || commandHidesChange(payload, c.depth+1)
	case isShellWrapper(prog):
		code, ok := inlineCode(prog, rest, redirs)
		return !ok || commandHidesChange(code, c.depth+1)
	case isScriptInterpreter(prog):
		code, ok := inlineCode(prog, rest, redirs)
		switch {
		case !ok:
			return !runsNothing(rest)
		case strings.HasPrefix(prog, "python"):
			return pythonHidesChange(code)
		}
		for _, w := range rest { // -r and -M load what the code uses
			code += "\n" + strings.TrimPrefix(strings.TrimPrefix(callWordText(w), "-M"), "-r")
		}
		return scriptReachesOutRe.MatchString(quietRequireRe.ReplaceAllString(code, ""))
	case prog == "source" || prog == ".":
		file := ""
		if len(rest) > 0 {
			file = path.Base(rest[0].Value)
		}
		return file != "activate" && !strings.HasSuffix(file, ".env")
	case prog == "find":
		return c.depth > 3 || slices.ContainsFunc(findExecChildren(rest), func(child execChild) bool {
			return shellReader{c.depth + 1, c.declared, c.options}.hides(child.words, nil)
		})
	case prog == "parallel":
		children := parallelChildren(rest)
		return c.depth > 3 || len(children) == 0 || slices.ContainsFunc(children, func(child execChild) bool {
			return shellReader{c.depth + 1, c.declared, c.options}.hides(child.words, nil)
		})
	case prog == "awk" || prog == "gawk" || prog == "mawk":
		return slices.ContainsFunc(rest, func(w callWord) bool { return awkRunsRe.MatchString(callWordText(w)) })
	case prog == "openssl":
		return len(rest) == 0 || rest[0].Value == "" || rest[0].Value == "s_client"
	}
	hiding, ok := readableClients[prog]
	return !ok || c.clientHides(prog, rest, hiding)
}

// clientHides reports whether the method or the body of an HTTP client stands in a file or
// in a variable.
func (c shellReader) clientHides(prog string, rest []callWord, hiding []string) bool {
	for i, w := range rest {
		switch {
		case w.word != nil && slices.ContainsFunc(collectParamRefs(w.word), func(name string) bool { return c.options[name] }):
			return true
		case !w.Literal:
			if text := callWordText(w); strings.HasPrefix(text, "-X") || strings.HasPrefix(text, "--request=") || strings.HasPrefix(text, "--method=") {
				return true
			}
		case methodFlagRe.MatchString(w.Value) && i+1 < len(rest) && !rest[i+1].Literal,
			strings.HasPrefix(prog, "curl") && curlConfigRe.MatchString(w.Value):
			return true
		default:
			name, _, _ := strings.Cut(w.Value, "=")
			if slices.Contains(hiding, name) {
				return true
			}
		}
	}
	return false
}

func callWordText(w callWord) string {
	if !w.Literal && w.word != nil {
		return renderWordUnquotedShallow(w.word)
	}
	return w.Value
}

// inlineCode is the code that a command line gives to a shell or an interpreter, as an
// argument or as a here-document. ok is false when it runs a file or what a pipe says.
func inlineCode(prog string, rest []callWord, redirs []*syntax.Redirect) (code string, ok bool) {
	given := func(code string) (string, bool) { // "$CODE" alone says nothing
		return code, code != "" && !strings.HasPrefix(strings.TrimSpace(code), "$")
	}
	flag, known := interpreterPayloadFlag(prog)
	for i, w := range rest {
		v := w.Value
		switch {
		case known && (v == "-"+string(flag) || shortBundleCarriesPayload(v, flag) || flag == 'e' && (v == "--eval" || v == "-p" && strings.HasPrefix(prog, "node"))):
			if i+1 < len(rest) {
				return given(callWordText(rest[i+1]))
			}
			return "", false
		case known && flag == 'e' && strings.HasPrefix(v, "--eval="):
			return given(v[len("--eval="):])
		case known && strings.HasPrefix(v, "-"+string(flag)) && len(v) > 2:
			return given(v[2:])
		case v == "-" || v == "-s" && isShellWrapper(prog):
			return hereDocument(redirs)
		case !strings.HasPrefix(v, "-"):
			return "", false
		}
	}
	return hereDocument(redirs)
}

func hereDocument(redirs []*syntax.Redirect) (string, bool) {
	for _, r := range redirs {
		if r.Hdoc != nil {
			return renderWordShallow(r.Hdoc), true
		}
	}
	return "", false
}

// runsNothing reports whether an interpreter is only asked for its version, or runs a module
// of Python that sends nothing.
func runsNothing(rest []callWord) bool {
	if len(rest) == 0 {
		return false
	}
	switch rest[0].Value {
	case "--version", "-V", "-v", "--help", "-h":
		return len(rest) == 1
	case "-m":
		return len(rest) > 1 && slices.Contains([]string{"json.tool", "base64", "venv", "pip", "zipfile", "tarfile", "gzip", "py_compile", "site"}, rest[1].Value)
	}
	return false
}

// scriptReachesOutRe finds what JavaScript, Perl, Ruby or PHP needs to send a request or to
// run a command. What it finds may be a GET all the same.
var (
	scriptReachesOutRe = regexp.MustCompile("(?i)\\b(?:fetch|https?|net|tls|dgram|undici|axios|got|request|require|xmlhttprequest|websocket|sockets?|fsockopen|exec\\w*|" +
		"spawn\\w*|system|passthru|popen|proc_open|eval|import|load|include\\w*|lwp|curl\\w*|open|open-uri|file_get_contents|stream\\w*|post|put|patch|delete)\\b|`|%x")
	quietRequireRe = regexp.MustCompile(`\brequire\b\(?\s*["'](?:node:)?(?:fs|path|crypto|util|zlib|url|querystring|os|json|base64|digest|openssl|time|date|set)["']`)
)

// Python is read more closely than the others: most of what the agents write is Python, and
// most of that only reads. It hides a change when it uses a module, a function or a method
// that is not known to change nothing. py_exec keeps what an earlier call declared, so a
// name that this code does not declare counts as such a one.
var (
	pyTextRe    = regexp.MustCompile(`(?:\b([rbuRBU]{1,2}|[fF][rR]?|[rR][fF]))?("""(?s:\\.|[^\\])*?"""|'''(?s:\\.|[^\\])*?'''|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')`)
	pyInBraceRe = regexp.MustCompile(`\{([^{}]*)\}`)
	pyCommentRe = regexp.MustCompile(`#[^\n]*`)
	pyImportRe  = regexp.MustCompile(`(?m)(?:^|[;:])[ \t]*(?:from[ \t]+([.\w]+)[ \t]+import[ \t]*(\([^)]*\)|[^\n;]*)|import[ \t]+([^\n;]+))`)
	pyCallRe    = regexp.MustCompile(`\b([A-Za-z_]\w*)((?:\s*\.\s*[A-Za-z_]\w*)*)\s*\(`)
	pyMethodRe  = regexp.MustCompile(`\.\s*([A-Za-z_]\w*)\s*\(`)
	pyDeclRe    = regexp.MustCompile(`\b(?:def|class)\s+(\w+)|\b(\w+)\s*=\s*lambda\b`)
	pyValueRe   = regexp.MustCompile(`\b(\w+)\s*=(?:[^=]|$)|\bas\s+(\w+)`)
	pyNamesRe   = regexp.MustCompile(`\bfor\s+([\w\s,()*]+?)\s+in\b|\bdef\s+\w+\s*\(([^)]*)\)|\blambda\s+([^:]*):|(?m:^)[ \t]*(\w+(?:\s*,\s*\*?\w+)+)\s*=(?:[^=]|$)`)
	// A function that is handed to a thread or a pool runs there, and one may stand in a list.
	pyHandedRe = regexp.MustCompile(`\btarget\s*=\s*([\w.]+)|(?:\.\s*(?:submit|\w*map\w*|apply\w*|run_in_executor|to_thread)|\bmap)\s*\(\s*(?:None\s*,\s*)?([\w.]+)`)
	pyResultRe = regexp.MustCompile(`[)\]}][ \t]*\(`)
	pyWordRe   = regexp.MustCompile(`[A-Za-z_]\w*`)
	pySendsRe  = regexp.MustCompile(`^(?:post|put|patch|delete|request|Request|stream|send\w*|connect|upload\w*|urlretrieve|build_opener|open_connection|create_connection|` +
		`Popen|system|popen\w*|exec|exec[lv]\w*|spawn\w*|posix_spawn\w*|fork\w*|call|check_call|check_output|get\w*output|create_subprocess\w*|eval|compile|__import__|` +
		`import_module|run_path|run_module|click|fill|press|graphql|mutate)$`)

	pyKeywords = strSet(strings.Fields(`and as assert async await del elif else except finally for from global if import in is lambda nonlocal not or pass raise return
		try while with yield match case print`)...)
	pyBuiltins = strSet(strings.Fields(`abs all any ascii bin bool bytearray bytes callable chr classmethod complex dict dir divmod enumerate filter float format frozenset
		getattr hasattr hash help hex id int isinstance issubclass iter len list map max memoryview min next object oct open ord pow property range repr reversed
		round set setattr slice sorted staticmethod str sum super tuple type vars zip`)...)
	// quietModules send nothing by themselves, or say what they send.
	quietModules = strSet(strings.Fields(`__future__ abc argparse ast base64 binascii bisect bs4 calendar cbor2 codecs collections concurrent configparser contextlib copy
		Crypto cryptography csv dataclasses datetime dateutil decimal difflib email enum errno fractions fnmatch functools glob gzip hashlib heapq hmac html io
		ipaddress itertools json jwt locale logging lxml math mimetypes numpy operator os pandas pathlib pickle PIL platform pprint queue random re secrets shlex
		shutil signal sqlite3 stat statistics string struct sys tarfile tempfile textwrap threading time traceback typing unicodedata urllib uuid warnings xml yaml zipfile zlib
		aiohttp asyncio httpx requests ssl urllib3`)...)
	// quietMethods change nothing on whatever object they are called.
	quietMethods = strSet(strings.Fields(`get head options json text read readline readlines items keys values append extend add update pop insert remove sort copy count index
		split rsplit splitlines partition strip lstrip rstrip join replace format encode decode lower upper title startswith endswith find findall finditer
		search match fullmatch sub group groups groupdict start end span loads dumps load dump write writelines flush close hexdigest digest isdigit isalpha
		zfill ljust rjust total_seconds isoformat strftime timestamp raise_for_status set clear find_all select select_one get_text prettify`)...)
)

func pythonHidesChange(code string) bool {
	if strings.TrimSpace(code) == "" {
		return false
	}
	// Without its texts and comments, but with what stands in the braces of an f"...".
	methods := pyMethodTextRe.FindAllStringSubmatch(code, -1)
	code = pyCommentRe.ReplaceAllString(pyTextRe.ReplaceAllStringFunc(code, func(text string) string {
		out := `""`
		if prefix, _, _ := strings.Cut(text, text[len(text)-1:]); strings.ContainsAny(prefix, "fF") {
			for _, in := range pyInBraceRe.FindAllStringSubmatch(text, -1) {
				out += "," + in[1]
			}
			if out != `""` {
				out = "[" + out + "]" // still one argument
			}
		}
		return out
	}), "")
	if !requestsAreReads(code, methods) {
		return true
	}
	code = pyCompileRe.ReplaceAllString(code, "re.match(")
	runs := map[string]bool{}  // functions that the code declares or imports
	holds := map[string]bool{} // names that it gives a value
	for _, m := range pyImportRe.FindAllStringSubmatch(code, -1) {
		if m[1] != "" {
			if !quietModule(m[1]) {
				return true
			}
			for _, name := range strings.Split(strings.Trim(m[2], "() \t"), ",") {
				if f := strings.Fields(name); len(f) > 0 {
					if pySendsRe.MatchString(f[0]) && f[0] != "Request" && (f[0] != "compile" || m[1] != "re") {
						return true
					}
					runs[f[len(f)-1]] = true
				}
			}
			continue
		}
		for _, name := range strings.Split(m[3], ",") {
			f := strings.Fields(name)
			if len(f) == 0 || !quietModule(f[0]) {
				return true
			}
			root, _, _ := strings.Cut(f[len(f)-1], ".")
			holds[root] = true
		}
	}
	for _, m := range pyDeclRe.FindAllStringSubmatch(code, -1) {
		runs[m[1]+m[2]] = true
	}
	for _, m := range pyValueRe.FindAllStringSubmatch(code, -1) {
		holds[m[1]+m[2]] = true
	}
	for _, m := range pyNamesRe.FindAllStringSubmatch(code, -1) {
		for _, name := range pyWordRe.FindAllString(strings.Join(m[1:], " "), -1) {
			holds[name] = true
			if m[2] != "" {
				runs[name] = true // what a function is given is declared where it is called
			}
		}
	}
	known := func(name string) bool {
		return runs[name] || pyBuiltins[name] || pyKeywords[name] || strings.HasSuffix(name, "Error") || strings.HasSuffix(name, "Exception")
	}
	for _, m := range pyCallRe.FindAllStringSubmatchIndex(code, -1) {
		if strings.HasSuffix(strings.TrimRight(code[:m[2]], " \t"), ".") {
			continue // a method of what stands before it
		}
		name, methods := code[m[2]:m[3]], pyWordRe.FindAllString(code[m[4]:m[5]], -1)
		if len(methods) == 0 {
			if !known(name) {
				return true
			}
		} else if !holds[name] && !runs[name] && !pyBuiltins[name] && !quietMethods[methods[len(methods)-1]] {
			return true
		}
	}
	for _, m := range pyMethodRe.FindAllStringSubmatch(code, -1) {
		if pySendsRe.MatchString(m[1]) && m[1] != "Request" {
			return true
		}
	}
	for _, m := range pyHandedRe.FindAllStringSubmatch(code, -1) {
		name := strings.Split(m[1]+m[2], ".")
		last := name[len(name)-1]
		if pySendsRe.MatchString(last) || len(name) == 1 && !known(last) || len(name) > 1 && !holds[name[0]] && !quietMethods[last] {
			return true
		}
	}
	return pyResultRe.MatchString(code)
}

// What makes another request of urllib's Request than a GET.
var (
	pyCompileRe    = regexp.MustCompile(`\bre\s*\.\s*compile\s*\(`)
	pyMethodTextRe = regexp.MustCompile(`\bmethod\s*=\s*[rbuRBU]{0,2}["'](\w*)["']`)
	pyRequestRe    = regexp.MustCompile(`\bRequest\b(\s*\()?`)
	pyImportLineRe = regexp.MustCompile(`(?m)^[ \t]*from[ \t]+urllib\.request[ \t]+import[ \t]*(?:\([^)]*\)|[^\n;]*)`)
	pyChangedRe    = regexp.MustCompile(`\.\s*(?:data|method|get_method)\s*=(?:[^=]|$)|\badd_data\s*\(|\bsetattr\s*\(|\bRequest\s+as\b`)
	pyOpenRe       = regexp.MustCompile(`\burlopen\s*\(`)
	pyNamedRe      = regexp.MustCompile(`^(\w+)\s*=(?:[^=]|$)`)
	pyIsTextRe     = regexp.MustCompile(`^method\s*=\s*""$`)
)

// requestsAreReads reports whether every Request of the code, whose texts are taken out, is
// one of urllib that sends an address and headers, or says its method. methods are the ones
// that stood in it.
func requestsAreReads(code string, methods [][]string) bool {
	for _, m := range pyOpenRe.FindAllStringIndex(code, -1) {
		if args, _, ok := callArgs(code, m[1]); !ok || len(args) > 1 && !pyNamedRe.MatchString(args[1]) {
			return false // the second one is what it posts
		}
	}
	found := pyRequestRe.FindAllStringSubmatchIndex(pyImportLineRe.ReplaceAllStringFunc(code, func(line string) string { return strings.Repeat(" ", len(line)) }), -1)
	if len(found) == 0 {
		return true
	}
	if pyChangedRe.MatchString(code) || slices.ContainsFunc(methods, func(m []string) bool {
		return !slices.Contains([]string{"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}, strings.ToUpper(m[1])) // no other check knows it
	}) {
		return false
	}
	for _, m := range found {
		if m[2] < 0 {
			return false // handed on
		}
		args, _, ok := callArgs(code, m[1])
		if !ok {
			return false
		}
		for i, a := range args {
			name := pyNamedRe.FindStringSubmatch(a)
			switch {
			case name == nil && i == 0 && !strings.HasPrefix(a, "*"), name != nil && slices.Contains([]string{"url", "headers", "origin_req_host", "unverifiable"}, name[1]):
			case name != nil && name[1] == "method" && pyIsTextRe.MatchString(a):
			default:
				return false
			}
		}
	}
	return true
}

// callArgs takes the arguments of a call apart. from is behind its opening bracket, and end
// behind the closing one.
func callArgs(code string, from int) (args []string, end int, ok bool) {
	depth, start := 0, from
	add := func(to int) {
		if a := strings.TrimSpace(code[start:to]); a != "" {
			args = append(args, a)
		}
		start = to + 1
	}
	for i := from; i < len(code); i++ {
		switch b := code[i]; b {
		case '\\':
			i++
		case '"', '\'':
			quote := code[i : i+1]
			if strings.HasPrefix(code[i:], strings.Repeat(quote, 3)) {
				quote = strings.Repeat(quote, 3)
			}
			for i += len(quote); i < len(code) && !strings.HasPrefix(code[i:], quote); i++ {
				if code[i] == '\\' {
					i++
				}
			}
			i += len(quote) - 1
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth == 0 {
				add(i)
				return args, i + 1, b == ')'
			}
			depth--
		case ',':
			if depth == 0 {
				add(i)
			}
		}
	}
	return nil, 0, false
}

func quietModule(name string) bool {
	root, _, _ := strings.Cut(name, ".")
	return quietModules[root]
}
