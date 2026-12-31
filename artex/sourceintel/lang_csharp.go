package sourceintel

import (
	"path"
	"regexp"
	"slices"
	"strings"
)

// C#: its routes, dangerous calls and entry points, also in Razor pages.

var langCSharp = language{
	exts:    []string{".cs", ".cshtml", ".razor"},
	routes:  csharpRoutes,
	sinks:   csharpSinks,
	entries: csharpEntries,
	// A modifier tells a method from a call. Without one its arguments have types, or it
	// has none and returns a type that is a word of the language.
	funcDecl: regexp.MustCompile(`^\s*(?:\[[^\]]*\]\s*)*(?:(?:` + csharpModifiers + `)\s+)+(?:[\w.<>\[\],?() ]+?\s)??(?:[\w<>]+\.)?(\w+)\s*(?:<[^<>()]*>\s*)?\(` +
		`|^\s*(?:\[[^\]]*\]\s*)*` + csharpType + `\s+(?:[\w<>]+\.)?(\w+)\s*(?:<[^<>()]*>\s*)?\(\s*(?:\[[^\]]*\]\s*)*(?:(?:this|ref|out|in|params)\s+)*` + csharpType + `\s+\w+\s*[,)=]` +
		`|^\s*(?:void|string|int|bool|Task(?:<[^()]*>)?)\s+(\w+)\s*\(\s*\)\s*(?:(?:\{|=>).*)?$`),
	classDecl: reCSharpClass,
	params: regexp.MustCompile(`\b(?:[rR]equest|req)\.(?:Query|Form|Headers|Cookies|QueryString|Params|RouteValues)(?:\[|\.(?:Get|GetValues|TryGetValue)\()\s*"` + paramName + `"` +
		`|\bRequest\[\s*"` + paramName + `"|\bRouteData\.Values\[\s*"` + paramName + `"`),
	bodies: regexp.MustCompile(`^\s*(?:await\s+)?(?:(?:\w+\.)?(?:[rR]equest|req)\.(?:Query|Form|QueryString|Params|Cookies|ReadFormAsync\(\w*\)|ReadFromJsonAsync(?:<[^()]*>)?\(\w*\))` +
		`|new\s+StreamReader\(\s*(?:\w+\.)?(?:[rR]equest|req)\.(?:Body|InputStream)\s*\)\.ReadToEnd(?:Async)?\(\))\s*;?\s*$`),
	testFile:  regexp.MustCompile(`(?:Tests?|TestCase|Specs?)\.cs$`),
	generated: regexp.MustCompile(`(?i)(?:\.designer|\.g|\.g\.i|assemblyinfo|modelsnapshot)\.cs$`),
}

const (
	csharpModifiers = `public|private|protected|internal|static|virtual|override|abstract|sealed|async|partial|extern|unsafe|new|readonly`
	csharpType      = `[\w.]+(?:<[^()]*>)?[\[\]?]*`
)

var (
	reCSharpNoPath = regexp.MustCompile(`\bPath\.GetFileName\([^()]*\)|\bPath\.(?:Combine|Join|GetTemp\w+|GetFullPath)\b|\bDirectory\.GetCurrentDirectory\b` +
		`|[\w.]*\b(?:BaseDirectory|CurrentDirectory|ContentRootPath|WebRootPath)\b|\bServer\.MapPath\b|\bEncoding\.\w+`)
	reCSharpEncoded = regexp.MustCompile(`Encode|\bJson\.Serialize\b`)
	// With $"" these take the values as parameters.
	reCSharpSafeSQL = regexp.MustCompile(`Interpolated(?:Async)?\s*\(|\b(?:FromSql|ExecuteSql(?:Command)?(?:Async)?|SqlQuery(?:<[^()]*>)?)\s*\(\s*[$@]`)
	reCSharpBase    = regexp.MustCompile(`"[^"]*\b(?i:server|data source|host|user id|uid|user|database|initial catalog)\s*=[^"]*"`)
	reCSharpPass    = regexp.MustCompile(`(?i)[";\s](?:password|pwd)\s*=\s*([^;"{}<>$%*\s]{4,})`)
)

func csharpPath(args []argument) bool {
	return slices.ContainsFunc(args[:min(len(args), 2)], func(a argument) bool { return dynamic(a, reCSharpNoPath) })
}

func csharpFirstPath(args []argument) bool { return csharpPath(args[:min(len(args), 1)]) }

func csharpMarkup(args []argument) bool {
	return firstDynamic(args) && !reCSharpEncoded.MatchString(args[0].plain)
}

var csharpCalls = []callRule{
	{SinkRCE, "Process.Start", "Process.Start", regexp.MustCompile(`\bProcess\.Start\s*\(`), anyDynamic},
	{SinkRCE, "ProcessStartInfo", "ProcessStartInfo", regexp.MustCompile(`\bnew\s+(?:\w+\.)*ProcessStartInfo\s*\(`), anyDynamic},
	{SinkRCE, "ProcessStartInfo.Arguments", "Arguments", regexp.MustCompile(`(?:^|[\s{,.])Arguments\s*=`), built},
	{SinkRCE, "CSharpScript", "CSharpScript.", regexp.MustCompile(`\bCSharpScript\.(?:EvaluateAsync|RunAsync|Create)\s*(?:<[^()]*>)?\s*\(`), firstDynamic},
	{SinkSQLi, "SqlCommand", "Command", regexp.MustCompile(`\bnew\s+(?:\w+\.)*(?:Sql|SQLite|Sqlite|Npgsql|MySql|Oracle|OleDb|Odbc)Command\s*\(`), built},
	{SinkSQLi, "DataAdapter", "DataAdapter", regexp.MustCompile(`\bnew\s+(?:\w+\.)*\w+DataAdapter\s*\(`), built},
	{SinkSQLi, "CommandText", "CommandText", regexp.MustCompile(`\bCommandText\s*\+?=`), built},
	{SinkSQLi, "SqlRaw", "Raw", regexp.MustCompile(`\b(?:ExecuteSqlRaw|FromSqlRaw|SqlQueryRaw)(?:Async)?\s*(?:<[^()]*>)?\s*\(`), built},
	{SinkSQLi, "SqlQuery", "Sql", regexp.MustCompile(`\b(?:SqlQuery|ExecuteSqlCommand(?:Async)?)\s*(?:<[^()]*>)?\s*\(`), func(args []argument) bool {
		return built(args) && !strings.HasPrefix(strings.TrimSpace(args[0].plain), "$")
	}},
	{SinkPathTraversal, "File", "File.", regexp.MustCompile(`\bFile\.(?:ReadAll\w+|ReadLines\w*|Open\w*|WriteAll\w+|AppendAll\w+|AppendText|Create\w*|Delete)\s*\(`), csharpFirstPath},
	{SinkPathTraversal, "File", "File.", regexp.MustCompile(`\bFile\.(?:Copy|Move|Replace)\s*\(`), csharpPath},
	{SinkPathTraversal, "FileStream", "FileStream", regexp.MustCompile(`\bnew\s+(?:\w+\.)*FileStream\s*\(`), csharpFirstPath},
	{SinkPathTraversal, "PhysicalFile", "PhysicalFile", regexp.MustCompile(`(?:\breturn|=>|=|:|\?|\()\s*PhysicalFile\s*\(`), csharpFirstPath},
	{SinkPathTraversal, "Response.File", "Response.", regexp.MustCompile(`\bResponse\.(?:TransmitFile|WriteFile|SendFileAsync)\s*\(`), csharpFirstPath},
	{SinkPathTraversal, "Directory", "Directory.", regexp.MustCompile(`\bDirectory\.(?:Get(?:Files|Directories|FileSystemEntries)|Enumerate\w+|Delete|Move|CreateDirectory)\s*\(`), csharpFirstPath},
	{SinkSSRF, "HttpClient", "Async", regexp.MustCompile(`(?i:http|client)\w*(?:\([^()]*\))?\.(?:Get|Post|Put|Patch|Delete|GetString|GetStream|GetByteArray|GetFromJson|PostAsJson|PutAsJson)Async\s*(?:<[^()]*>)?\s*\(`), remote},
	{SinkSSRF, "HttpRequestMessage", "HttpRequestMessage", regexp.MustCompile(`\bnew\s+HttpRequestMessage\s*\(`), func(args []argument) bool { return len(args) > 1 && remote(args[1:]) }},
	{SinkSSRF, "WebRequest", "WebRequest.Create", regexp.MustCompile(`\b(?:Http)?WebRequest\.Create(?:Http)?\s*\(`), remote},
	{SinkSSRF, "WebClient", ".Download", regexp.MustCompile(`\.Download(?:String|Data|File)(?:Async|TaskAsync)?\s*\(`), remote},
	{SinkSSRF, "RestClient", "RestClient", regexp.MustCompile(`\bnew\s+RestClient\s*\(`), remote},
	{SinkDeserialization, "formatter", "Format", regexp.MustCompile(`\bnew\s+(?:\w+\.)*(?:BinaryFormatter|LosFormatter|ObjectStateFormatter|SoapFormatter)\s*\(|\b\w*[fF]ormatter\.(?:Unsafe)?Deserialize\s*\(`), nil},
	{SinkDeserialization, "NetDataContractSerializer", "NetDataContractSerializer", regexp.MustCompile(`\bnew\s+(?:\w+\.)*NetDataContractSerializer\s*\(`), nil},
	{SinkDeserialization, "TypeNameHandling", "TypeNameHandling", regexp.MustCompile(`\bTypeNameHandling\.(?:All|Auto|Objects|Arrays)\b`), nil},
	{SinkDeserialization, "SimpleTypeResolver", "SimpleTypeResolver", regexp.MustCompile(`\bnew\s+SimpleTypeResolver\b`), nil},
	{SinkXSS, "HtmlString", "HtmlString", regexp.MustCompile(`\bnew\s+(?:Mvc)?HtmlString\s*\(|\bMvcHtmlString\.Create\s*\(`), csharpMarkup},
	{SinkXSS, "Response.Write", "Response.Write", regexp.MustCompile(`\bResponse\.Write\s*\(`), csharpMarkup},
	{SinkXSS, "MarkupString", "MarkupString", regexp.MustCompile(`\(MarkupString\)`), firstDynamic},
	{SinkOpenRedirect, "Redirect", "Redirect", regexp.MustCompile(`(?:^\s*|\breturn\s+|=>\s*|=\s*|\?\s*|:\s*|\b(?:Response|Results|TypedResults|this)\.|\bnew\s+)(?:Redirect(?:Permanent)?|RedirectResult)\s*\(`), func(args []argument) bool {
		return remote(args) && !strings.HasPrefix(strings.TrimSpace(args[0].plain), "Url.")
	}},
	{SinkSSTI, "RazorEngine", "Razor.", regexp.MustCompile(`\bRazor\.(?:Parse|RunCompile|Compile)\s*(?:<[^()]*>)?\s*\(`), firstDynamic},
	{SinkMemorySafety, "unsafe", "fixed", regexp.MustCompile(`\bfixed\s*\(\s*\w+\s*\*`), nil},
	{SinkMemorySafety, "MemoryCopy", "Copy", regexp.MustCompile(`\bBuffer\.MemoryCopy\s*\(|\bUnsafe\.CopyBlock\w*\s*\(`), nil},
}

// In a page the call can stand in an attribute, which looks like a string.
var reRazorRaw = regexp.MustCompile(`\bHtml\.Raw\s*\(`)

func csharpSinks(line string) []lineSink {
	found := findCalls("csharp", line, csharpCalls)
	if strings.Contains(line, "IsLocalUrl") {
		found = slices.DeleteFunc(found, func(s lineSink) bool { return s.kind == SinkOpenRedirect })
	}
	if strings.Contains(line, "Html.Raw") {
		for _, m := range reRazorRaw.FindAllStringIndex(line, maxCallsPerLine) {
			rest := line[m[1]-1:]
			if csharpMarkup(callArgs(rest, Mask("csharp", rest, true), 1)) {
				found = append(found, lineSink{SinkXSS, "Html.Raw"})
				break
			}
		}
	}
	if containsAny(line, sqlVerbs) && !slices.ContainsFunc(found, func(s lineSink) bool { return s.kind == SinkSQLi }) {
		if plain := Mask("csharp", line, true); builtSQL(line, plain) && !reCSharpSafeSQL.MatchString(plain) {
			found = append(found, lineSink{SinkSQLi, "sql_format_or_concat"})
		}
	}
	if m := reCSharpPass.FindStringSubmatch(line); m != nil && !rePlaceholderSecret.MatchString(m[1]) && reCSharpBase.MatchString(line) {
		found = append(found, lineSink{SinkHardcodedSecret, "connection_string"})
	}
	return found
}

// csharpClass and csharpMethod are declarations with their attributes.
type csharpClass struct {
	name, bases string
	abstract    bool
	login       csharpLogin
	area        string
	prefixes    []string    // of its routes
	unknown     bool        // one of them is no literal
	bound       []csharpArg // properties that the request fills
	depth       int         // of the braces around it
	open        bool
}

type csharpMethod struct {
	class        *csharpClass
	name, result string
	public       bool
	static       bool
	line         int
	attrs        []csharpAttr
	login        csharpLogin
	args         []csharpArg
}

// csharpLogin is what attributes say about the login.
type csharpLogin struct{ anonymous, guarded bool }

// csharpAttr is one attribute, as [Route("x")].
type csharpAttr struct {
	name string
	args []argument
	line int
}

type csharpArg struct {
	attrs     []csharpAttr
	typ, name string
}

var (
	reCSharpClass  = regexp.MustCompile(`^\s*(?:\[[^\]]*\]\s*)*(?:(?:` + csharpModifiers + `|file|ref)\s+)*(?:class|struct|interface|record(?:\s+(?:class|struct))?)\s+(\w+)`)
	reCSharpMethod = regexp.MustCompile(`^((?:(?:` + csharpModifiers + `)\s+)*)([\w.]+(?:<[^()]*>)?[\[\]?]*)\s+(?:[\w<>]+\.)?(\w+)\s*(?:<[^<>()]*>\s*)?\(`)
	reCSharpProp   = regexp.MustCompile(`^public\s+(?:required\s+)?(` + csharpType + `)\s+(\w+)\s*\{`)
	reCSharpArg    = regexp.MustCompile(`^\s*(?:(?:this|ref|out|in|params)\s+)*(` + csharpType + `)\s+(\w+)\s*(?:=|$)`)
	reCSharpAttr   = regexp.MustCompile(`^\s*(?:\w+:\s*)?(?:\w+\.)*(\w+)\s*(?:<[^()]*>\s*)?(\()?`)
	reCSharpNamed  = regexp.MustCompile(`^\s*(\w+)\s*=`)
	reCSharpText   = regexp.MustCompile(`^\s*@?"((?:[^"\\]|\\.)*)"\s*$`)
	reQuotedText   = regexp.MustCompile(`"([^"]*)"`)
)

// csharpAttrs reads the list from at on, which is behind its [.
func csharpAttrs(code, plain string, at, line int) []csharpAttr {
	var attrs []csharpAttr
	for _, a := range callArgs(code, plain, at) {
		if m := reCSharpAttr.FindStringSubmatchIndex(a.plain); m != nil {
			attr := csharpAttr{name: strings.TrimSuffix(a.plain[m[2]:m[3]], "Attribute"), line: line}
			if m[4] >= 0 {
				attr.args = callArgs(a.code, a.plain, m[5])
			}
			attrs = append(attrs, attr)
		}
	}
	return attrs
}

// text returns a string that is given to an attribute, by its name or, without one, by
// its place. known is false for a value that is no literal.
func (a csharpAttr) text(name string) (s string, found, known bool) {
	for _, arg := range a.args {
		named, code := "", arg.code
		if m := reCSharpNamed.FindStringSubmatchIndex(arg.plain); m != nil {
			named, code = arg.plain[m[2]:m[3]], arg.code[m[1]:]
		}
		if named == name {
			if strings.TrimSpace(code) == "null" {
				break // as if it was not given
			}
			m := reCSharpText.FindStringSubmatch(code)
			if m == nil {
				return "", true, false
			}
			return m[1], true, true
		}
	}
	return "", false, true
}

func findAttr(attrs []csharpAttr, names ...string) *csharpAttr {
	for i := range attrs {
		if slices.Contains(names, attrs[i].name) {
			return &attrs[i]
		}
	}
	return nil
}

// window joins line i with the ones after it up to the bracket that closes the one before at.
func window(code, plain []string, i, at int) (c, p string) {
	c, p = code[i], plain[i]
	depth, _ := closing(p, at, 1)
	for n := i + 1; depth > 0 && n < min(len(plain), i+maxSignature) && len(p) < maxCodeLineBytes; n++ {
		c, p = c+"\n"+code[n], p+"\n"+plain[n]
		depth, _ = closing(plain[n], 0, depth)
	}
	return c, p
}

func csharpArgs(args []argument) []csharpArg {
	var out []csharpArg
	for _, a := range args {
		var arg csharpArg
		for {
			at := len(a.plain) - len(strings.TrimLeft(a.plain, " \t\n"))
			if at == len(a.plain) || a.plain[at] != '[' {
				break
			}
			arg.attrs = append(arg.attrs, csharpAttrs(a.code, a.plain, at+1, 0)...)
			_, end := closing(a.plain, at+1, 1)
			a = argument{a.code[end:], a.plain[end:]}
		}
		if m := reCSharpArg.FindStringSubmatch(a.plain); m != nil {
			arg.typ, arg.name = m[1], m[2]
			out = append(out, arg)
		}
	}
	return out
}

// closing returns the place behind the bracket that closes the last of depth open ones,
// or how many stay open at the end.
func closing(plain string, at, depth int) (open, end int) {
	for ; at < len(plain); at++ {
		switch plain[at] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth--; depth == 0 {
				return 0, at + 1
			}
		}
	}
	return depth, at
}

// csharpMethods reads the methods of the classes of a file.
func csharpMethods(code, plain []string) []csharpMethod {
	var methods []csharpMethod
	var classes []*csharpClass
	var attrs []csharpAttr
	depth, next, from := 0, 0, 0 // the attributes that are read end at next, from
	for i, line := range plain {
		if i >= next {
			at := 0
			if i == next {
				at = from
			}
			from = 0
			for {
				at += len(line[at:]) - len(strings.TrimLeft(line[at:], " \t"))
				if at == len(line) || line[at] != '[' {
					break
				}
				c, p := window(code, plain, i, at+1)
				attrs = append(attrs, csharpAttrs(c, p, at+1, i+1)...)
				if _, at = closing(p, at+1, 1); at > len(line) {
					next = i + strings.Count(p[:at], "\n")
					from = at - strings.LastIndexByte(p[:at], '\n') - 1
					at = len(line)
				}
			}
			if at < len(line) {
				switch rest := line[at:]; {
				case reCSharpClass.MatchString(rest):
					if c := newCSharpClass(rest, plain[i+1:min(i+3, len(plain))]); c != nil && len(classes) < maxBlockDepth {
						c.depth = depth
						c.read(attrs)
						classes = append(classes, c)
					}
				case len(classes) > 0 && depth == classes[len(classes)-1].depth+1:
					in := classes[len(classes)-1]
					if m := reCSharpMethod.FindStringSubmatchIndex(rest); m != nil && !notDeclared[rest[m[4]:m[5]]] {
						mods := rest[m[2]:m[3]]
						c, p := window(code, plain, i, at+m[1])
						methods = append(methods, csharpMethod{
							class: in, result: rest[m[4]:m[5]], name: rest[m[6]:m[7]], line: i + 1, attrs: attrs, login: loginOf(attrs),
							args:   csharpArgs(callArgs(c, p, at+m[1])),
							public: strings.Contains(mods, "public "), static: strings.Contains(mods, "static "),
						})
					} else if m := reCSharpProp.FindStringSubmatch(rest); m != nil && findAttr(attrs, "BindProperty") != nil {
						in.bound = append(in.bound, csharpArg{typ: m[1], name: m[2]})
					}
				}
				attrs = nil
			}
		}
		depth = max(depth+strings.Count(line, "{")-strings.Count(line, "}"), 0)
		for len(classes) > 0 {
			c := classes[len(classes)-1]
			if depth > c.depth {
				c.open = true
				break
			}
			if !c.open && !strings.Contains(line, "{") {
				break
			}
			classes = classes[:len(classes)-1]
		}
	}
	return methods
}

// newCSharpClass reads the head of a class, which can go on in the lines after it. It
// returns nil for a class without a body.
func newCSharpClass(line string, after []string) *csharpClass {
	m := reCSharpClass.FindStringSubmatchIndex(line)
	head, _, _ := strings.Cut(line[m[1]:]+" "+strings.Join(after, " "), "{")
	if strings.Contains(head, ";") {
		return nil
	}
	_, bases, _ := strings.Cut(head, ":")
	return &csharpClass{name: line[m[2]:m[3]], bases: bases, abstract: strings.Contains(line[:m[2]], "abstract ")}
}

// read notes what the attributes of a class say about its methods.
func (c *csharpClass) read(attrs []csharpAttr) {
	c.login = loginOf(attrs)
	for _, a := range attrs {
		switch a.name {
		case "Route", "RoutePrefix":
			p, _, known := a.text("")
			c.prefixes, c.unknown = append(c.prefixes, p), c.unknown || !known
		case "Area":
			c.area, _, _ = a.text("")
		}
	}
}

func loginOf(attrs []csharpAttr) (l csharpLogin) {
	for _, a := range attrs {
		l.anonymous = l.anonymous || a.name == "AllowAnonymous"
		l.guarded = l.guarded || reCSharpGuard.MatchString(a.name)
	}
	return l
}

// What the framework makes itself, and no request.
var (
	reCSharpService = regexp.MustCompile(`^(?:\w+\.)*(?:I[A-Z]\w*|Http\w+|CancellationToken|Stream|PipeReader|\w+(?:Context|Service|Logger|Principal|Repository|Manager|Client|Factory|Cache)|\w*(?:Db|Database))(?:<.*)?\??$`)
	reCSharpSimple  = regexp.MustCompile(`^(?:(?:I?List|IEnumerable|ICollection|HashSet)<)?(?:string|int|long|short|uint|ulong|bool|decimal|double|float|byte|char|object|dynamic|String|Int32|Int64|Boolean|Guid|DateTime\w*|DateOnly|TimeSpan|Uri|IFormFile\w*)[>?\[\]]*$`)
)

// input returns what a request puts into an argument, and whether it does.
func (a csharpArg) input() (input, bool) {
	in := input{name: a.name}
	from := findAttr(a.attrs, "FromBody", "FromForm", "FromQuery", "FromRoute", "FromHeader", "FromUri")
	if findAttr(a.attrs, "FromServices", "FromKeyedServices") != nil {
		return in, false
	}
	if from != nil {
		if name, found, known := from.text("Name"); found && known && reParamName.MatchString(name) {
			in.name = name
		}
		in.body = from.name == "FromBody" || from.name == "FromForm"
	}
	switch {
	case reCSharpSimple.MatchString(a.typ):
		return in, true
	case from == nil && reCSharpService.MatchString(a.typ):
		return in, false
	}
	return input{whole: true, body: in.body}, true
}

// take gives a route the arguments that a request fills.
func (r *SourceRoute) take(args []csharpArg) {
	for _, a := range args {
		in, ok := a.input()
		if !ok {
			continue
		}
		if r.seen.args == nil {
			r.seen.args = map[string]input{}
		}
		r.seen.args[a.name] = in
		if in.name != "" && !(in.body && findAttr(a.attrs, "FromBody") != nil) {
			r.Params = append(r.Params, in.name)
		}
	}
}

var (
	csharpRouteWords = []string{"Http", "Route", "Controller", "AcceptVerbs", ".Map", "PageModel", "WebMethod"}
	reCSharpVerb     = regexp.MustCompile(`^Http(Get|Post|Put|Delete|Patch|Head|Options)$`)
	reCSharpAction   = regexp.MustCompile(`\b(?:I?ActionResult|IHttpActionResult|IResult|HttpResponseMessage|(?:Json|View|PartialView|Content|File|FileContent|FileStream|PhysicalFile|Redirect|RedirectToRoute|StatusCode|Object)Result)\b`)
	reCSharpGuard    = regexp.MustCompile(`(?i)authori[sz]e|authenticat|permission|requiredscope|requirerole|requireclaim`)
	reCSharpPage     = regexp.MustCompile(`^On(Get|Post|Put|Delete|Patch|Head)(?:[A-Z]\w*)?$`)
	reCSharpPageFile = regexp.MustCompile(`(?:^|/)(?:Areas/([^/]+)/)?Pages/(.+)\.cshtml\.cs$`)
	reCSharpConvent  = regexp.MustCompile(`^(Get|Post|Put|Delete|Patch|Head|Options)`)
	// {id:int}, {id?}, {*path}, {page=1}: only the name is of use.
	reCSharpParam = regexp.MustCompile(`\{\*{0,2}(\w+)(?:[^{}]|\{\{[^{}]*\}\})*\}`)
)

func csharpRoutes(relPath string, _, code []string) []SourceRoute {
	text := joinLines(code)
	if path.Ext(relPath) != ".cs" || !containsAny(text, csharpRouteWords) {
		return nil
	}
	code, plain := strings.Split(text, "\n"), strings.Split(Mask("csharp", text, true), "\n")
	methods := csharpMethods(code, plain)
	var routes []SourceRoute
	left := maxFileRoutes // with those that are too long
	for _, m := range methods {
		for _, r := range m.routes(relPath, left) {
			left--
			if len(r.Path) <= maxRoutePath {
				r.File, r.Handler, r.seen.at, r.seen.whole = relPath, m.class.name+"."+m.name, m.line, true
				r.take(m.args)
				routes = append(routes, r)
			}
		}
	}
	routes = append(routes, csharpEndpoints(relPath, code, plain, methods)...)
	return routes[:min(len(routes), maxFileRoutes)]
}

// routes returns the routes of a method, at most so many of them, without what they have
// in common.
func (m *csharpMethod) routes(relPath string, most int) []SourceRoute {
	c := m.class
	if name, trigger := m.function(); trigger != nil {
		return m.functionRoutes(name, trigger)
	}
	if m.static && findAttr(m.attrs, "WebMethod") == nil || !m.public || c.abstract || findAttr(m.attrs, "NonAction", "ChildActionOnly") != nil {
		return nil
	}
	route := func(method, routePath string, line int) SourceRoute {
		hint := classifyAuthHint(routePath, "")
		switch {
		case c.login.anonymous || m.login.anonymous: // it wins, as in ASP.NET
			hint = AuthHintPublic
		case c.login.guarded || m.login.guarded:
			hint = AuthHintProtected
		}
		return SourceRoute{Method: normalizeHTTPMethod(method), Path: routePath, Line: line, AuthHint: hint}
	}
	if page := strings.TrimSuffix(m.name, "Async"); strings.Contains(c.bases, "PageModel") {
		verb, file := reCSharpPage.FindStringSubmatch(page), reCSharpPageFile.FindStringSubmatch(relPath)
		if verb == nil || file == nil {
			return nil
		}
		r := route(verb[1], strings.TrimSuffix("/"+strings.TrimPrefix(file[1]+"/", "/")+file[2], "/Index"), m.line)
		r.take(c.bound)
		return []SourceRoute{r}
	}
	// Web forms and web services: the path is the one of the file.
	if file := strings.TrimSuffix(pagePath(relPath), ".cs"); strings.HasSuffix(file, ".ashx") && m.name == "ProcessRequest" {
		return []SourceRoute{route("ANY", file, m.line)}
	} else if a := findAttr(m.attrs, "WebMethod"); a != nil {
		if strings.HasSuffix(file, ".asmx") || strings.HasSuffix(file, ".aspx") {
			return []SourceRoute{route("POST", file+"/"+m.name, a.line)}
		}
		return nil
	}

	controller := strings.TrimSuffix(c.name, "Controller")
	action := strings.TrimSuffix(m.name, "Async")
	if a := findAttr(m.attrs, "ActionName"); a != nil {
		if name, _, known := a.text(""); known {
			action = name
		}
	}
	tokens := strings.NewReplacer("[controller]", controller, "[action]", action, "[area]", c.area)

	type template struct {
		methods []string
		path    string
		own     bool // it has one
		line    int
	}
	prefixes := c.prefixes
	var templates []template
	known := !c.unknown
	for _, a := range m.attrs {
		t := template{line: a.line}
		name := "" // of the argument with the path
		switch verb := reCSharpVerb.FindStringSubmatch(a.name); {
		case verb != nil:
			t.methods = verb[1:]
		case a.name == "AcceptVerbs":
			name = "Route"
			for _, arg := range a.args {
				if reCSharpNamed.MatchString(arg.plain) {
					continue
				}
				for _, v := range reQuotedText.FindAllStringSubmatch(arg.code, -1) {
					t.methods = append(t.methods, v[1])
				}
			}
		case a.name == "Route":
		default:
			continue
		}
		ok := false
		t.path, t.own, ok = a.text(name)
		known = known && ok
		templates = append(templates, t)
	}
	if !known {
		return nil // the path is a constant of the program
	}
	// The verbs without a path belong to the paths without a verb.
	var verbs []string
	line := m.line
	for _, t := range templates {
		if !t.own {
			verbs = append(verbs, t.methods...)
			line = t.line
		}
	}
	templates = slices.DeleteFunc(templates, func(t template) bool { return !t.own })
	isAction := reCSharpAction.MatchString(m.result)
	if len(templates) == 0 {
		switch {
		case len(prefixes) > 0 && (len(verbs) > 0 || isAction):
			templates = []template{{methods: verbs, line: line}}
		case len(prefixes) > 0 || !isAction || controller == c.name && !strings.Contains(c.bases, "Controller"):
			return nil
		case strings.Contains(c.bases, "ApiController"): // api/{controller}, and the name tells the verb
			if v := reCSharpConvent.FindString(m.name); v != "" && len(verbs) == 0 {
				verbs = []string{v}
			}
			templates = []template{{methods: verbs, path: "/api/" + controller, line: line}}
		default:
			templates = []template{{methods: verbs, path: joinRoute(joinRoute("/"+c.area, controller), action), line: line}}
		}
	}
	if len(prefixes) == 0 {
		prefixes = []string{""}
	}
	var routes []SourceRoute
	for _, t := range templates {
		if t.methods == nil {
			t.methods = verbs
		}
		if t.methods == nil {
			t.methods = []string{"ANY"}
		}
		for _, prefix := range prefixes {
			full := joinRoute(prefix, t.path)
			if strings.HasPrefix(t.path, "/") || strings.HasPrefix(t.path, "~/") {
				full = strings.TrimPrefix(t.path, "~")
			}
			full = reCSharpParam.ReplaceAllString(tokens.Replace(full), "{$1}")
			if full != "/" {
				full = strings.TrimSuffix(full, "/")
			}
			for _, method := range t.methods {
				if len(routes) >= most {
					return routes
				}
				routes = append(routes, route(method, full, t.line))
			}
		}
	}
	return routes
}

// function returns the name and the trigger of an Azure function.
func (m *csharpMethod) function() (name string, trigger *csharpAttr) {
	a := findAttr(m.attrs, "FunctionName", "Function")
	if a == nil {
		return "", nil
	}
	name, found, known := a.text("")
	if !found || !known {
		name = m.name // nameof(Run)
	}
	for _, arg := range m.args {
		for i := range arg.attrs {
			if strings.HasSuffix(arg.attrs[i].name, "Trigger") {
				return name, &arg.attrs[i]
			}
		}
	}
	return "", nil
}

func (m *csharpMethod) functionRoutes(name string, trigger *csharpAttr) []SourceRoute {
	route, found, known := trigger.text("Route")
	if !known || trigger.name != "HttpTrigger" {
		return nil
	}
	if !found {
		route = name
	}
	hint := AuthHintUnknown
	var methods []string
	for _, a := range trigger.args {
		if level := strings.TrimSpace(a.plain); strings.HasPrefix(level, "AuthorizationLevel.") {
			hint = AuthHintProtected // by a key
			if level == "AuthorizationLevel.Anonymous" {
				hint = AuthHintPublic
			}
		} else if v := reCSharpText.FindStringSubmatch(a.code); v != nil {
			methods = append(methods, v[1])
		}
	}
	if methods == nil {
		methods = []string{"ANY"}
	}
	var routes []SourceRoute
	for _, method := range methods {
		routes = append(routes, SourceRoute{Method: normalizeHTTPMethod(method), Path: reCSharpParam.ReplaceAllString(joinRoute("/api", route), "{$1}"), Line: m.line, AuthHint: hint})
	}
	return routes
}

// csharpGroup is what MapGroup returns.
type csharpGroup struct {
	parent             *csharpGroup
	prefix             string
	unknown            bool // its path is no literal
	guarded, anonymous bool
}

var (
	reCSharpMap     = regexp.MustCompile(`\.\s*Map(Get|Post|Put|Delete|Patch|Methods|Hub|Group)\s*(?:<(?:\w+\.)*(\w+)[^()]*>)?\s*\(`)
	reCSharpTarget  = regexp.MustCompile(`(?:(\w+)\s*=\s*)?(?:\w+\.)*(\w+)\s*$`)
	reCSharpRule    = regexp.MustCompile(`^\.\s*(?:(RequireAuthorization)|(AllowAnonymous))\b`)
	reCSharpGroupBy = regexp.MustCompile(`^\s*(\w+)\s*$`)
	reCSharpLambda  = regexp.MustCompile(`^\s*(?:\[[^\]]*\]\s*)*(?:(?:async|static)\s+)*\(`)
	reCSharpRef     = regexp.MustCompile(`^\s*((?:\w+\.)*\w+)\s*$`)
)

// csharpEndpoints reads app.MapGet("/x", handler) and its like, with their groups. What
// stands behind such a call, as .RequireAuthorization(), can be many lines away.
func csharpEndpoints(relPath string, code, plain []string, methods []csharpMethod) []SourceRoute {
	type endpoint struct {
		SourceRoute
		group *csharpGroup // its own, inside the one it is mapped on
	}
	var found []endpoint
	groups := map[string]*csharpGroup{}
	var chain *csharpGroup  // of the call whose end is read
	var mapped *csharpGroup // what the next call of the chain is mapped on
	chainDepth, depth := 0, 0
	for i, line := range plain {
		var calls [][]int
		if strings.Contains(line, "Map") {
			calls = reCSharpMap.FindAllStringSubmatchIndex(line, 20)
		}
		for at := 0; at < len(line); at++ {
			if len(calls) > 0 && calls[0][0] == at {
				m := calls[0]
				calls = calls[1:]
				verb := line[m[2]:m[3]]
				before := line[:at]
				if strings.TrimSpace(before) == "" && i > 0 {
					before = plain[i-1]
				}
				parent, target := mapped, ""
				if chain == nil {
					parent = nil
					if t := reCSharpTarget.FindStringSubmatch(before[max(0, len(before)-maxCallName):]); t != nil {
						target, parent = t[1], groups[t[2]]
					}
				}
				c, p := window(code, plain, i, m[1])
				args := callArgs(c, p, m[1])
				g := &csharpGroup{parent: parent}
				if p := textArg(args, 0); p != nil {
					g.prefix = *p
				} else {
					g.unknown = true
				}
				chain, chainDepth = g, depth
				if verb == "Group" {
					mapped = g
					if target != "" {
						groups[target] = g
					}
				} else if !g.unknown {
					for _, method := range csharpMapVerbs(verb, args) {
						r := SourceRoute{Method: method, File: relPath, Line: i + 1}
						if verb == "Hub" && m[4] >= 0 {
							r.Handler = line[m[4]:m[5]]
						} else {
							r.handledBy(args[len(args)-1], g, methods)
						}
						found = append(found, endpoint{r, g})
					}
				}
			}
			switch line[at] {
			case '(', '[', '{':
				depth++
			case ')', ']', '}':
				if depth = max(depth-1, 0); depth < chainDepth {
					chain, mapped = nil, nil
				}
			case ';':
				if depth <= chainDepth {
					chain, mapped = nil, nil
				}
			case '.':
				m := []string(nil)
				if strings.HasPrefix(line[at+1:], "RequireAuthorization") || strings.HasPrefix(line[at+1:], "AllowAnonymous") {
					m = reCSharpRule.FindStringSubmatch(line[at:])
				}
				g := chain
				if g == nil {
					if name := reCSharpGroupBy.FindStringSubmatch(line[:at]); name != nil {
						g = groups[name[1]]
					}
				}
				if m != nil && g != nil && (chain == nil || depth == chainDepth) {
					g.guarded, g.anonymous = g.guarded || m[1] != "", g.anonymous || m[2] != ""
				}
			}
		}
	}
	var routes []SourceRoute
	for _, e := range found {
		guarded, anonymous, unknown, full, last := false, false, false, "", 0
		for g := e.group; g != nil && last < maxBlockDepth; g, last = g.parent, last+1 {
			guarded, anonymous, unknown = guarded || g.guarded, anonymous || g.anonymous, unknown || g.unknown
			if full = strings.TrimSuffix(joinRoute(g.prefix, full), "/"); len(full) > maxRoutePath {
				unknown = true
				break
			}
		}
		if unknown {
			continue
		}
		e.Path = normalizeRoutePath(reCSharpParam.ReplaceAllString(full, "{$1}"))
		switch {
		case anonymous:
			e.AuthHint = AuthHintPublic
		case guarded:
			e.AuthHint = AuthHintProtected
		default:
			e.AuthHint = classifyAuthHint(e.Path, "")
		}
		routes = append(routes, e.SourceRoute)
	}
	return routes
}

func textArg(args []argument, n int) *string {
	if n < len(args) {
		if m := reCSharpText.FindStringSubmatch(args[n].code); m != nil {
			return &m[1]
		}
	}
	return nil
}

func csharpMapVerbs(verb string, args []argument) []string {
	switch {
	case verb == "Hub":
		return []string{"ANY"} // a WebSocket, with a POST before it
	case verb != "Methods":
		return []string{strings.ToUpper(verb)}
	case len(args) < 3:
		return []string{"ANY"}
	}
	var methods []string
	for _, m := range reQuotedText.FindAllStringSubmatch(args[1].code, 9) {
		methods = append(methods, normalizeHTTPMethod(m[1]))
	}
	if methods == nil {
		return []string{"ANY"}
	}
	return methods
}

// handledBy notes what the last argument of MapGet says: a function written there, or
// the name of one, which can be in the same file.
func (r *SourceRoute) handledBy(a argument, g *csharpGroup, methods []csharpMethod) {
	r.Handler = "inline"
	if m := reCSharpLambda.FindString(a.plain); m != "" {
		r.take(csharpArgs(callArgs(a.code, a.plain, len(m))))
		g.guarded = g.guarded || strings.Contains(m, "Authorize")
		g.anonymous = g.anonymous || strings.Contains(m, "AllowAnonymous")
		return
	}
	ref := reCSharpRef.FindStringSubmatch(a.plain)
	if ref == nil {
		return
	}
	r.Handler = ref[1]
	h := handlerOf(*r)
	for _, m := range methods {
		if m.name == h.name && (h.owner == "" || h.owner == m.class.name) {
			r.seen.at = m.line
			r.take(m.args)
			g.guarded, g.anonymous = g.guarded || m.login.guarded, g.anonymous || m.login.anonymous
			return
		}
	}
}

var (
	csharpEntryWords = []string{" Main(", "Function", "BackgroundService", "IHostedService", "IJob", "UnmanagedCallersOnly", "DllExport", "WebMethod", "IHttpHandler", "IHttpAsyncHandler", "Builder("}
	reCSharpBuilder  = regexp.MustCompile(`\b(?:WebApplication|Host|WebHost)\.Create\w*Builder\s*\(`)
)

func csharpEntries(relPath string, code []string) []Entrypoint {
	text := joinLines(code)
	if path.Ext(relPath) != ".cs" || !containsAny(text, csharpEntryWords) {
		return nil
	}
	code, plain := strings.Split(text, "\n"), strings.Split(Mask("csharp", text, true), "\n")
	var entries []Entrypoint
	add := func(kind, name string, line int) {
		entries = append(entries, Entrypoint{Kind: kind, Name: name, File: relPath, Line: line})
	}
	hasMain := false
	for _, m := range csharpMethods(code, plain) {
		name, bases := m.class.name+"."+m.name, m.class.bases
		implements := func(base string) bool { return slices.Contains(reWord.FindAllString(bases, -1), base) }
		if exported := findAttr(m.attrs, "UnmanagedCallersOnly", "DllExport"); exported != nil {
			for _, key := range []string{"EntryPoint", "ExportName", ""} {
				if s, found, known := exported.text(key); found && known {
					name = s
					break
				}
			}
			add(EntryExported, name, m.line)
			continue
		}
		function, trigger := m.function()
		switch {
		case m.static && m.name == "Main":
			hasMain = true
			add(EntryMain, name, m.line)
		case trigger != nil && trigger.name == "TimerTrigger":
			add(EntryJob, function+" (TimerTrigger)", m.line)
		case trigger != nil && trigger.name != "HttpTrigger":
			add(EntryServerless, function+" ("+trigger.name+")", m.line)
		case m.name == "ExecuteAsync" && implements("BackgroundService"), m.name == "StartAsync" && implements("IHostedService"),
			(m.name == "Execute" || m.name == "ExecuteAsync") && implements("IJob"):
			add(EntryJob, name, m.line)
		case m.name == "ProcessRequest" && (implements("IHttpHandler") || implements("IHttpAsyncHandler")), findAttr(m.attrs, "WebMethod") != nil:
			if m.routes(relPath, 1) == nil {
				add(EntryNetwork, name, m.line)
			}
		}
	}
	if !hasMain && path.Base(relPath) == "Program.cs" {
		if i := slices.IndexFunc(plain, reCSharpBuilder.MatchString); i >= 0 {
			add(EntryMain, "Program", i+1) // statements without a class
		}
	}
	return entries
}
