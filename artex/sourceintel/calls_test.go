package sourceintel

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestCalls(t *testing.T) {
	text := newCallText("rust", `a::b(1, "x,(", [2, 3], |d, e| f(g)).h::<Vec<u8>>() vec![i, j]; k (l) ; (m) 9(n) !o( ->p(q`)
	var got []string
	for c := range text.calls() {
		line := c.qual + "|" + c.name
		if c.method {
			line = "." + line
		}
		for _, a := range text.args(c) {
			line += " <" + a.code + ">"
		}
		got = append(got, line)
	}
	want := []string{`a::|b <1> <"x,("> <[2, 3]> <|d, e| f(g)>`, `|f <g>`, `.|h`, `|vec! <i> <j>`, `|k <l>`, `|o <->p(q>`, `.|p <q>`}
	if !slices.Equal(got, want) {
		t.Errorf("calls:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	many := newCallText("c", "a("+strings.Repeat("b,", 2*maxCallArgs)+"c)")
	for c := range many.calls() {
		if n := len(many.args(c)); n != maxCallArgs {
			t.Errorf("%d arguments", n)
		}
	}
	for src, want := range map[string]string{
		`a().b()?.c.d().await`: "b d 14", `a() + b()`: " 3", `a().b(`: " 3", "a()\n  .b::<T>(c)->d()": "b d 21", `a().b`: " 3",
	} {
		text := newCallText("rust", src)
		calls, end := text.chain(3)
		names := ""
		for _, c := range calls {
			names += c.name + " "
		}
		if got := strings.TrimSpace(names) + " " + string(rune('0'+end/10)) + string(rune('0'+end%10)); strings.ReplaceAll(got, " 0", " ") != want {
			t.Errorf("the chain of %q is %q, want %q", src, got, want)
		}
	}
	// Only a part of a long text is searched for names.
	far := strings.Repeat(" ", maxCallTail)
	text = newCallText("c", far+"a(b)")
	for c := range text.calls() {
		left := text.left
		if got := text.before(c); got != far[:60] || text.left != left-60 {
			t.Errorf("%d bytes in front of a call, which cost %d", len(got), left-text.left)
		}
	}
	if near, late := handlerName(argument{plain: "c(&A::b)"}), handlerName(argument{plain: "c(" + far + "&A::b)"}); near != "A@b" || late != "" {
		t.Errorf("handlers %q and %q", near, late)
	}
	// A bracket without its partner does not take the one of another.
	text = newCallText("c", "a(b[c); d{e(f} g(h)")
	pairs := []int{}
	for i, p := range text.pair {
		if p > 0 {
			pairs = append(pairs, i, int(p))
		}
	}
	if want := []int{1, 5, 3, 19, 9, 13, 11, 19, 16, 18}; !slices.Equal(pairs, want) {
		t.Errorf("pairs = %v, want %v", pairs, want)
	}
}

// A call holds the text of all that is nested in it, and a chain the calls behind it. The
// reader stops before it has looked at the same text too often.
func TestCallsOfHostileSource(t *testing.T) {
	const n = 40_000
	for _, tc := range []struct {
		text     func(lang, code string) *callText
		src      string
		from, to int
	}{
		{newCallText, strings.Repeat("a(b, ", n), maxLooksPerByte, maxLooksPerByte + 2},
		{newCallText, "a()" + strings.Repeat(".a(b)", n), maxLooksPerByte, 2 * maxLooksPerByte},
		{newCallText, strings.Repeat("a(b);", n), n, n},
		{newLineText, strings.Repeat("a(b, ", n), 1, 1},
		{newLineText, strings.Repeat("a(b);", n), n, n},
	} {
		text := tc.text("c", tc.src)
		read := 0
		for c := range text.calls() {
			args := text.args(c)
			if chain, _ := text.chain(c.close + 1); len(args)+len(chain) > 0 {
				read++
			}
		}
		if read < tc.from || read > tc.to {
			t.Errorf("%d calls of %.20q were read, want %d to %d", read, tc.src, tc.from, tc.to)
		}
	}
}

// A path that is too long is no path, and one call gives no more routes than a file may
// have.
func TestNativeLimits(t *testing.T) {
	long := strings.Repeat("a", maxRoutePath)
	many := func(s string) string { return strings.Repeat(s+"\n", maxFileRoutes) }
	for _, tc := range []struct {
		file, src string
		want      []string
	}{
		{"a.cpp", `ENDPOINT("GET", "/` + long + `", a) {}` + "\n" + `ENDPOINT("GET", "/b", c) {}`, []string{"2 GET /b c unknown"}},
		{"a.cpp", `svr.Get("/` + long + `", a);` + "\n" + `svr.Get("/b", c);`, []string{"2 GET /b c unknown"}},
		{"a.rs", `Router::new().route("/` + long + `", get(a)).route("/b", get(c));`, []string{"1 GET /b c unknown"}},
		{"a.rs", `Router::new().nest("/` + long + `", Router::new().route("/b", get(a)))` + "\n" + `.nest("/b", Router::new().route("/c", get(d)));`, []string{"2 GET /b/c d unknown"}},
		{"a.rs", `warp::path!("a"` + many(" / b") + `).map(a); warp::path!("b" / c).map(d);`, []string{"2001 ANY /b/{param} d unknown param"}},
		{"a.rs", `warp::path("a")` + many(".and(warp::path(\"b\"))") + `.map(a); warp::path("b").map(d);`, []string{"2001 ANY /b d unknown"}},
		// Many guards are not all read, but they stay guards.
		{"a.rs", `warp::path("a")` + many(".and(auth())") + `.map(b);`, []string{"1 ANY /a b protected"}},
		{"a.rs", `Router::new().route("/a", get(b)` + many(".layer(auth)") + `);`, []string{"1 GET /a b protected"}},
		{"a.rs", `warp::path("a")` + many(".and(b())") + `.and(auth()).map(c);`, []string{"1 ANY /a c unknown"}},
		{"a.rs", `Router::new().route("/a", get(b)` + many(".layer(c)") + `.layer(auth));`, []string{"1 GET /a b unknown"}},
		{"a.cpp", `CROW_ROUTE(app, "/a")` + many(`.methods("GET"_method)`) + `([]() {});`, []string{"1 GET /a inline unknown"}},
	} {
		if got := scanned(tc.file, tc.src); !slices.Equal(got, tc.want) {
			t.Errorf("%s of %.60q: %q, want %q", tc.file, tc.src, got, tc.want)
		}
	}
	if n := len(cRoutes("a.cpp", nil, []string{`CROW_ROUTE(app, "/a")` + strings.Repeat(`.methods("GET"_method, "PUT"_method)`, 100) + `([]() {});`})); n != 200 {
		t.Errorf("%d routes of 200", n)
	}
	// Of many calls in calls only the first one tells what a variable holds.
	for calls, want := range map[int]string{1: "HTTP_A HTTP_A", 20: "HTTP_A "} {
		copies := strings.Repeat("strcpy(a, strcpy(b, ", calls) + `getenv("HTTP_A")` + strings.Repeat(")", 2*calls) + ";"
		sinks := ScanFile("a.c", copies+"\nsystem(a);\nsystem(b);\n").Sinks
		if sinks[0].Kind != SinkRCE || sinks[1].Kind != SinkRCE || sinks[0].Param+" "+sinks[1].Param != want {
			t.Errorf("%d calls: %+v, want %q", calls, sinks, want)
		}
	}
	// Handlers in handlers hold the same text many times. It is not read again for each.
	nested := strings.Repeat(`svr.Get("/a", [](const Request& a, Response& b) { auth(a);`+"\n", 60) + strings.Repeat("});", 60)
	if routes := ScanFile("a.cpp", nested).Routes; len(routes) != 60 || routes[0].AuthHint != AuthHintProtected || routes[59].AuthHint != "unknown" {
		t.Errorf("%d routes, the first %+v, the last %+v", len(routes), routes[0], routes[len(routes)-1])
	}
	if fillsHole(nil) {
		t.Error("arguments that were not read fill a hole")
	}
	for file, unit := range map[string]string{
		"a.cpp": `CROW_ROUTE(app, "/a").methods("GET"_method, "PUT"_method, "POST"_method)([]() {});`,
		"a.rs":  `a.route("/a", get(b).put(c).post(d));`,
		"b.rs":  `#[route("/a", method = "GET", method = "PUT", method = "POST")] fn a() {}`,
	} {
		if n := len(ScanFile(file, many(unit)).Routes); n != maxFileRoutes {
			t.Errorf("%s: %d routes", file, n)
		}
	}
}

// A large file is read to its end when nothing is wrong with it.
func TestLargeFiles(t *testing.T) {
	for file, unit := range map[string]string{
		"a.cpp": "svr.Get(\"/items/%03d\", [&store](const httplib::Request &req, httplib::Response &res) {\n    auto id = req.get_param_value(\"id\");\n    if (id.empty()) {\n        res.set_content(render(store.find(id), layout(\"error\")), \"text/html\");\n        return;\n    }\n    res.set_content(render(store.find(id), layout(\"item\")), \"text/html\");\n});\n",
		"a.rs":  "async fn item_%d(Path(id): Path<String>, State(store): State<Store>) -> impl IntoResponse {\n    match store.find(&id).await {\n        Some(item) => Html(render(&item, layout(\"item\"))).into_response(),\n        None => (StatusCode::NOT_FOUND, Html(render(&id, layout(\"error\")))).into_response(),\n    }\n}\nfn r%[1]d() { Router::new().route(\"/items/%03[1]d\", get(item_%[1]d)); }\n",
	} {
		var src strings.Builder
		n := 0
		for ; src.Len() < hostileSize && n < 1000; n++ {
			fmt.Fprintf(&src, unit, n)
		}
		if routes := ScanFile(file, src.String()).Routes; len(routes) != n || routes[n-1].Path != fmt.Sprintf("/items/%03d", n-1) {
			t.Errorf("%s: %d routes of %d in %d bytes", file, len(routes), n, src.Len())
		}
	}
}

func TestTextOf(t *testing.T) {
	for src, want := range map[string]string{
		`"/a"`: "/a", `R"(/a/(\d+))"`: `/a/(\d+)`, `R"x(/a")x"`: `/a"`, `u8"/a"`: "/a", `r"/a"`: "/a", `r#"/"a"#`: `/"a`, `b"/a"`: "/a", `""`: "", `"a\"b"`: `a\"b`,
		`"POST"_method`: "POST", `"/a" + b`: "-", `a`: "-", `f("/a")`: "-", `"a", "b"`: "-", `"a" "b"`: "-", ``: "-",
		`R"(/a)" R"(/b)"`: "-", `r"/a" r"/b"`: "-",
	} {
		lang := "cpp"
		if src[:min(1, len(src))] == "r" || strings.HasPrefix(src, `b"`) {
			lang = "rust"
		}
		got, ok := textOf(argument{src, Mask(lang, src, true)})
		if !ok {
			got = "-"
		}
		if got != want {
			t.Errorf("%s is %q, want %q", src, got, want)
		}
	}
}

func TestStatements(t *testing.T) {
	for name, tc := range map[string]struct{ src, want string }{
		"arguments":    {"a(b,\n\n  c, /* d */\n  e);\nf();", "a(b, c, e);||||f();"},
		"operators":    {"a =\n  b\n  + c\n  << \"d\"\n  \"e\";\nf\ng", `a = b + c << "d" "e";|||||f|g`},
		"a chain":      {"a()\n  .b()\n  .c(|| {\n  d\n})\n  .route(e)\n", "a() .b()||  .c(|| {|  d|})|  .route(e)|"},
		"a body":       {"int\nf(int a)\n{\n  b(\n  );\n}\n", "int f(int a) {|||  b( );||}|"},
		"else":         {"if (a) {\n} else if (b)\n{\n}\nelse\n{\n}", "if (a) {  |  else if (b) {||}|else {||}"},
		"initializers": {"A::A()\n  : a(1),\n  b(2)\n{\n}\nx,\ny", "A::A() : a(1), b(2) {||||}|x,|y"},
		"text":         {"a = R\"(\n b;\n {c)\";\nd;", `a = R"( b; {c)";|||d;`},
		"open to the end": {"a(\n" + strings.Repeat("b,\n", maxStatementLines) + "c)", "a(" + strings.Repeat(" b,", maxStatementLines-1) +
			strings.Repeat("|", maxStatementLines) + "b,|c)"},
		"long lines": {"a(" + strings.Repeat("b", maxCodeLineBytes-3) + "\nc)", "a(" + strings.Repeat("b", maxCodeLineBytes-3) + "|c)"},
	} {
		code := strings.Split(Mask("cpp", tc.src, false), "\n")
		plain := strings.Split(Mask("cpp", tc.src, true), "\n")
		got, shape := joinStatements(code, plain)
		if strings.Join(got, "|") != tc.want {
			t.Errorf("%s:\n%s\nwant\n%s", name, strings.Join(got, "|"), tc.want)
		}
		for i := range got {
			if len(got[i]) != len(shape[i]) {
				t.Errorf("%s: line %d has two lengths: %q and %q", name, i, got[i], shape[i])
			}
		}
	}
	// The rest of a text that is too long is no code.
	src := "R\"(\n" + strings.Repeat("b(\n", 2*maxStatementLines) + " c)\"; d(e);"
	got, _ := joinStatements(strings.Split(src, "\n"), strings.Split(Mask("cpp", src, true), "\n"))
	if rest := strings.Join(got[1:], ""); strings.Contains(rest, "b(") || !strings.HasSuffix(rest, "; d(e);") {
		t.Errorf("a long text: %q", got)
	}
}

// The words of C, C++ and Rust, with ^ for a blank. See TestRandomSource.
var nativeTokens = words(`( ) [ ] { } < > , ; : :: . -> ! | || & * + << = == ? " ' \ // /* */ # #if #if^0 #endif #define R"( )" r#" "# #[ #[get("/a")] #[cfg(test)] #[test] fn unsafe where impl ` +
	`a b() url if else else^if return "/a" "%s" "SELECT^a^FROM^b" main( strcmp(url system( snprintf( strcpy( memcpy( malloc( printf( getenv("HTTP_A") CROW_ROUTE(app, .methods( METHOD_ADD(A::b, PATH_ADD( ENDPOINT("GET", svr.Get( ` +
	`registerHandler( MHD_Connection HttpRequestPtr HttpResponsePtr namespace class struct^file_operations .route( .nest( get( Router::new() web::scope( .service( .at( mount( routes![ warp::path( warp::path!( .and( .map( format!( Command::new( .arg( .join( Path::new( ` +
	`ptr::read( let Some( Ok( path.into_inner() Query< fuzz_target!( Listener accept( lambda_run( service_fn( Blueprint^b("c"); mg_match(uri, target() == strcmp(url,^"/a")^==^0`)

var nativeShapes = []string{
	`svr.Get("/a", `, `svr.Get("/a", b); `, "svr.Get(\"/a\", b);\n", `CROW_ROUTE(app, "/<int>")`, "CROW_ROUTE(app, \"/<int>\")([](int a) {\n", "METHOD_ADD(A::b, \"/c\", Get);\n", "namespace a {\n", "namespace a { class A { PATH_ADD(\"/a\"); ",
	"if (strcmp(url, \"/a\") == 0) {\n", "void f(struct MHD_Connection *c) { if (!strcmp(url, \"/a\")) a(); }\n", `if (`, "a() ", "a():", "a(){", "a(b,", "a::", "a<b>::", "::<", "a::<b>(", ".a(", ".a()", "->a()", "a\n", " \n", "(\n", "(a,\n",
	"strcpy(a, ", "strcpy(a, b);\n", "strcpy(a, b);", "malloc(a*", "malloc(a*b+", "snprintf(a, b, \"%s\", c);\n", "snprintf(a, b, \"SELECT a FROM b %s\", ", "sscanf(a, b, c, ", "system(\"a\"); ", "a << b << \n", "\"SELECT a\"\n", "int f(int a)\n",
	"#if 0\n", "#define a \\\n", "#define a b(c) \\\n", "} else {\n", "else\n", "__a(", "getenv(\"QUERY_STRING\");", "struct file_operations a = {", ".a = b,\n", "accept(a, b, c);\n", "main() {", "visibility(\"default\") a() {}\n",
	"#[get(\"/a\")]\n", "#[get(\"/a\")]\nfn a() {}\n", "#[get(\"/a\")] #[a] ", "#[", "#[cfg(test)]\n", "#[test]\nfn a() {\n", "fn a<", "fn a()", "fn a(", "fn ", "fn a() {}\n", "Router::new()", "Router::new().route(\"/a\", get(b))", "\n.route(\"/a\", get(b).post(c))", ".route(\"/a\", ",
	".nest(\"/a\", ", ".nest(\"/a\", b)", "let a = Router::new().nest(\"/a\", a);\n", "web::scope(\"/a\").service(", "web::scope(\"/a\").service(a).", "web::resource(\"/a\").route(", ".service(a)", "mount(\"/a\", routes![a, b])", "warp::path(\"a\")", "warp::path(\"a\").and(", "warp::path(\"a\").and(b()).", "warp::path!(a / ",
	"unsafe {", "unsafe { ptr::read(a) }\n", "unsafe fn ", "ptr::read(a);", "Command::new(\"sh\").arg(\"-c\")", "Command::new(\"sh\")\n.arg(\"a\")\n", "format!(\"SELECT a FROM {}\", ", "|a|", "|", "let (a, b) = path.", "Query(a): ", "a: Query<b>, ", "Path::new(a).join(b)", "client.get(url)", "#[no_mangle]\n", "impl a for ", "where\n",
	// Calls in calls, with their text in each of them.
	"svr.Get(\"/a\", [](const Request& a, Response& b) {\n", "Routes::Get(router, \"/a\", b();\n", "CROW_ROUTE(app, \"/a\").methods(", "registerHandler(\"/a\", b, ", "void f(struct MHD_Connection *c, strcmp(url, ",
	".at(\"/a\").get(b)\n", "#[route(\"/a\", GET, ", "warp::path!(\"a\" / ", "web::scope(\"/a\").service(\n", "lambda_runtime::run(",
}

func TestNativeHostileSource(t *testing.T) {
	for i, unit := range nativeShapes {
		if slowdown > 1 && i%8 != 0 && i < len(nativeShapes)-10 {
			continue
		}
		src := strings.Repeat(unit, hostileSize/len(unit))
		for _, name := range []string{"a.cpp", "a.rs"} {
			inTime(t, name, unit, func() {
				ScanFile(name, src+"\nchar *password = \"correct-horse-battery\";\nlet password = \"correct-horse-battery\";\n")
			})
		}
	}
}
