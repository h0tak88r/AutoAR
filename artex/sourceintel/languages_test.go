package sourceintel

import (
	"encoding/json"
	"fmt"
	"maps"
	"math/rand/v2"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// withLanguage replaces what is known of a language for one test, so that the tests here
// do not depend on what the files lang_*.go look for.
func withLanguage(t *testing.T, name string, change func(l *language)) {
	t.Helper()
	old := moreLanguages[name]
	l := old
	change(&l)
	moreLanguages[name] = l
	t.Cleanup(func() { moreLanguages[name] = old })
}

func matchSinks(kind, pattern string) func(string) []lineSink {
	re := regexp.MustCompile(pattern)
	return func(line string) []lineSink {
		if m := re.FindString(line); m != "" {
			return []lineSink{{kind, m}}
		}
		return nil
	}
}

func matchEntries(kind, pattern string) func(string, []string) []Entrypoint {
	re := regexp.MustCompile(pattern)
	return func(rel string, code []string) []Entrypoint {
		var out []Entrypoint
		for i, line := range code {
			if m := re.FindStringSubmatch(line); m != nil {
				out = append(out, Entrypoint{Kind: kind, Name: m[1], File: rel, Line: i + 1})
			}
		}
		return out
	}
}

func matchRoutes(pattern string) func(string, []string, []string) []SourceRoute {
	re := regexp.MustCompile(pattern)
	return func(rel string, lines, code []string) []SourceRoute {
		var out []SourceRoute
		for i, line := range code {
			if m := re.FindStringSubmatch(line); m != nil {
				out = append(out, SourceRoute{Method: "GET", Path: m[1], File: rel, Line: i + 1, Handler: m[2], AuthHint: AuthHintUnknown})
			}
		}
		return out
	}
}

func TestLanguageOf(t *testing.T) {
	for name, want := range map[string]string{
		"a.go": "go", "a.py": "python", "a.JSX": "javascript", "a.mts": "typescript", "a.java": "java", "a.php": "php",
		"a.c": "c", "src/a.h": "c", "a.cc": "cpp", "a.cpp": "cpp", "a.CXX": "cpp", "a.c++": "cpp", "a.hh": "cpp", "a.hpp": "cpp", "a.hxx": "cpp", "a.h++": "cpp",
		"a.ipp": "cpp", "a.tpp": "cpp", "a.inl": "cpp", "a.rs": "rust", "a.cs": "csharp", "a.cshtml": "csharp", "a.razor": "csharp",
		"a.rb": "ruby", "a.rake": "ruby", "config.ru": "ruby", "a.html.erb": "ruby", "a.txt": "", "rb": "", "": "",
	} {
		if got := LanguageOf(name); got != want {
			t.Errorf("%q is %q, want %q", name, got, want)
		}
	}
	seen := map[string]string{}
	for lang, l := range moreLanguages {
		for _, ext := range l.exts {
			if seen[ext] != "" || LanguageOf("a"+ext) != lang {
				t.Errorf("%s is one of %s, of %s and of %s", ext, lang, seen[ext], LanguageOf("a"+ext))
			}
			seen[ext] = lang
		}
	}
}

func TestLanguageOfHeader(t *testing.T) {
	for src, want := range map[string]string{
		"int a(void);": "c", "": "c", "struct a { int class_; };\n#define X(a) public_a": "c",
		"namespace a {\nint b();\n}": "cpp", "namespace a::b\n{": "cpp", "namespace {": "cpp", "template<typename T> T a();": "cpp", "template <class T>": "cpp",
		"class A {\n};": "cpp", "class A : B {": "cpp", "class API A final\n  : public B": "cpp", "struct A {\n public:\n  int b;\n};": "cpp",
		"/* a class A { */ int a;": "c", "// namespace a {\n": "c", "char *a = \"public: template<\";": "c",
	} {
		if got := LanguageOfFile("a/b.h", src); got != want {
			t.Errorf("%q is %q, want %q", src, got, want)
		}
	}
	if got := LanguageOfFile("a.c", "class A {"); got != "c" {
		t.Errorf("a.c is %q", got)
	}
	src := "class A {\n public:\n  void b() { strcpy(c, d); }\n};\n"
	withLanguage(t, "cpp", func(l *language) { l.sinks = matchSinks(SinkMemorySafety, `strcpy`) })
	withLanguage(t, "c", func(l *language) { l.sinks = nil })
	s := extractFiles(t, map[string]string{"a.h": src})
	if !slices.Equal(s.Languages, []string{"cpp"}) || len(s.Sinks) != 1 {
		t.Errorf("the walk found %v and %+v", s.Languages, s.Sinks)
	}
	if f := ScanFile("a.h", src); f.Language != "cpp" || len(f.Sinks) != 1 {
		t.Errorf("one file: %+v", f)
	}
}

var scannedFiles = map[string]string{
	"app/a.py":   "@app.route('/a/<id>')\n@login_required\ndef a(id):\n    os.system(id)\n    db.execute('SELECT a FROM b WHERE c = %s' % id)\n",
	"b.js":       "app.get('/b', (req, res) => {\n  exec(req.query.c);\n});\n// eval(a)\n",
	"c.go":       "http.HandleFunc(\"/c\", c)\nfunc c() { exec.Command(d) }\n",
	"D.java":     "@GetMapping(\"/d\")\npublic String d(@RequestParam String e) {\n  Runtime.getRuntime().exec(e);\n}\n",
	"e.php":      "<?php\nsystem($_GET['a']);\n",
	"f.c":        "int main(void) {\n  /* system(a) */\n  system(b);\n  system(b); // twice\n}\nint route_f(void) { return 0; }\n",
	"g/h.rb":     "get '/g/:id', to: 'g'\ndef g\n  system(b)\nend\ndef main_h\nend\n",
	"empty.rs":   "",
	"windows.cs": "class A {\r\n  public void B(string c) {\r\n    system(c); // d\r\n  }\r\n}\r\n",
	"notes.txt":  "system(a)",
}

func TestScanFileFindsWhatTheWalkFinds(t *testing.T) {
	for _, lang := range slices.Collect(maps.Keys(moreLanguages)) {
		withLanguage(t, lang, func(l *language) {
			l.routes = matchRoutes(`^get '([^']+)', to: '(\w+)'`)
			l.sinks = matchSinks(SinkRCE, `\bsystem\(`)
			l.entries = matchEntries(EntryMain, `\b(main\w*)`)
		})
	}
	for name, src := range scannedFiles {
		want := extractFiles(t, map[string]string{name: src})
		got := ScanFile(name, src)
		if !reflect.DeepEqual(got.Routes, want.Routes) || !reflect.DeepEqual(got.Sinks, want.Sinks) || !reflect.DeepEqual(got.Entrypoints, want.Entrypoints) {
			t.Errorf("%s: one file has\n%+v\nthe walk found\n%+v\n%+v\n%+v", name, got, want.Routes, want.Sinks, want.Entrypoints)
		}
		if got.Language != strings.Join(want.Languages, " ") {
			t.Errorf("%s is %q, the walk found %q", name, got.Language, want.Languages)
		}
		if known := name != "notes.txt" && name != "empty.rs"; known != (len(got.Routes)+len(got.Sinks) > 0) {
			t.Errorf("%s: %+v", name, got)
		}
	}
	f := ScanFile("./f.c", scannedFiles["f.c"])
	if len(f.Sinks) != 2 || f.Sinks[0].Line != 3 || f.Sinks[1].Snippet != "system(b);" || f.Sinks[0].File != "f.c" || f.Sinks[0].Function != "main" {
		t.Errorf("f.c: %+v", f.Sinks)
	}
	if len(f.Entrypoints) != 1 || f.Entrypoints[0] != (Entrypoint{EntryMain, "main", "f.c", 1}) {
		t.Errorf("f.c: %+v", f.Entrypoints)
	}
	h := ScanFile("g/h.rb", scannedFiles["g/h.rb"])
	if len(h.Routes) != 1 || !slices.Equal(h.Routes[0].Params, []string{"id"}) || !slices.Contains(h.Routes[0].RiskHints, "injection") {
		t.Errorf("g/h.rb: %+v", h.Routes)
	}

	for name, src := range map[string]string{"binary": "a\x00" + scannedFiles["f.c"], "large": scannedFiles["f.c"] + strings.Repeat("\n", DefaultMaxFileBytes)} {
		if got := ScanFile("f.c", src); !reflect.DeepEqual(got, FileScan{}) {
			t.Errorf("%s: %+v", name, got)
		}
	}
	many := strings.Repeat("system(a);\n", DefaultMaxSinks+5)
	if got := ScanFile("f.c", many); len(got.Sinks) != DefaultMaxSinks+5 {
		t.Errorf("%d calls in one file", len(got.Sinks))
	}
}

// What stands behind the limits of the languages with a file of their own is not looked at.
func TestPartialScan(t *testing.T) {
	line := strings.Repeat("a", maxCodeLineBytes)
	for _, tc := range []struct {
		name, file, src string
		want            bool
	}{
		{"nothing cut", "a.rs", line + strings.Repeat("\n", maxCodeLines-1), false},
		{"a line", "a.rs", "\n" + line + "a\n", true},
		{"lines", "a.rs", strings.Repeat("\n", maxCodeLines), true},
		{"most routes", "a.rb", "require 'sinatra'\n" + strings.Repeat("get('/a') {}\n", maxFileRoutes-1), false},
		{"routes", "a.rb", "require 'sinatra'\n" + strings.Repeat("get('/a') {}\n", maxFileRoutes), true},
		{"go", "a.go", line + "a" + strings.Repeat("\n", maxCodeLines), false},
	} {
		if got := ScanFile(tc.file, tc.src).Partial; got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
}

// A line of a form feed or a no-break space alone is empty.
func TestScanOfOddSpace(t *testing.T) {
	for _, space := range []string{"\f", "\v", "\u0085", "\u00a0", " \f\t"} {
		for _, file := range []string{"a.c", "a.cpp", "a.rs", "a.cs", "a.rb"} {
			scan := ScanFile(file, "int a = b /\n"+space+"\nc;\nvoid f(char *a) {\n\tsystem(a);\n}\n")
			if file == "a.c" && (len(scan.Sinks) != 1 || scan.Sinks[0].Line != 5) {
				t.Errorf("%q: %+v", space, scan)
			}
		}
		if scan := ScanFile("a.c", "int a ="+space+"\n\tsystem(b);\n"); len(scan.Sinks) != 1 || scan.Sinks[0].Line != 1 {
			t.Errorf("%q at the end of a line: %+v", space, scan)
		}
	}
	// So is one with nothing but the text of a string.
	for file, src := range map[string]string{
		"a.rs":  "const A: &str = \"\n\rtext\n\";\nfn f(q: &str) { Command::new(q); }\n",
		"a.cpp": "auto a = R\"(\n\rtext\n)\";\nvoid f(char *q) { system(q); }\n",
		"a.cs":  "var a = @\"\n\rtext\n\";\nvoid F(string q) { Process.Start(q); }\n",
		"a.rb":  "a = \"\n\rtext\n\"\nsystem(q)\n",
	} {
		if scan := ScanFile(file, src); len(scan.Sinks) != 1 {
			t.Errorf("%s: %+v", file, scan)
		}
	}
}

// A reader that fails on what a file holds costs this file.
func TestFailureOfAReader(t *testing.T) {
	withLanguage(t, "rust", func(l *language) {
		l.routes = func(_ string, lines, _ []string) []SourceRoute { return []SourceRoute{{Path: lines[len(lines)]}} }
	})
	s := extractFiles(t, map[string]string{"a.c": "system(a);\n", "b.rs": "unsafe { ptr::read(a) }\n", "c.cs": "Process.Start(a);\n"})
	if len(s.Sinks) != 2 || s.Sinks[0].File != "a.c" || s.Sinks[1].File != "c.cs" || s.Stats.FilesSkipped != 1 {
		t.Errorf("%+v, %d files skipped", s.Sinks, s.Stats.FilesSkipped)
	}
}

// A language that looks for nothing yet has its secrets, and nothing of the patterns
// for the web languages.
func TestLanguageWithoutPatterns(t *testing.T) {
	for lang, l := range moreLanguages {
		withLanguage(t, lang, func(l *language) { *l = language{exts: l.exts} })
		src := "password = \"correct-horse-battery\"\nredirect(a);\nx.innerHTML = a;\n*b = a;\nif (c) {\n"
		got := ScanFile("a"+l.exts[0], src)
		if len(got.Sinks) != 1 || got.Sinks[0].Kind != SinkHardcodedSecret || got.Sinks[0].Line != 1 || strings.Contains(got.Sinks[0].Snippet, "horse") || got.Routes != nil || got.Entrypoints != nil {
			t.Errorf("%s: %+v", lang, got)
		}
	}
}

func TestLinesAreCut(t *testing.T) {
	longest, most := 0, 0
	note := func(lines ...string) {
		most = max(most, len(lines))
		for _, line := range lines {
			longest = max(longest, len(line))
		}
	}
	withLanguage(t, "rust", func(l *language) {
		l.routes = func(_ string, lines, code []string) []SourceRoute {
			note(lines...)
			if len(lines) != len(code) {
				t.Errorf("%d lines and %d without comments", len(lines), len(code))
			}
			return nil
		}
		l.entries = func(_ string, code []string) []Entrypoint { note(code...); return nil }
		l.sinks = func(line string) []lineSink {
			note(line)
			if strings.Contains(line, "run(") {
				return []lineSink{{SinkRCE, "run"}}
			}
			return nil
		}
	})
	// The string that starts before the cut ends behind it.
	src := "run(a);\n" + strings.Repeat(" ", maxCodeLineBytes-10) + "\"" + strings.Repeat("b", 100) + "\" run(c);\nfn d() {\nrun(e); // run(f)\n}\n// run(g)\n"
	got := ScanFile("a.rs", src)
	if len(got.Sinks) != 2 || got.Sinks[1].Line != 4 || got.Sinks[1].Function != "d" || longest != maxCodeLineBytes {
		t.Errorf("%+v, longest line %d", got.Sinks, longest)
	}
	got = ScanFile("a.rs", strings.Repeat("\n", maxCodeLines-1)+"run(a);\nrun(b);\n")
	if len(got.Sinks) != 1 || got.Sinks[0].Line != maxCodeLines || most != maxCodeLines {
		t.Errorf("%+v, %d lines", got.Sinks, most)
	}
}

func TestEntrypoints(t *testing.T) {
	withLanguage(t, "c", func(l *language) { l.entries = matchEntries(EntryExported, `^EXPORT (\w+)`) })
	files := map[string]string{"b.c": "EXPORT b2\nEXPORT b1\n", "a.c": "\nEXPORT a // EXPORT c\n// EXPORT d\n", "c.py": "EXPORT e\n"}
	s := extractFiles(t, files)
	want := []Entrypoint{{EntryExported, "a", "a.c", 2}, {EntryExported, "b2", "b.c", 1}, {EntryExported, "b1", "b.c", 2}}
	if !slices.Equal(s.Entrypoints, want) || s.Stats.EntrypointsTruncated {
		t.Errorf("entry points = %+v, stats = %+v", s.Entrypoints, s.Stats)
	}
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"entrypoints":[{"kind":"exported","name":"a","file":"a.c","line":2},`) || strings.Contains(string(raw), "truncated") {
		t.Errorf("document: %s", raw)
	}
	back, err := ParseSurfaceJSON(raw)
	if err != nil || !slices.Equal(back.Entrypoints, want) || back.SurfaceHash() != s.SurfaceHash() {
		t.Errorf("read back: %+v %v", back, err)
	}

	m := extractFiles(t, map[string]string{"web/app.wasm.map": `{"sources":["src/a.c"],"sourcesContent":["EXPORT f\n"]}`})
	if !slices.Equal(m.Entrypoints, []Entrypoint{{EntryExported, "f", "web/app.wasm.map#src/a.c", 1}}) {
		t.Errorf("entry points in a source map = %+v", m.Entrypoints)
	}

	files["a.c"] = strings.Repeat("EXPORT x\n", maxEntrypoints-1)
	s = extractFiles(t, files)
	if n := len(s.Entrypoints); n != maxEntrypoints || !s.Stats.EntrypointsTruncated || s.Entrypoints[n-1] != want[1] || s.Entrypoints[n-2].Line != maxEntrypoints-1 {
		t.Errorf("%d entry points, the last %+v, stats = %+v", len(s.Entrypoints), s.Entrypoints[len(s.Entrypoints)-1], s.Stats)
	}
	if raw, _ := json.Marshal(s); !strings.Contains(string(raw), `"entrypoints_truncated":true`) {
		t.Error("the document does not tell that entry points are missing")
	}
}

func TestEntrypointsOfADocument(t *testing.T) {
	parse := func(entries string) *Surface {
		t.Helper()
		s, err := ParseSurfaceJSON([]byte(`{"schema":"` + SchemaVersion + `","entrypoints":[` + entries + `]}`))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	var known []string
	for _, kind := range []string{EntryMain, EntryExported, EntryJNI, EntryFuzzTarget, EntryNetwork, EntryKernel, EntryJob, EntryServerless} {
		known = append(known, `{"kind":"`+kind+`","name":"a","file":"a.c","line":1}`)
	}
	if s := parse(strings.Join(known, ",")); len(s.Entrypoints) != 8 {
		t.Errorf("known kinds: %+v", s.Entrypoints)
	}
	secret := "AKIA" + "IOSFODNN7EXAMPLE"
	s := parse(`{"kind":" JNI ","name":"b\u0000 ` + secret + `","file":".\\a\\` + secret + `.c","line":-4},{"kind":"route","name":"c"},{"kind":"","name":"d"},
		{"kind":"job","name":"` + strings.Repeat("e", 500) + `","file":"b.c","line":1},{"kind":"job","name":"f","file":"b.c","line":1},{"kind":"job","name":"f","file":"b.c","line":1}`)
	want := []Entrypoint{{EntryJNI, "b [REDACTED]", "a/[REDACTED].c", 0}, {EntryJob, strings.Repeat("e", maxFunctionName-3) + "...", "b.c", 1}, {EntryJob, "f", "b.c", 1}}
	if !slices.Equal(s.Entrypoints, want) {
		t.Errorf("entry points = %+v, want %+v", s.Entrypoints, want)
	}
	many := make([]string, maxEntrypoints+1)
	for i := range many {
		many[i] = fmt.Sprintf(`{"kind":"main","name":"a","file":"a.c","line":%d}`, len(many)-i)
	}
	if s := parse(strings.Join(many, ",")); len(s.Entrypoints) != maxEntrypoints || s.Entrypoints[0].Line != 1 || !s.Stats.EntrypointsTruncated {
		t.Errorf("%d entry points, stats = %+v", len(s.Entrypoints), s.Stats)
	}
}

// A surface without entry points keeps the hash it always had. The one here is written
// down from the encoding.
func TestSurfaceHashWithEntrypoints(t *testing.T) {
	s := &Surface{
		Schema: SchemaVersion,
		Routes: []SourceRoute{{Method: "GET", Path: "/a/{id}", File: "a.py", Line: 3, Handler: "a", AuthHint: AuthHintUnknown, Params: []string{"id"}, RiskHints: []string{"idor_bola"}}},
		Sinks:  []SourceSink{{Kind: SinkRCE, File: "a.py", Line: 5, Symbol: "os_exec", Snippet: "os.system(id)"}},
	}
	const want = "12757c0b32667b0f4710f9f9747ea49c17bbee4a46892cab1396456ae3dbdfdd"
	if got := s.SurfaceHash(); got != want {
		t.Errorf("hash = %s, want %s", got, want)
	}
	seen := map[string]bool{want: true}
	for _, e := range []Entrypoint{{EntryMain, "a", "a.c", 1}, {EntryJob, "a", "a.c", 1}, {EntryMain, "b", "a.c", 1}, {EntryMain, "a", "b.c", 1}, {EntryMain, "a", "a.c", 2}} {
		s.Entrypoints = []Entrypoint{e}
		if h := s.SurfaceHash(); seen[h] {
			t.Errorf("%+v does not change the hash", e)
		} else {
			seen[h] = true
		}
	}
	two := []Entrypoint{{EntryMain, "a", "a.c", 1}, {EntryMain, "a", "b.c", 1}}
	s.Entrypoints = two
	hash := s.SurfaceHash()
	slices.Reverse(two)
	if s.SurfaceHash() != hash || two[0].File != "b.c" {
		t.Error("the order of the entry points is part of the hash, or the hash changes it")
	}
}

func TestMemorySafetySinks(t *testing.T) {
	for _, name := range []string{"memory_safety", " Buffer_Overflow", "format_string", "memory_corruption"} {
		if got := NormalizeSinkKind(name); got != SinkMemorySafety || !ValidSinkKind(got) {
			t.Errorf("%q becomes %q", name, got)
		}
	}
	src := strings.Repeat("strcpy(a, b);\n", DefaultMaxSinks+50) + strings.Repeat("system(a);\n", 3) + "query(a);\n"
	withLanguage(t, "c", func(l *language) {
		copies, runs, queries := matchSinks(SinkMemorySafety, `strcpy`), matchSinks(SinkRCE, `system`), matchSinks(SinkSQLi, `query`)
		l.sinks = func(line string) []lineSink { return slices.Concat(copies(line), runs(line), queries(line)) }
		l.routes = matchRoutes(`^route (\S+) (\w+)`)
	})
	s := extractFiles(t, map[string]string{"a.c": src, "b.c": "route /b/{id} b\nstrcpy(a, b);\n", "z.py": "os.system(request.args['a'])\n"})
	count := map[string]int{}
	for _, sk := range s.Sinks {
		count[sk.Kind]++
	}
	if len(s.Sinks) != DefaultMaxSinks || count[SinkRCE] != 4 || count[SinkSQLi] != 1 || count[SinkMemorySafety] != DefaultMaxSinks-5 || !s.Stats.SinksTruncated {
		t.Errorf("%d sinks: %v, stats = %+v", len(s.Sinks), count, s.Stats)
	}
	if s.Sinks[0].Kind != SinkRCE || s.Sinks[4].Kind != SinkSQLi || s.Sinks[5].Kind != SinkMemorySafety || s.Sinks[5].Line != 1 {
		t.Errorf("first sinks: %+v", s.Sinks[:6])
	}
	if len(s.Routes) != 1 || !slices.Equal(s.Routes[0].RiskHints, []string{"idor_bola", "injection", "native_code"}) {
		t.Errorf("routes = %+v", s.Routes)
	}
	one := extractFiles(t, map[string]string{"b.c": "route /b/{id} b\nstrcpy(a, b);\n"})
	if len(one.Sinks) != 1 || len(one.Leads()) != 0 {
		t.Errorf("sinks = %+v, leads = %q", one.Sinks, leadLines(one))
	}
}

// Functions, classes and request parameters are followed in the languages of
// moreLanguages by the same reader.
// A line only reaches the pattern of a secret when it has the fixed text of one.
func TestKindsOfSecrets(t *testing.T) {
	long := strings.Repeat("Ab3dE6gH9j", 4)
	want := map[string]string{"x := 1": "", "key = 'abcdefgh1'": "", "tokens = 'abcdefgh1'": "", "AKIA": "", "ghp_1 xoxb-1 AIza1 sk_live_1": "", "password = 'short'": ""}
	for kind, starts := range map[string]string{
		"aws_access_key": "AKIA ASIA", "github_token": "ghp_ gho_ ghu_ ghs_ ghr_ github_pat_", "stripe_key": "sk_live_ rk_live_ sk_test_ rk_test_",
		"slack_token": "xoxb- xoxp-", "google_api_key": "AIza",
	} {
		for _, start := range strings.Fields(starts) {
			text := long[:35]
			if kind == "aws_access_key" {
				text = strings.ToUpper(long[:16])
			}
			want["a("+start+text+")"] = kind
		}
	}
	for _, key := range strings.Fields("secret PASSWORD passwd pwd api_key APIKEY accessToken auth-token private_key clientSecret signing_key jwt_secret db_pass pa\u017f\u017fword api_\u212aey") {
		want[key+" = 'abcdefgh1'"] = strings.ToLower(key)
	}
	for line, kind := range want {
		if got, ok := detectHardcodedSecret(line); got != kind || ok != (kind != "") {
			t.Errorf("%q: %q %v, want %q", line, got, ok, kind)
		}
	}
}

func TestSinksInMoreLanguages(t *testing.T) {
	for name, tc := range map[string]struct {
		file, src string
		want      string // function (parameter) of each call of run
	}{
		"C": {"a.c", `static int
helper(int a);
char *run(const char *);
int first(const char *a, int b)
{
    if (a) { b = 1; }
    char open = '{';
    run(a);
}
int second(int a) { return 1; }
char *q = getparam("top");
struct s *third(void) {
    char *q = getparam("name"), *r;
    return run(q,
        run(1));
}
run(q);
`, "first () third (name) third () (top)"},
		"C++": {"a.cpp", `namespace a {
std::string Page::render(const std::string& x) {
    auto s = R"({ " )";
    std::string v = getparam("v");
    run(v + 1'000);
}
Page::Page() {
    run(1);
}
class Form {
    int size() const {
        run(2);
    }
};
}
`, "Page.render (v) Page.Page () Form.size ()"},
		"Rust": {"a.rs", `impl<'a> Page {
    pub async fn show(id: &'a str) -> String {
        let mut v: Vec<&'a str> = getparam("v");
        let c = '{';
        run(format!("{v} {{"));
    }
    fn new() -> Self {
        // }
        run(1);
    }
}
fn main() { run("getparam(v)"); }
`, "Page.show (v) Page.new () main ()"},
		"C#": {"a.cs", `namespace A
{
    public class PageController
    {
        public async Task<IActionResult> Show(string id)
        {
            string? v = getparam("v");
            var s = @"\"; run($"{v} {{ ""x""");
            v = "getparam";
            run(v);
        }
        private int Size => run(2);
    }
}
`, "PageController.Show (v) PageController.Show () ()"},
		"Ruby": {"a.rb", `class PagesController
  def show
    @v = getparam("v")
    data = allparams
    text = <<SQL
def no
  '
SQL
    run("a #{@v}")
    run(data["field"], data)
    run('#{@v}')
  rescue => e
    run(data)
  end

  def self.delete(id) # def other
    run(@v)
  end
  run(3)
end
`, "PagesController.show (v) PagesController.show (field) PagesController.show () PagesController.show () PagesController.delete () ()"},
	} {
		withLanguage(t, LanguageOf(tc.file), func(l *language) {
			l.statements = nil
			l.sinks = matchSinks(SinkRCE, `\brun\(`)
			l.classDecl = regexp.MustCompile(`^\s*(?:public\s+)?(?:class|impl(?:<[^>]*>)?)\s+(\w+)`)
			l.params = regexp.MustCompile(`\bgetparam\("(\w+)"\)`)
			l.bodies = regexp.MustCompile(`^\s*allparams$`)
		})
		var got []string
		for _, sk := range ScanFile(tc.file, tc.src).Sinks {
			if strings.HasSuffix(sk.Snippet, "*);") { // the prototype
				continue
			}
			got = append(got, strings.TrimSpace(fmt.Sprintf("%s (%s)", sk.Function, sk.Param)))
		}
		if strings.Join(got, " ") != tc.want {
			t.Errorf("%s: %s\nwant %s", name, strings.Join(got, " "), tc.want)
		}
	}
}

func TestLeadsInMoreLanguages(t *testing.T) {
	for _, lang := range []string{"rust", "csharp", "ruby"} {
		withLanguage(t, lang, func(l *language) {
			l.routes = matchRoutes(`route\("([^"]+)", (\w+)\)`)
			l.sinks = matchSinks(SinkRCE, `\brun\(`)
		})
	}
	checkLeads(t, extractFiles(t, map[string]string{
		"src/users/mod.rs":     "route(\"/{id}\", show)\nfn show(id: u32) {\n    run(id);\n}\n",
		"src/orders.rs":        "route(\"/{id}\", order)\nfn order(id: u32) {\n    run(id);\n}\n",
		"src/Program.rs":       "route(\"/{id}\", program)\nfn program(id: u32) {\n    run(id);\n}\n",
		"A/ShopEndpoints.cs":   "[route(\"/{key}\", Shop)]\npublic void Shop(int key) {\n    run(key);\n}\n",
		"config/routes.rb":     "route(\"/:slug\", page)\ndef page\n  run(slug)\nend\n",
		"test/orders_test.rb":  "run(1)\n",
		"spec/a.rb":            "route(\"/b\", b)\ndef b\n  run(b)\nend\n",
		"src/orders/routes.rb": "# route(\"/c\", c)\n",
	}),
		"rce GET /{id} (id) src/users/mod.rs:3 under users",
		"rce GET /{id} (id) src/orders.rs:3 under orders",
		"rce GET /{id} (id) src/Program.rs:3 under Program",
		"rce GET /{key} (key) A/ShopEndpoints.cs:3 under Shop",
		"rce GET /:slug () config/routes.rb:3",
	)
}

func TestHandlerRef(t *testing.T) {
	scan := ScanFile("a.py", "@app.get('/a')\ndef a():\n    pass\npath('b', views.b)\n")
	scan.Routes = append(scan.Routes, ScanFile("a.js", "\napp.get('/c', (req, res) => {});\n").Routes...)
	scan.Routes = append(scan.Routes, SourceRoute{Handler: "UsersController@show", Line: 9})
	want := []HandlerRef{{Name: "a", Line: 2}, {Owner: "views", Name: "b"}, {Name: "GET /c", Inline: true, Line: 2}, {Owner: "UsersController", Name: "show"}}
	var got []HandlerRef
	for _, r := range scan.Routes {
		got = append(got, r.HandlerRef())
	}
	if !slices.Equal(got, want) {
		t.Errorf("handlers = %+v, want %+v", got, want)
	}
}

func TestFirstPartyPath(t *testing.T) {
	withLanguage(t, "ruby", func(l *language) {
		l.testFile, l.generated = regexp.MustCompile(`_spec\.rb$`), regexp.MustCompile(`^schema\.rb$`)
	})
	for rel, want := range map[string]bool{
		"src/a.rs": true, "./lib/a.h": true, "app\\a.cs": true, "app/a.rb": true, "a.py": true, "app/spec.rb": true,
		"lib/a_spec.rb": false, "db/schema.rb": false, "lib/a_spec.rs": true, "vendor/a.rb": false, "tests/a.rs": false, "a_test.go": false, "a.md": false, "..\\node_modules\\a.js": false,
	} {
		if got := FirstPartyPath(rel); got != want {
			t.Errorf("%q: %v, want %v", rel, got, want)
		}
		if _, ok := FirstPartySource(rel, []byte("a\n")); ok != want {
			t.Errorf("%q: source %v, want %v", rel, ok, want)
		}
	}
	if !SkipDir("node_modules") || !SkipDir("vendor") || !SkipDir(".git") || SkipDir("src") || SkipDir(path.Join("src", "vendor")) {
		t.Error("the directories that are left out")
	}
}

// inTime runs what takes less than half a second for a file that is made to be slow, when
// the machine has nothing else to do. It may take three times as long, and has three tries.
func inTime(t *testing.T, file, unit string, run func()) {
	t.Helper()
	const most = 3 * 500 * time.Millisecond * slowdown
	took := most + 1
	for i := 0; i < 3 && took > most; i++ {
		start := time.Now()
		run()
		took = time.Since(start)
	}
	if took > most {
		t.Errorf("%s of %q took %v", file, unit[:min(len(unit), 60)], took)
	}
}

func TestScanFileOfHostileSource(t *testing.T) {
	for name, src := range hostileSources(hostileSize) {
		if slowdown > 1 && !slices.Contains([]string{"one line", `"`, "'", "{", "}", "/*", "<<~A\n", "`${", "int a() {\n", "a = \"", " def a("}, name) {
			continue
		}
		for lang, l := range moreLanguages {
			inTime(t, lang, name, func() { ScanFile("a"+l.exts[0], src+"\npassword = \"correct-horse-battery\"\n") })
		}
	}
}

// What was slow once: calls in calls on lines as long as a line of code may be, statements
// over many lines, and one call with a long chain or a long list behind it.
func TestSlowSource(t *testing.T) {
	fill := func(n int, units ...string) string {
		line := ""
		for _, u := range units {
			line += strings.Repeat(u, n/len(units)/len(u))
		}
		return line + "\n"
	}
	const long, mid = 3800, 130
	for i, tc := range []struct{ file, head, unit, end string }{
		{"a.cpp", "", fill(long, "strcpy(a, ", "a << b; "), ""},
		{"a.cpp", "", fill(long, `snprintf(a, b, "SELECT %s", `, "system( "), ""},
		{"a.cpp", "", fill(long, `Routes::Get(router, "/a", `, ") "), ""},
		{"a.cpp", "", fill(mid, "strcpy(a, ", "class A { "), ""},
		{"a.cpp", "", fill(mid, `std::string q = "SELECT a FROM b" + c; `, "a() +"), ""},
		{"a.cpp", "", fill(mid, "strcpy(a, ", `svr.Get("/a", [](const Request& a, Response& b) { `), ""},
		{"a.cpp", `CROW_ROUTE(app, "/a")`, fill(long, `.methods("GET"_method)`), "([]() {});\n"},
		{"a.cpp", "A::A(int b) : c(b)", fill(long, ", d(e)"), "{}\n"},
		{"a.rs", "", fill(long, ".get(b) "), ""},
		{"a.rs", "", fill(long, "Command::new(a) ", "unsafe { ptr::read(a) } "), ""},
		{"a.rs", "", fill(long, ") ", `web::scope("/a").service( `), ""},
		{"a.rs", "", fill(mid, "|a| ", "unsafe { ptr::read(a) } ", "+"), ""},
		{"a.rs", "", fill(long, `"a" `, `format!("SELECT a FROM {}", `), ""},
		{"a.rs", "", fill(long, "a.get(url) "), ""},
		{"a.rs", `warp::path!("a"`, fill(long, " / b"), ").map(c);\n"},
		{"a.rs", `warp::path("a")`, fill(long, ".and(b())"), ".map(c);\n"},
		{"a.rs", `warp::path("a")`, fill(long, `.and(warp::path("b"))`), ".map(c);\n"},
		{"a.rs", `Router::new().route("/a", get(b)`, fill(long, ".layer(c)"), ");\n"},
		{"a.cs", "", fill(long, `"SELECT a FROM b" + a `, "Html.Raw( "), ""},
		{"a.cs", "", fill(long, `app.MapGet("/a", `, `.MapGroup("/a") `), ""},
		{"a.cs", "[HttpGet(\"/a\")]\npublic int A(int a", fill(long, ", int b"), ") => 1;\n"},
		{"config/routes.rb", "", fill(long, "resources :a ", ":a, "), ""},
		{"app/controllers/a_controller.rb", "", fill(long, "render file: params[:a] ", "send_file(params[:a]) "), ""},
		{"a.rb", "", fill(long, `"SELECT a FROM b" + c `, `system("a #{b}") `), ""},
	} {
		if slowdown == 1 || i%3 == 0 {
			inTime(t, tc.file, tc.head+tc.unit, func() { ScanFile(tc.file, tc.head+strings.Repeat(tc.unit, hostileSize/len(tc.unit))+tc.end) })
		}
	}
}

// words returns what stands between the blanks of s, with a blank for each ^.
func words(s string) []string {
	return strings.Split(strings.ReplaceAll(strings.ReplaceAll(s, " ", "\n"), "^", " "), "\n")
}

// Whatever a file holds, nothing breaks, lines are lines of the file, and the same file
// gives the same answer. Some files end in the middle of a word.
func TestRandomSource(t *testing.T) {
	rnd := rand.New(rand.NewPCG(7, 3))
	native := slices.Concat(nativeTokens, nativeTokens, nativeShapes)
	csharp := slices.Concat(csharpTokens, csharpTokens, csharpShapes)
	ruby := slices.Concat(rubyTokens, rubyTokens, rubyShapes)
	for range 6_000 / slowdown {
		for _, tc := range []struct {
			file   string
			tokens []string
		}{
			{"a.c", native}, {"a.cpp", native}, {"a.hpp", native}, {"a.rs", native}, {"a.cs", csharp}, {"a.cshtml", csharp},
			{"a.rb", ruby}, {"config/routes.rb", ruby}, {"app/controllers/a_controller.rb", ruby}, {"a.erb", ruby},
		} {
			src := randomSource(rnd, tc.tokens)
			if rnd.IntN(2) == 0 {
				src = src[:rnd.IntN(len(src)+1)]
			}
			f := ScanFile(tc.file, src)
			lines := strings.Count(src, "\n") + 1
			for _, r := range f.Routes {
				if r.Line < 1 || r.Line > lines || !strings.HasPrefix(r.Path, "/") {
					t.Fatalf("%s: %q has the route %+v", tc.file, src, r)
				}
			}
			for _, s := range f.Sinks {
				if s.Line < 1 || s.Line > lines || s.Snippet == "" {
					t.Fatalf("%s: %q has the sink %+v", tc.file, src, s)
				}
			}
			for _, e := range f.Entrypoints {
				if e.Line < 1 || e.Line > lines {
					t.Fatalf("%s: %q has the entry point %+v", tc.file, src, e)
				}
			}
			if rnd.IntN(20) == 0 && !slices.Equal(scanned(tc.file, src), scanned(tc.file, src)) {
				t.Fatalf("%s: %q has two answers", tc.file, src)
			}
		}
	}
}

// Files in which every line is a sink, a secret or a route.
func TestScanFileOfManyFindings(t *testing.T) {
	const secret = "password = \"correct-horse-battery\"\n"
	for file, units := range map[string][]string{
		"a.c":              {"strcpy(a, b);\n", "strcpy(a, b); system(c); password = \"correct-horse-battery\";\n", "mg_set_request_handler(a, \"/a\", b, 0);\n"},
		"a.cpp":            {"std::string q = \"SELECT a FROM b\" + c;\n", "svr.Get(\"/a\", b);\n"},
		"a.rs":             {"unsafe { ptr::read(a) }\n", "let a = format!(\"SELECT b FROM {}\", c);\n", "\n.route(\"/a\", get(b).post(c))"},
		"a.cs":             {"a.CommandText = \"SELECT a FROM b\" + c;\n", "Process.Start(a);\n", "app.MapGet(\"/a\", a);\n"},
		"config/routes.rb": {"a.b = \"SELECT a FROM b\" + c\n", "system params[:a]\n", "resources :a, :b\n"},
	} {
		units, n := append(units, secret), hostileSize
		if slowdown > 1 {
			units, n = units[:1], 20*maxFileSinks
		}
		for _, unit := range units {
			src := strings.Repeat(unit, min(max(n/len(unit), maxFileSinks+1), maxCodeLines-1))
			var f FileScan
			inTime(t, file, unit, func() { f = ScanFile(file, src+secret) })
			count := map[string]int{}
			for _, s := range f.Sinks {
				count[s.Kind]++
			}
			most := 0
			for kind, n := range count {
				if most = max(most, n); n > maxFileSinks {
					t.Errorf("%s of %q has %d sinks of the kind %s", file, unit, n, kind)
				}
			}
			if len(f.Routes) > maxFileRoutes || max(most, len(f.Routes)) < maxFileSinks {
				t.Errorf("%s of %q: %d routes and %d sinks of one kind", file, unit, len(f.Routes), most)
			}
			if count[SinkHardcodedSecret] == 0 {
				t.Errorf("%s of %q: the secret behind them is lost", file, unit)
			}
		}
	}
	f := ScanFile("a.c", strings.Repeat("strcpy(a, b);\n", maxFileCalls)+"system(c);\n"+secret)
	if last := f.Sinks[len(f.Sinks)-1]; len(f.Sinks) != maxFileSinks+1 || last.Kind != SinkMemorySafety {
		t.Errorf("behind too many calls: %d sinks, the last is %+v", len(f.Sinks), last)
	}
	// The first six languages have none of these limits.
	call := "os.system(a)" + strings.Repeat(" # long", 40) + "\n"
	f = ScanFile("a.py", strings.Repeat(call, 2*maxFileSinks))
	if last := f.Sinks[len(f.Sinks)-1]; len(f.Sinks) != 2*maxFileSinks || !strings.HasPrefix(last.Snippet, "os.system(a) # long") {
		t.Errorf("Python: %d sinks, the last is %+v", len(f.Sinks), last)
	}
	line := "strcpy(a, b);" + strings.Repeat(" c();", 700) + "\n"
	f = ScanFile("a.c", strings.Repeat(line, 2*maxFileSnippets/len(line)))
	if first, last := f.Sinks[0], f.Sinks[len(f.Sinks)-1]; !strings.HasPrefix(first.Snippet, "strcpy(a, b); c();") || last.Snippet != "strcpy" {
		t.Errorf("on long lines the first sink is %+v, the last %+v", first, last)
	}
}

func BenchmarkScanFile(b *testing.B) {
	for _, ext := range []string{".go", ".py", ".js", ".java", ".php", ".c", ".cpp", ".rs", ".cs", ".rb"} {
		b.Run(ext[1:], func(b *testing.B) {
			var worst time.Duration
			slow := ""
			files := hostileSources(500 << 10)
			for b.Loop() {
				for name, src := range files {
					start := time.Now()
					ScanFile("a"+ext, src+"\npassword = \"correct-horse-battery\"\n")
					if took := time.Since(start); took > worst {
						worst, slow = took, name
					}
				}
			}
			b.Logf("%v for %q", worst, slow)
		})
	}
}
