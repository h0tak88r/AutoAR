package traffic

import (
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestRequestValues(t *testing.T) {
	list := func(x AccessExchange) string {
		values, complete := RequestValues(x)
		var out []string
		for _, v := range values {
			out = append(out, fmt.Sprintf("%s %s=%s", v.Place, v.Name, v.Value))
		}
		if !complete {
			out = append(out, "cut")
		}
		return strings.Join(out, "|")
	}
	headers := func(pairs ...string) (out []HARHeader) {
		for i := 0; i < len(pairs); i += 2 {
			out = append(out, HARHeader{Name: pairs[i], Value: pairs[i+1]})
		}
		return out
	}
	multipart := "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"../../a.jsp\"\r\n\r\nDATA\r\n--b--\r\n"
	const at = "https://app.test/a%2Fb/7?x=1%27+2&x=3&y"
	const path = "path 0=a/b|path 1=7|query x=1' 2|query x#2=3|query y="
	for name, tc := range map[string]struct {
		x    AccessExchange
		want string
	}{
		"address": {AccessExchange{URL: at}, path},
		"form": {AccessExchange{URL: "https://app.test", Body: []byte("a=%3Cb%3E&c=%zz"), Headers: headers("Content-Type", "application/x-www-form-urlencoded")},
			"path 0=|form a=<b>|form c=%zz|header content-type=application/x-www-form-urlencoded"},
		"form without a type": {AccessExchange{URL: "https://app.test/", Body: []byte("a=1")}, "path 0=|form a=1"},
		"json":                {AccessExchange{URL: "https://app.test/", Body: []byte(`{"b":["x",2],"a":{"c":"y"}}`)}, "path 0=|json .a.c=y|json .b.0=x|json .b.1=2"},
		"json with many keys": {AccessExchange{URL: "https://app.test/", Body: []byte(`{"h":1,"g":1,"f":1,"e":1,"d":1,"c":1,"b":1,"a":1}`)}, "path 0=|json .a=1|json .b=1|json .c=1|json .d=1|json .e=1|json .f=1|json .g=1|json .h=1"},
		"multipart": {AccessExchange{URL: "https://app.test/", Body: []byte(multipart), Headers: headers("Content-Type", "multipart/form-data; boundary=b")},
			"path 0=|form f filename=../../a.jsp|form f=DATA|header content-type=multipart/form-data; boundary=b"},
		"broken multipart": {AccessExchange{URL: "https://app.test/", Body: []byte("--b"), Headers: headers("Content-Type", "multipart/form-data")},
			"path 0=|body =--b|header content-type=multipart/form-data|cut"},
		"multipart with a broken part": {AccessExchange{URL: "https://app.test/", Body: []byte("--b\r\nX\r\n\r\n1\r\n--b--\r\n"), Headers: headers("Content-Type", "multipart/form-data; boundary=b")},
			"path 0=|body =--b\r\nX\r\n\r\n1\r\n--b--\r\n|header content-type=multipart/form-data; boundary=b|cut"},
		"multipart with another boundary": {AccessExchange{URL: "https://app.test/", Body: []byte(multipart), Headers: headers("Content-Type", "multipart/form-data; boundary=c")},
			"path 0=|body =" + multipart + "|header content-type=multipart/form-data; boundary=c|cut"},
		"multipart without its end": {AccessExchange{URL: "https://app.test/", Body: []byte(multipart[:len(multipart)-4]), Headers: headers("Content-Type", "multipart/form-data; boundary=b")},
			"path 0=|body =" + multipart[:len(multipart)-4] + "|header content-type=multipart/form-data; boundary=b|cut"},
		"multipart with its end inside of a part": {AccessExchange{URL: "https://app.test/", Body: []byte("--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\n1--b--"), Headers: headers("Content-Type", "multipart/form-data; boundary=b")},
			"path 0=|header content-type=multipart/form-data; boundary=b|cut"},
		"multipart without a file": {AccessExchange{URL: "https://app.test/", Body: []byte("--b\r\nContent-Disposition: form-data; name=\"f\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n=41\r\n--b--"), Headers: headers("Content-Type", "multipart/form-data; boundary=b")},
			"path 0=|form f==41|header content-type=multipart/form-data; boundary=b"},
		"xml":             {AccessExchange{URL: "https://app.test/", Body: []byte("<a>1</a>")}, "path 0=|body =<a>1</a>"},
		"one byte":        {AccessExchange{URL: "https://app.test/", Body: []byte("<")}, "path 0=|body =<"},
		"a type, no body": {AccessExchange{URL: "https://app.test/", Headers: headers("Content-Type", "text/xml")}, "path 0=|header content-type=text/xml"},
		"headers": {AccessExchange{URL: "https://app.test/", Headers: headers("Host", "app.test", "Sec-Fetch-Site", "none", ":method", "GET", "X-A", "1", "Cookie", "a=%27+x; b=2; ; c")},
			"path 0=|header x-a=1|cookie a='+x|cookie b=2|cookie c="},
		"not a URL": {AccessExchange{URL: "https://%zz/"}, "cut"},
	} {
		if got := list(tc.x); got != tc.want {
			t.Errorf("%s:\n got %s\nwant %s", name, got, tc.want)
		}
	}
	values, complete := RequestValues(AccessExchange{URL: "https://app.test/?" + strings.Repeat("a=1&", maxRequestValues-1)})
	if len(values) != maxRequestValues || !complete {
		t.Errorf("%d values, complete %v", len(values), complete)
	}
	values, complete = RequestValues(AccessExchange{URL: "https://app.test/?" + strings.Repeat("a=1&", maxRequestValues)})
	if len(values) != maxRequestValues || complete {
		t.Errorf("one value too many: %d values, complete %v", len(values), complete)
	}
	values, complete = RequestValues(AccessExchange{URL: "https://app.test/", Body: []byte("<" + strings.Repeat("a", maxRequestValueBytes))})
	if len(values[1].Value) != maxRequestValueBytes || complete {
		t.Errorf("a long body: %d bytes, complete %v", len(values[1].Value), complete)
	}
	if _, complete = RequestValues(AccessExchange{URL: "https://app.test/", Body: []byte("<" + strings.Repeat("a", maxRequestValueBytes-1))}); !complete {
		t.Error("the longest body that is read as a whole is cut")
	}
	if !(RequestValue{Place: ProbeInCookie}).InHead() || !(RequestValue{Place: ProbeInHeader}).InHead() || (RequestValue{Place: ProbeInQuery}).InHead() {
		t.Error("the place of a value")
	}
}

func TestRequestValuesBoundsDeepJSONPaths(t *testing.T) {
	// Reproduces deeply nested JSON objects with long keys (e.g. 9,000 levels of
	// 90-byte keys): path construction must stop before blowing up memory.
	const depth = 9000
	key := strings.Repeat("k", 90)
	var obj strings.Builder
	obj.Grow(depth*(len(key)+5) + 4)
	for range depth {
		obj.WriteString(`{"`)
		obj.WriteString(key)
		obj.WriteString(`":`)
	}
	obj.WriteString("1")
	for range depth {
		obj.WriteByte('}')
	}
	body := []byte(obj.String())

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	values, complete := RequestValues(AccessExchange{
		URL:     "https://app.test/api",
		Headers: []HARHeader{{Name: "Content-Type", Value: "application/json"}},
		Body:    body,
	})
	elapsed := time.Since(start)
	runtime.ReadMemStats(&after)
	if complete {
		t.Fatal("deeply nested JSON with long keys was marked complete")
	}
	if elapsed > 5*time.Second {
		t.Fatalf("deeply nested JSON took too long: %s", elapsed)
	}
	if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 128<<20 {
		t.Fatalf("deeply nested JSON allocated %d MiB, want bounded allocations", alloc>>20)
	}
	for _, v := range values {
		if v.Place == ProbeInJSON && len(v.Name) > maxRequestJSONPathBytes {
			t.Fatalf("JSON path exceeded bound: %d > %d", len(v.Name), maxRequestJSONPathBytes)
		}
	}

	// Deeply nested arrays exceed the depth cap and report incomplete.
	nestedArr := []byte(strings.Repeat("[", maxRequestJSONDepth+20) + "1" + strings.Repeat("]", maxRequestJSONDepth+20))
	if _, complete := RequestValues(AccessExchange{URL: "https://app.test/api", Body: nestedArr}); complete {
		t.Fatal("deeply nested JSON arrays were marked complete")
	}

	// Many empty containers exceed the visited-node budget and report incomplete.
	manyEmpty := []byte("[" + strings.Repeat("{},", maxRequestJSONNodes+10) + "{}]")
	if _, complete := RequestValues(AccessExchange{URL: "https://app.test/api", Body: manyEmpty}); complete {
		t.Fatal("oversized empty-object JSON array was marked complete")
	}

	// A single oversized key is skipped and marks incomplete, while siblings still extract.
	longKey := strings.Repeat("a", maxRequestJSONPathBytes)
	mixed := []byte(`{"` + longKey + `":"hidden","ok":"seen"}`)
	got, complete := RequestValues(AccessExchange{URL: "https://app.test/api", Body: mixed})
	if complete {
		t.Fatal("oversized JSON key was marked complete")
	}
	if !slices.Contains(got, RequestValue{Place: ProbeInJSON, Name: ".ok", Value: "seen"}) {
		t.Fatalf("sibling key missing after skipping oversized key: %+v", got)
	}

	// Valid JSON within all bounds stays complete.
	okBody := []byte(strings.Repeat(`{"a":`, 8) + `"v"` + strings.Repeat("}", 8))
	if got, complete := RequestValues(AccessExchange{URL: "https://app.test/api", Body: okBody}); !complete ||
		!slices.Contains(got, RequestValue{Place: ProbeInJSON, Name: strings.Repeat(".a", 8), Value: "v"}) {
		t.Fatalf("bounded nested JSON failed: complete=%v values=%+v", complete, got)
	}
}

func TestRequestJWTs(t *testing.T) {
	const d = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJldmUifQ.c2lnbmF0dXJl"
	const a, b, c = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJib2IifQ.", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJib2IifQ.c2lnbmF0dXJl", "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJib2IifQ.c2lnbmF0dXJl"
	got := RequestJWTs(AccessExchange{URL: "https://app.test/x?token=" + c, Body: []byte(`{"t":"` + d + `","u":"` + b + `"}`),
		Headers: []HARHeader{{Name: "Authorization", Value: "Bearer " + a}, {Name: "Cookie", Value: "s=" + b}}})
	want := []string{a, b, c, d}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("tokens %q", got)
	}
	if got := RequestJWTs(AccessExchange{URL: "https://app.test/{" + b + "}", Body: []byte("[" + d + "]")}); len(got) != 2 {
		t.Errorf("tokens between brackets: %q", got)
	}
	if got := RequestJWTs(AccessExchange{URL: "https://app.test/a.b.c", Headers: []HARHeader{{Name: "Authorization", Value: "Basic YTpi"}}}); len(got) != 0 {
		t.Errorf("no token: %q", got)
	}
}

func TestPlainAnswer(t *testing.T) {
	for _, tc := range []struct{ body, holds string }{
		{"1 &lt; 2", "1 < 2"}, {"1 &lt; 2", "1 &lt; 2"}, {`{"a":["x\"y"]}`, `x"y`}, {`{"a":["x\"y"]}`, `x\"y`},
	} {
		if got := PlainAnswer(AccessAnswer{Body: []byte(tc.body)}); !strings.Contains(got, tc.holds) {
			t.Errorf("%s: %q does not hold %q", tc.body, got, tc.holds)
		}
	}
	got := PlainAnswer(AccessAnswer{Body: []byte("b"), Headers: []HARHeader{{Name: "Content-Length", Value: "5332114"}, {Name: "X-Out", Value: "uid=0"}}})
	if got != "X-Out: uid=0\n\nb" {
		t.Errorf("the headers: %q", got)
	}
}

func TestSameAnswer(t *testing.T) {
	answer := func(status int, location, body string) AccessAnswer {
		return AccessAnswer{Status: status, Headers: []HARHeader{{Name: "Location", Value: location}}, Body: []byte(body)}
	}
	base := answer(200, "/s?q=shoes", "no shoes here")
	for name, tc := range map[string]struct {
		got  AccessAnswer
		want bool
	}{
		"echo":     {answer(200, "/s?q=%3Cb%3E", "no &lt;b&gt; here"), true},
		"status":   {answer(404, "/s?q=%3Cb%3E", "no &lt;b&gt; here"), false},
		"location": {answer(200, "/t?q=%3Cb%3E", "no &lt;b&gt; here"), false},
		"body":     {answer(200, "/s?q=%3Cb%3E", "no &lt;b&gt; there"), false},
	} {
		if got := SameAnswer(tc.got, "<b>", base, "shoes"); got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestAlikePages(t *testing.T) {
	page := func(status int, body string) ProbePage {
		return NewProbePage(AccessAnswer{Status: status, Body: []byte(body), Whole: true}, "", "")
	}
	words := func(n int, more string) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, "w%c%c ", 'a'+i/26, 'a'+i%26)
		}
		return "<p>" + b.String() + more + "</p>"
	}
	base := page(200, words(100, ""))
	for name, tc := range map[string]struct {
		got  ProbePage
		want bool
	}{
		"same":           {page(200, words(100, "")), true},
		"status":         {page(404, words(100, "")), false},
		"two words":      {page(200, words(100, "red chair")), true},
		"four words":     {page(200, words(100, "red chair blue table")), false},
		"times and ids":  {page(200, words(100, "12:44:01 1766760000 9f86d081884c7d65 aGVsbG8gd29ybGQgdGhpcyBpcyBh")), true},
		"fewer words":    {page(200, words(90, "")), false},
		"two words less": {page(200, words(98, "")), true},
		"times":          {page(200, words(100, "1:44 12:45 13:46")), true},
		"numbers":        {page(200, words(100, "17667600 17667601 17667602")), true},
		"short numbers":  {page(200, words(100, "1766760 1766761 1766762")), false},
		"hex ids":        {page(200, words(100, "9f86d081884c af86d081884c bf86d081884c")), true},
		"tokens":         {page(200, words(100, "aGVsbG8gd29ybGQgdGhpcyBp bGVsbG8gd29ybGQgdGhpcyBp cGVsbG8gd29ybGQgdGhpcyBp")), true},
		"another page":   {page(200, "<p>nothing</p>"), false},
		"another target": {NewProbePage(AccessAnswer{Status: 200, Headers: []HARHeader{{Name: "Location", Value: "/x"}}, Body: []byte(words(100, "")), Whole: true}, "", ""), false},
	} {
		if got, known := AlikePages(tc.got, base); got != tc.want || !known {
			t.Errorf("%s: %v, known %v", name, got, known)
		}
		if got, _ := AlikePages(base, tc.got); got != tc.want {
			t.Errorf("%s, turned round: %v", name, got)
		}
	}
	// Two in a hundred of the larger page, and both directions together.
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{words(146, ""), words(146, "red chair blue"), false},
		{words(147, ""), words(147, "red chair blue"), true},
		{words(100, "red chair"), words(100, "blue table"), false},
		{words(100, "red"), words(100, "blue"), true},
	} {
		for _, pair := range [][2]string{{tc.a, tc.b}, {tc.b, tc.a}} {
			if got, _ := AlikePages(page(200, pair[0]), page(200, pair[1])); got != tc.want {
				t.Errorf("%d and %d bytes: %v", len(pair[0]), len(pair[1]), got)
			}
		}
	}
	for _, pair := range [][2]ProbePage{{base, {Unusable: true}}, {{Unusable: true}, base}} {
		if alike, known := AlikePages(pair[0], pair[1]); alike || known {
			t.Error("a page that was not read was compared")
		}
	}
}

func TestVolatileWord(t *testing.T) {
	for _, text := range []string{"1:44", "12:44:01", "17667600", "9f86d081884c", "9F86D081884C", "aGVsbG8+d29ybGQrdGhpcyBp", "aGVsbG8_d29ybGQ_dGhpcyBp", "aGVsbG8-d29ybGQ-dGhpcyBp"} {
		if !volatileWordRe.MatchString(text) {
			t.Errorf("not recognised: %s", text)
		}
	}
	for _, text := range []string{"12:4", "1766760", "9f86d081884", "aGVsbG8-d29ybGQ-dGhpcyB", "chair"} {
		if volatileWordRe.MatchString(text) {
			t.Errorf("no time and no token: %s", text)
		}
	}
}

func TestDelaySplit(t *testing.T) {
	for name, tc := range map[string]struct {
		fast, slow []int64
		want       bool
	}{
		"clear":    {[]int64{80, 90}, []int64{5080, 5090}, true},
		"one slow": {[]int64{80, 90}, []int64{5080}, false},
		"one fast": {[]int64{80}, []int64{5080, 5090}, false},
		"overlap":  {[]int64{80, 5085}, []int64{5080, 5090}, false},
		"close":    {[]int64{80, 90}, []int64{900, 910}, false},
		"nothing":  {nil, []int64{5080, 5090}, false},
		"no slow":  {[]int64{80, 90}, nil, false},
	} {
		if got := DelaySplit(tc.fast, tc.slow); got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestMarkupEcho(t *testing.T) {
	const sent = `<img src=x onerror="a('b')">`
	const enc = `&lt;img src=x onerror=&quot;a(&#039;b&#039;)&quot;&gt;`
	for name, tc := range map[string]struct{ body, want string }{
		"raw":                    {"<p>" + sent + "</p>", EchoRaw},
		"raw with other quotes":  {`<p><img src=x onerror=\"a(\'b\')\"></p>`, EchoRaw},
		"raw, cut":               {`<p><img src=x on</p>`, EchoRaw},
		"raw, twelve signs":      {`<p><img src=x o</p>`, EchoRaw},
		"raw in capitals":        {`<P><IMG SRC=X ONERROR</P>`, EchoRaw},
		"raw and encoded":        {enc + sent, EchoRaw},
		"text":                   {"<p>" + enc + "</p>", EchoText},
		"text after a script":    {"<script>x</script><p>" + enc + "</p>", EchoText},
		"right after a script":   {"<script>x</script>" + enc, EchoText},
		"attribute":              {`<a title="` + enc + `">x</a>`, EchoActive},
		"attribute and text":     {"<p>" + enc + `</p><a title="` + enc + `">x</a>`, EchoActive},
		"script":                 {"<script>q='" + enc + "'</script>", EchoActive},
		"comment":                {"<!-- " + enc + " -->", EchoActive},
		"not repeated":           {"<p>hello</p>", ""},
		"repeated in other form": {"<p>&lt;img</p>", ""},
	} {
		if got := MarkupEcho(AccessAnswer{Body: []byte(tc.body)}, sent); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
	if got := MarkupEcho(AccessAnswer{Body: []byte(`q = "<a id=\"x\" onclick=y>"`)}, `<a id="x" onclick=y>`); got != EchoRaw {
		t.Errorf("a tag in a script string: %q", got)
	}
	if got := MarkupEcho(AccessAnswer{Body: []byte("<p><br></p>")}, "<br>"); got != EchoRaw {
		t.Errorf("the shortest tag: %q", got)
	}
	for _, short := range []string{"abc", "a<b", "<b>"} {
		if got := MarkupEcho(AccessAnswer{Body: []byte("<p>" + short + "</p>")}, short); got != "" {
			t.Errorf("%q: %q", short, got)
		}
	}
}

// What says that a quote reached the parser, and the errors that come with bound
// parameters too.
func TestOpenQuoteErrorIn(t *testing.T) {
	const mysql = "You have an error in your SQL syntax; check the manual that corresponds to your MariaDB server version for the right syntax to use near "
	for _, text := range []string{
		mysql + `''1' at line 1`, mysql + `'''' at line 1`, mysql + `'"' at line 1`, mysql + `'' limit 0,10' at line 1`, mysql + `'' and b=1' at line 1`,
		`ERROR: unterminated quoted string at or near "'"`, `(SQLSTATE 42601) unterminated quoted identifier at or near "x"`,
		`sqlite3.OperationalError: unrecognized token: "'1"`, `SQLITE_ERROR: unrecognized token: ""1"`,
		"SQL: Unclosed quotation mark after the character string ''.", "ORA-01756: quoted string not properly terminated",
		`UNTERMINATED QUOTED STRING AT OR NEAR "'"`,
	} {
		if !OpenQuoteErrorIn(text) || !AnySQLErrorIn(text) {
			t.Errorf("not recognised: %s", text)
		}
	}
	for _, text := range []string{
		mysql + `'' at line 1`, mysql + `'NaN' at line 1`, mysql + `'a' and '' at line 1`, "You have an error in your SQL syntax", mysql + "\nnear ''1'",
		`parse error: unterminated quoted string`, `syntax error in tsquery: "shoe'"`,
		`ERROR: syntax error at or near "'"`, "ERROR:  syntax error at end of input", `sqlite3.OperationalError: near "'": syntax error`, `fts5: syntax error near "'"`, `unrecognized token: "a"`,
		"Incorrect syntax near '1'.", "ORA-00933: SQL command not properly ended", "SQLSTATE[42601]: Syntax error", "SQLSTATE[22P02]: Invalid text representation",
		"SQLSTATE[HY000] [2002] Connection refused", "The used SELECT statements have a different number of columns", "hello",
	} {
		if OpenQuoteErrorIn(text) {
			t.Errorf("no open quote: %s", text)
		}
	}
}

// A database shows a bound text with quotes around it that the driver wrote, and an
// open quote without them.
func TestBoundQuoteErrorIn(t *testing.T) {
	near := func(text string) string {
		return "You have an error in your SQL syntax; check the manual for the right syntax to use near '" + text + "' at line 1"
	}
	for _, tc := range []struct {
		text, sent string
		want       bool
	}{
		{near(`'10\''`), "10'", true},
		{near(`'10\'' OFFSET 0`), "10'", true},
		{strings.ToUpper(near(`'10\''`)), "10'", true},
		{near(`'10\"'`), `10"`, true},
		{near(`"10\"" OFFSET 0`), `10"`, true},
		{near(`'10'''`), "10'", true},
		{strings.ToUpper(near(`'a10'''`)), "a10'", true},
		{near(`'a10'''`), "A10'", true},
		{near(`'10''' OFFSET 0`), "10'", true},
		{near(`'''10'`), "'10", true},
		{near(`''''`), "'", true},
		{near(`'10"'`), `10"`, true},
		{near(`"10"""`), `10"`, true},
		{near(`"10'" OFFSET 0`), "10'", true},
		{`ERROR: unterminated quoted string at or near "'" of jsonpath input`, "a'", true},
		{`ERROR: unterminated quoted string at or near "'" CONTEXT: invalid type name "int4'"`, "int4'", true},
		{near("'"), strings.Repeat("x", 64) + "'", true},
		{near("'"), "10' ", true},

		{near("'"), strings.Repeat("x", 63) + "'", false},
		{near("'"), "10'", false},
		{near("' OFFSET 0"), "10'", false},
		{strings.ToUpper(near(`'10''`)), "10'", false},
		{near(`'10''`), "10'", false},
		{near(`'10'' LIMIT 1`), "10'", false},
		{near(`'10'' OR a=\'b`), "10'", false},
		{near(`'10" OR a=\'b`), `10"`, false},
		{near("'10\n" + `OR a=\'b`), "'10", false},
		{near(`'''`), "'", false},
		{near(`"10""`), `10"`, false},
		{near(`"10"" LIMIT 1`), `10"`, false},
		{`unrecognized token: "'10"`, "'10", false},
		// The quotes are those of the query, the backslash is a part of the value.
		{near(`'C:\x''`), `C:\x'`, false},
		{near(`'a' b\''`), `a' b\'`, false},
		{near("'a\nb\\''"), "a\nb\\'", false},
		{"Unclosed quotation mark after the character string ''10'''.", "10'", false},
	} {
		if got := BoundQuoteErrorIn(tc.text, tc.sent); got != tc.want || !OpenQuoteErrorIn(tc.text) {
			t.Errorf("%s sent as %.70s: %v", tc.text, tc.sent, got)
		}
	}
}

func TestAnySQLErrorIn(t *testing.T) {
	for _, text := range []string{
		"You have an error in your SQL syntax; check the manual", "Warning: mysqli_connect(): x", "pg_query(): x", "org.postgresql.util.PSQLException: x", "SQLite3::query", "Microsoft OLE DB Provider for SQL Server", "ORA-12541: no listener",
		"SQLSTATE[22P02]: x", "psycopg2.errors.UndefinedTable: x", "SQL logic error", "supplied argument is not a valid MySQL result", "unrecognized token: x", "Unclosed quotation mark after the character string",
		"quoted string not properly terminated", "syntax error at end of input", `syntax error at or near "'"`, "unterminated quoted identifier", "unterminated quoted string", "ERROR: x (SQLSTATE 42601)", "SQLSTATE: 42601", "SQLSTATE:42601",
		`sqlite3.OperationalError: near "'": syntax error`, "Incorrect syntax near '1'.", "SQL command not properly ended", `Syntax error in SQL statement "SELECT 1'"`,
		"Syntax error (missing operator) in query expression 'id=1", "DB2 SQL Error: SQLCODE=-10, SQLSTATE=42603",
		"The used SELECT statements have a different number of columns", "each UNION query must have the same number of columns",
		"SELECTs to the left and right of UNION do not have the same number of result columns",
		"Conversion failed when converting the nvarchar value 'shop' to data type int.", "XPATH syntax error: '~shop'", "DOUBLE value is out of range in 'exp(~('shop'))'",
	} {
		if !AnySQLErrorIn(text) {
			t.Errorf("not recognised: %s", text)
		}
	}
	for _, text := range []string{"hello", "SQL for beginners", "syntax error", "ORA-1", "Syntax error (in a query expression)", "DB2 SQL Error: SQLCODE=100", "Unrecognized token 'a': was expecting", "Conversion failed", "The index is out of range in the list", `fts5: syntax error near "'"`} {
		if AnySQLErrorIn(text) {
			t.Errorf("no error of a database: %s", text)
		}
	}
}

func TestRenderedAnswer(t *testing.T) {
	answer := func(status int, location, body string) AccessAnswer {
		return AccessAnswer{Status: status, Headers: []HARHeader{{Name: "Location", Value: location}}, Body: []byte(body)}
	}
	base := answer(200, "/a", "Name bob, hello bob at 12:44:01")
	for name, tc := range map[string]struct {
		got  AccessAnswer
		want bool
	}{
		"in both places":          {answer(200, "/a", "Name 4140, hello 4140 at 12:44:01"), true},
		"beside the value":        {answer(200, "/a", "Name {{12*345}}, hello 4140 at 12:44:01"), true},
		"at another time":         {answer(200, "/a", "Name 4140, hello 4140 at 13:01:59"), true},
		"nowhere":                 {answer(200, "/a", "Name {{12*345}}, hello {{12*345}} at 12:44:01"), false},
		"like the baseline":       {base, false},
		"on another page":         {answer(200, "/a", "Name 4140, hello 4140, bye at 12:44:01"), false},
		"with another status":     {answer(500, "/a", "Name 4140, hello 4140 at 12:44:01"), false},
		"with another redirect":   {answer(200, "/b", "Name 4140, hello 4140 at 12:44:01"), false},
		"with what was read from": {answer(200, "/a", "Name 12, hello 4140 at 12:44:01"), false},
	} {
		if got := RenderedAnswer(tc.got, "{{12*345}}", "4140", base, "bob"); got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	// What is written together with a time belongs to it.
	for _, sep := range []string{"", ":", ".", "+", "/", "-"} {
		for _, text := range []string{"x" + sep + "12:44", "12:44" + sep + "x"} {
			got := answer(200, "/a", "4140 "+strings.NewReplacer("x", "y", "44", "45").Replace(text))
			if !RenderedAnswer(got, "{{12*345}}", "4140", answer(200, "/a", "bob "+text), "bob") {
				t.Errorf("%s next to another time is another page", text)
			}
		}
	}
	if RenderedAnswer(answer(200, "/a", "4140 y 12:45"), "{{12*345}}", "4140", answer(200, "/a", "bob x 12:44"), "bob") {
		t.Error("a word beside a time counts as a part of it")
	}
}

func TestAnswerSigns(t *testing.T) {
	if !TemplateErrorIn("jinja2.exceptions.UndefinedError: x") || TemplateErrorIn("You have an error in your SQL syntax") || TemplateErrorIn("hello") {
		t.Error("the error of a template engine")
	}
	if !DeniesAccess([]byte("Access denied")) || !DeniesAccess([]byte(`<input name=p type="password">`)) || DeniesAccess([]byte("hello")) {
		t.Error("the text of a refusal")
	}
}

func TestAccessExchangeHasTheRecordedTime(t *testing.T) {
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	id, err := tr.RecordWireExchange(WireExchange{TaskID: "7", Method: "GET", URL: "https://app.test/a", DurationMS: 5123,
		RequestHead: []byte("GET /a HTTP/1.1\r\nHost: app.test\r\n\r\n"), ResponseHead: []byte("HTTP/1.1 200 OK\r\n\r\n"), ResponseBody: []byte("x")})
	if err != nil {
		t.Fatal(err)
	}
	if x, err := tr.AccessExchange(t.Context(), 7, id); err != nil || x.DurationMs != 5123 {
		t.Errorf("%d ms, %v", x.DurationMs, err)
	}
}
