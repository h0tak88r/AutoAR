package traffic

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestWithProbeValuePlaces(t *testing.T) {
	form := HARHeader{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}
	for _, c := range []struct {
		name, in, param, value string
		x                      AccessExchange
		place, old             string
		url, body, cookie      string
	}{
		{name: "query, other bytes kept", param: "id", value: "1' OR", x: AccessExchange{URL: "http://h/a?x=%2f&id=1&y"},
			place: "query", old: "1", url: "http://h/a?x=%2f&id=1%27%20OR&y"},
		{name: "query, plus is encoded", param: "id", value: "a'+'", x: AccessExchange{URL: "http://h/a?id=a"},
			place: "query", old: "a", url: "http://h/a?id=a%27%2B%27"},
		{name: "query, encoded name", param: "f[id]", value: "2", x: AccessExchange{URL: "http://h/a?f%5Bid%5D=1"},
			place: "query", old: "1", url: "http://h/a?f%5Bid%5D=2"},
		{name: "form", param: "user", value: "a&b", x: AccessExchange{URL: "http://h/l", Body: []byte("user=bob&pass=x"), Headers: []HARHeader{form}},
			place: "form", old: "bob", url: "http://h/l", body: "user=a%26b&pass=x"},
		{name: "query before form", param: "id", value: "2", x: AccessExchange{URL: "http://h/l?id=1", Body: []byte("id=7"), Headers: []HARHeader{form}},
			place: "query", old: "1", url: "http://h/l?id=2", body: "id=7"},
		{name: "json number", param: "id", value: "1-0", x: AccessExchange{URL: "http://h/j", Body: []byte(`{"id":12345678901234567890}`)},
			place: "json", old: "12345678901234567890", url: "http://h/j", body: `{"id":"1-0"}`},
		{name: "json path", param: "items.1.user.id", value: "<", x: AccessExchange{URL: "http://h/j", Body: []byte(`{"items":[1,{"user":{"id":"u"}}]}`)},
			place: "json", old: "u", url: "http://h/j", body: `{"items":[1,{"user":{"id":"<"}}]}`},
		{name: "json name with a dot", param: "a.b", value: "x", x: AccessExchange{URL: "http://h/j", Body: []byte(`{"a.b":true}`)},
			place: "json", old: "true", url: "http://h/j", body: `{"a.b":"x"}`},
		{name: "path", in: "path", param: "42", value: "42'/x", x: AccessExchange{URL: "http://h/42/orders/42?a=1"},
			place: "path", old: "42", url: "http://h/42/orders/42%27%2Fx?a=1"},
		{name: "cookie", in: "cookie", param: "t", value: "a;'b", x: AccessExchange{URL: "http://h/", Headers: []HARHeader{{Name: "cookie", Value: "sid=s; t=1; z=2"}}},
			place: "cookie", old: "1", url: "http://h/", cookie: "sid=s; t=a%3B'b; z=2"},
	} {
		place, old, err := FindProbeValue(c.x, c.in, c.param)
		if err != nil || place != c.place || old != c.old {
			t.Errorf("%s: found %q %q %v", c.name, place, old, err)
			continue
		}
		got, err := WithProbeValue(c.x, place, c.param, c.value)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		// PathEscape leaves the quote as it is.
		if u := strings.ReplaceAll(got.URL, "'", "%27"); u != c.url || string(got.Body) != c.body || findHeaderValue(got.Headers, "Cookie") != c.cookie {
			t.Errorf("%s: %s %q %q", c.name, got.URL, got.Body, findHeaderValue(got.Headers, "Cookie"))
		}
		if len(c.x.Headers) > 0 && c.x.Headers[0].Value == c.cookie && c.cookie != "" {
			t.Errorf("%s: the recorded request was changed", c.name)
		}
	}
}

func TestWithProbeValueAddsAndRefuses(t *testing.T) {
	for _, name := range []string{"42", "sid"} { // a path segment and a cookie have to be asked for
		if place, _, err := FindProbeValue(AccessExchange{URL: "http://h/42", Headers: []HARHeader{{Name: "Cookie", Value: "sid=1"}}}, "", name); err == nil {
			t.Errorf("%s was found in the %s", name, place)
		}
	}
	x := AccessExchange{URL: "http://h/a", Headers: []HARHeader{{Name: "X-A", Value: "1"}}}
	for _, c := range []struct{ in, name, want string }{
		{"query", "debug", "http://h/a?debug=v"}, {"form", "debug", "debug=v"}, {"header", "x-a", "x-a"}, {"header", "X-B", "X-B"}, {"cookie", "c", "c=v"},
	} {
		if _, _, err := FindProbeValue(x, c.in, c.name); (err == nil) != (c.name == "x-a") {
			t.Errorf("%s %s: found: %v", c.in, c.name, err)
		}
		got, err := WithProbeValue(x, c.in, c.name, "v")
		text := got.URL + " " + string(got.Body) + " " + findHeaderValue(got.Headers, "Cookie")
		if c.in == "header" {
			text = c.want + findHeaderValue(got.Headers, c.name)
			c.want += "v"
		}
		if err != nil || !strings.Contains(text, c.want) {
			t.Errorf("%s %s: %s %v", c.in, c.name, text, err)
		}
	}
	if x.Headers[0].Value != "1" {
		t.Error("the recorded header was changed")
	}
	js := AccessExchange{URL: "http://h/a", Body: []byte(`{"o":{"a":1},"l":[1]}`)}
	for _, c := range []struct {
		x               AccessExchange
		in, name, value string
	}{
		{js, "json", "o", "v"}, {js, "json", "l.4", "v"}, {js, "json", "no.a", "v"}, {js, "form", "o", "v"}, {x, "json", "o", "v"}, {x, "path", "nine", "v"},
		{js, "json", "o.a.child", "v"}, {AccessExchange{URL: "http://h/a", Body: []byte(`{"id":1}`)}, "json", "id.child", "v"},
		{AccessExchange{URL: "http://h/a", Body: []byte(`"scalar"`)}, "json", "a", "v"},
		{x, "header", "Host", "v"}, {x, "header", " Host ", "v"}, {x, "header", "Content-Length", "v"}, {x, "header", " Content-Length ", "v"},
		{x, "header", "\tTransfer-Encoding\t", "v"}, {x, "header", "   ", "v"}, {x, "header", "Bad Name", "v"},
		{x, "header", "X-A", "a\r\nb"}, {x, "body", "o", "v"},
	} {
		if _, err := WithProbeValue(c.x, c.in, c.name, c.value); err == nil {
			t.Errorf("%s %s is accepted", c.in, c.name)
		}
	}
	// A whitespace-padded non-fixed header name is trimmed before storing.
	gotTrimmed, err := WithProbeValue(x, "header", " X-Custom ", "val")
	if err != nil {
		t.Fatalf("trimmed header: %v", err)
	}
	if last := gotTrimmed.Headers[len(gotTrimmed.Headers)-1]; last.Name != "X-Custom" || last.Value != "val" {
		t.Errorf("trimmed header stored as %+v", last)
	}
	if _, _, err := FindProbeValue(x, "", ""); err == nil {
		t.Error("an empty name is accepted")
	}
}

func probeAnswer(status int, body string) AccessAnswer {
	return AccessAnswer{Status: status, Body: []byte(body), Whole: true}
}

// However a page writes the value back, it reads as the page of the original.
func TestProbePageTakesTheEchoOut(t *testing.T) {
	const sent, original = `al'"<x> b`, "alice"
	page := func(v string) string { return `<h1>Results</h1><p>No results for ` + v + ` today</p>` }
	plain := NewProbePage(probeAnswer(200, page(original)), "", "")
	base := NewProbeBaseline(plain, plain)
	for i, form := range probeForms(sent) {
		if i == 0 {
			continue // raw markup is another page, see below
		}
		if !base.Same(NewProbePage(probeAnswer(200, page(form)), sent, original)) {
			t.Errorf("form %d is seen as a difference: %s", i, form)
		}
	}
	if !base.Same(NewProbePage(probeAnswer(200, page(sent)), sent, original)) {
		t.Error("a raw echo is seen as a difference")
	}
	if base.Same(NewProbePage(probeAnswer(200, page("nothing else")), sent, original)) {
		t.Error("another page is seen as the same")
	}
	redirect := func(to string) AccessAnswer {
		return AccessAnswer{Status: http.StatusFound, Whole: true, Headers: []HARHeader{{Name: "Location", Value: "/find?q=" + url.QueryEscape(to)}}}
	}
	first := NewProbePage(redirect(original), "", "")
	if !NewProbeBaseline(first, first).Same(NewProbePage(redirect(sent), sent, original)) || NewProbeBaseline(first, first).Same(NewProbePage(redirect("mallory"), sent, original)) {
		t.Error("the echo in a redirect is not taken out")
	}
	// A short value is not taken out of a longer one.
	if got := restoreProbeValue("page 5 of 15, id5, 5th 51", "5", "1"); got != "page 1 of 15, id5, 5th 51" {
		t.Error(got)
	}
	// Replacement text is never rescanned when original contains sent.
	if got := restoreProbeValue("<p>x</p>", "x", "x-y"); got != "<p>x-y</p>" {
		t.Errorf("single-pass echo restore: got %q, want %q", got, "<p>x-y</p>")
	}
	if got := restoreProbeValue("<p>x&#39;</p>", "x'", "x'y"); got != "<p>x&#39;y</p>" {
		t.Errorf("single-pass encoded echo restore: got %q, want %q", got, "<p>x&#39;y</p>")
	}
	xyBase := NewProbePage(probeAnswer(200, "<p>x-y</p>"), "", "")
	if !NewProbeBaseline(xyBase, xyBase).Same(NewProbePage(probeAnswer(200, "<p>x</p>"), "x", "x-y")) {
		t.Error("single-pass echoed page was treated as different")
	}
}

func TestProbeBaselineSame(t *testing.T) {
	read := func(status int, body string) ProbePage { return NewProbePage(probeAnswer(status, body), "", "") }
	many := strings.Repeat("w%d ", 0)
	for i := range 100 {
		many += "word" + strings.Repeat("x", i) + " "
	}
	for _, c := range []struct {
		name         string
		a, b, page   string
		status       int
		stable, same bool
	}{
		{"identical", `{"a":1}`, `{"a":1}`, `{"a":1}`, 200, true, true},
		{"status", `{"a":1}`, `{"a":1}`, `{"a":1}`, 500, true, false},
		{"true against false", `{"exists":true}`, `{"exists":true}`, `{"exists":false}`, 200, true, false},
		{"an emptier list", `{"l":[{"n":"a"},{"n":"b"}]}`, `{"l":[{"n":"a"},{"n":"b"}]}`, `{"l":[]}`, 200, true, false},
		{"order of the fields", `{"a":1,"b":2}`, `{"b":2,"a":1}`, `{ "b":2, "a":1}`, 200, true, true},
		{"nested same leaf name swapped", `{"owner":{"allowed":true},"guest":{"allowed":false}}`, `{"owner":{"allowed":true},"guest":{"allowed":false}}`, `{"owner":{"allowed":false},"guest":{"allowed":true}}`, 200, true, false},
		{"nested same leaf name reordered", `{"owner":{"allowed":true},"guest":{"allowed":false}}`, `{"guest":{"allowed":false},"owner":{"allowed":true}}`, `{"guest":{"allowed":false},"owner":{"allowed":true}}`, 200, true, true},
		{"dotted key vs nested object", `{"a.b":1,"a":{"b":2}}`, `{"a.b":1,"a":{"b":2}}`, `{"a.b":2,"a":{"b":1}}`, 200, true, false},
		{"slashed key vs nested object", `{"a/b":1,"a":{"b":2}}`, `{"a/b":1,"a":{"b":2}}`, `{"a/b":2,"a":{"b":1}}`, 200, true, false},
		{"empty page", "", "", "", 200, true, true},
		{"empty against text", "", "", "<p>hello</p>", 200, true, false},
		{"text against empty", "<p>hello</p>", "<p>hello</p>", "", 200, true, false},
		{"a new nonce", many + "n1", many + "n2", many + "n3", 200, true, true},
		{"a nonce and more", many + "n1", many + "n2", many + "n3 four more new words here", 200, true, false},
		{"script is not text", "<p>a</p><script>x=1</script>", "<p>a</p><script>x=2</script>", "<p>a</p><script>x=3</script>", 200, true, true},
		{"random page", "a b c d", "e f g h", "i j k l", 200, false, true},
		{"one missing word in a hundred", many, many, strings.Replace(many, "wordxx ", "", 1), 200, true, true},
		{"many missing words", many, many, many[:len(many)/2], 200, true, false},
	} {
		base := NewProbeBaseline(read(200, c.a), read(200, c.b))
		if base.Stable != c.stable || base.Same(read(c.status, c.page)) != c.same {
			t.Errorf("%s: stable %v same %v", c.name, base.Stable, base.Same(read(c.status, c.page)))
		}
	}
	if NewProbeBaseline(read(200, "a"), read(500, "a")).Stable {
		t.Error("two statuses are stable")
	}
	base := NewProbeBaseline(read(200, "a b"), read(200, "a b"))
	if !base.Alike(read(200, "x y"), read(200, "y x")) || base.Alike(read(200, "x y"), read(200, "x")) || base.Alike(read(200, "x"), read(200, "x y")) || base.Alike(read(200, "x"), read(404, "x")) {
		t.Error("Alike")
	}
	if got := base.NewText(read(200, "a 49 b seventy"), 6); got != "49 sev" {
		t.Errorf("new text %q", got)
	}
}

func TestSQLErrorIn(t *testing.T) {
	for body, want := range map[string]string{
		"You have an error in your SQL syntax; check": "mysql_syntax",
		`near &quot;&#39;&quot;: syntax error`:        "sqlite_error",
		"SQLSTATE[42000]: Syntax error":               "sql_error",
		"Incorrect syntax near '1'.":                  "sql_error",
		"ORA-01756: quoted string":                    "mssql_oracle_error",
		"We teach SQL and its syntax":                 "",
		"Traceback (most recent call last):":          "",
	} {
		if got := SQLErrorIn([]byte(body)); got != want {
			t.Errorf("%s: %q", body, got)
		}
	}
}

func TestProbeBlockedAndReflection(t *testing.T) {
	ok := probeAnswer(200, "hello")
	for _, c := range []struct {
		base, a AccessAnswer
		want    bool
	}{
		{ok, probeAnswer(403, ""), true}, {ok, probeAnswer(406, ""), true}, {probeAnswer(403, ""), probeAnswer(403, ""), false},
		{ok, probeAnswer(500, ""), false}, {ok, probeAnswer(400, ""), false}, {ok, probeAnswer(200, "Your request was blocked"), true},
		{probeAnswer(200, "Request blocked?"), probeAnswer(200, "Request blocked?"), false},
	} {
		if ProbeBlocked(c.base, c.a) != c.want {
			t.Errorf("%d %q", c.a.Status, c.a.Body)
		}
	}
	for _, c := range [][3]string{
		{"<b>x1", "a <b>x1 c", "raw"}, {"<b>x1", "a &lt;b&gt;x1 c", "encoded"}, {"<b>x1", "a b c", ""}, {"abcdef", "abcdef", ""}, {"<b", "<b", ""},
	} {
		if got := ProbeReflection(probeAnswer(200, c[1]), c[0]); got != c[2] {
			t.Errorf("%v: %q", c, got)
		}
	}
}

func TestIsSensitiveProbeParamAndRedact(t *testing.T) {
	for _, c := range []struct {
		in, name, val string
		want          bool
	}{
		{ProbeInCookie, "sid", "secret", true},
		{ProbeInHeader, "Authorization", "Bearer tok", true},
		{ProbeInHeader, "X-Api-Key", "k123", true},
		{ProbeInHeader, "X-Forwarded-For", "1.2.3.4", false},
		{ProbeInQuery, "token", "abc", true},
		{ProbeInJSON, "user.password", "pw", true},
		{ProbeInJSON, "passphrase", "open-sesame", true},
		{ProbeInJSON, "passcode", "ab-cd", true},
		{ProbeInJSON, "pin", "abcd", true},
		{ProbeInJSON, "user.pin", "abcd", true},
		{ProbeInJSON, "pin_code", "abcd", true},
		{ProbeInJSON, "verification_code", "xyzz-code", true},
		{ProbeInJSON, "verificationCode", "xyzz-code", true},
		{ProbeInJSON, "mfa.otp", "ab12", true},
		{ProbeInJSON, "totp", "ab12", true},
		{ProbeInJSON, "kennwort", "geheim", true},
		{ProbeInJSON, "senha", "segredo", true},
		{ProbeInJSON, "contrasena", "clave", true},
		{ProbeInJSON, "opinion", "good", false},
		{ProbeInJSON, "shipping", "fast", false},
		{ProbeInJSON, "bypass", "no", false},
		{ProbeInJSON, "compass", "north", false},
		{ProbeInQuery, "v", "Gifts", false},
	} {
		if got := IsSensitiveProbeParam(c.in, c.name, c.val); got != c.want {
			t.Errorf("IsSensitiveProbeParam(%q,%q,%q) = %v, want %v", c.in, c.name, c.val, got, c.want)
		}
	}
	if got := RedactProbeSecret("err: tok'1 and tok&#39;1", "tok'1", "<redacted>"); got != "err: <redacted> and <redacted>" {
		t.Errorf("RedactProbeSecret: %q", got)
	}
}

func TestProbePageBoundsCumulativeJSONPathStorage(t *testing.T) {
	// One 262 KiB root key followed by 512 nested {"a":...} objects fits well
	// under 1 MiB on the wire, but full paths would exceed 128 MiB unbounded.
	var b strings.Builder
	b.WriteString(`{"`)
	b.WriteString(strings.Repeat("k", 262144))
	b.WriteString(`":`)
	const depth = 512
	for range depth {
		b.WriteString(`{"a":`)
	}
	b.WriteString("1")
	for range depth {
		b.WriteString("}")
	}
	b.WriteString("}")
	p := NewProbePage(probeAnswer(200, b.String()), "", "")
	if !p.Unusable {
		t.Fatal("expected huge nested JSON path expansion to be marked Unusable")
	}
	if len(p.words) != 0 || len(p.order) != 0 {
		t.Errorf("unusable page retained %d words and %d order entries", len(p.words), len(p.order))
	}
	normal := NewProbePage(probeAnswer(200, `{"ok":true}`), "", "")
	base := NewProbeBaseline(normal, normal)
	if base.Same(p) || base.Alike(p, p) || base.NewText(p, 100) != "" {
		t.Error("unusable page must not match Same/Alike or produce NewText")
	}
	if badBase := NewProbeBaseline(p, p); !badBase.Unusable || badBase.Stable || badBase.Same(p) {
		t.Error("unusable baseline must be marked Unusable and not Stable")
	}
}

func TestProbePageRedactsDecodedEscapedSecret(t *testing.T) {
	secret := "TOPSECRET-9988"
	// JSON Unicode-escaped secret bypasses raw-body redaction until JSON decoding.
	jsonAns := probeAnswer(200, `{"credential":"\u0054OPSECRET-9988"}`)
	jsonAns.Headers = []HARHeader{{Name: "Location", Value: "https://a.test/?tok=" + secret}}
	base := NewProbeBaseline(NewProbePage(probeAnswer(200, `{"ok":true}`), "", ""), NewProbePage(probeAnswer(200, `{"ok":true}`), "", ""))
	p := NewProbePage(jsonAns, "probe", "<redacted>").Redact(secret, "<redacted>")
	if strings.Contains(p.Location, secret) {
		t.Fatalf("Location leaked secret: %q", p.Location)
	}
	if nt := base.NewText(p, 200); strings.Contains(nt, secret) || !strings.Contains(nt, "<redacted>") {
		t.Fatalf("JSON decoded preview leaked or missed redaction: %q", nt)
	}
	// HTML entity-escaped secret decoded by tokenizer must also be redacted.
	htmlAns := probeAnswer(200, `<p>&#84;OPSECRET-9988</p>`)
	hp := NewProbePage(htmlAns, "probe", "<redacted>").Redact(secret, "<redacted>")
	if nt := base.NewText(hp, 200); strings.Contains(nt, secret) || !strings.Contains(nt, "<redacted>") {
		t.Fatalf("HTML decoded preview leaked or missed redaction: %q", nt)
	}
}
