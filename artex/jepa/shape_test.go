package jepa

import (
	"bytes"
	"encoding/json"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

// Two answers of the same page that differ only by what changes on every
// request (a nonce, a CSRF token, a timestamp, a session cookie, the string
// the request sent, the length of a list) read as the same structure.
func TestShapeIgnoresPerRequestNoise(t *testing.T) {
	page := func(nonce, csrf, stamp, echo string, items int) []byte {
		return []byte(`<!doctype html><html><head><title>Search results</title>
<script nonce="` + nonce + `">var loaded=` + stamp + `;</script></head>
<body><h1>Results for ` + echo + `</h1>
<form method="post"><input type="hidden" name="csrf" value="` + csrf + `"><input type="text" name="q"></form>
<ul>` + strings.Repeat("<li>row</li>", items) + `</ul><p>Generated at ` + stamp + `</p></body></html>`)
	}
	a := ShapeOf(200, "text/html", hdr("Content-Type", "text/html", "Set-Cookie", "sid=abc123; Path=/"),
		page("n-1f9c", "c0ffee0123456789c0ffee", "1718000000", "apples", 2), []string{"apples"})
	b := ShapeOf(200, "text/html", hdr("Content-Type", "text/html", "Set-Cookie", "sid=zzz999; Path=/"),
		page("n-77aa", "deadbeef98765432deadbe", "1718000999", "oranges", 5), []string{"oranges"})
	if a.Skeleton == "" || a.Skeleton != b.Skeleton || a.HeaderFP != b.HeaderFP {
		t.Fatalf("same page, two structures: %+v / %+v", a, b)
	}
	if d := Distance(a.Sketch, b.Sketch); d != 0 {
		t.Fatalf("distance between two answers of the same page = %v, want 0", d)
	}

	doc := func(id int, token, stamp string, rows int) []byte {
		row := `{"n":1,"label":"x"}`
		return []byte(`{"id":` + strings.Repeat("9", id) + `,"token":"` + token + `","at":"` + stamp +
			`","items":[` + strings.TrimSuffix(strings.Repeat(row+",", rows), ",") + `],"by_id":{"` + strings.Repeat("7", id) + `":{"ok":true}}}`)
	}
	c := ShapeOf(200, "application/json", nil, doc(3, "eyJhbGciOiJIUzI1NiJ9.e30.abc", "2026-01-01T00:00:00Z", 1), nil)
	d := ShapeOf(200, "application/json", nil, doc(5, "eyJhbGciOiJIUzI1NiJ9.e30.zzz", "2026-06-30T23:59:59Z", 4), nil)
	if c.Kind != BodyJSON || c.Skeleton == "" || c.Skeleton != d.Skeleton || Distance(c.Sketch, d.Sketch) != 0 {
		t.Fatalf("same document, two structures: %+v / %+v", c, d)
	}
}

// A change of structure is seen: another key, another page, an error page.
func TestShapeSeesStructure(t *testing.T) {
	base := ShapeOf(200, "application/json", nil, []byte(`{"id":1,"name":"a","role":"user"}`), nil)
	more := ShapeOf(200, "application/json", nil, []byte(`{"id":1,"name":"a","role":"user","is_admin":true}`), nil)
	if base.Skeleton == more.Skeleton {
		t.Fatal("a new key did not change the structure")
	}
	if d := Distance(base.Sketch, more.Sketch); d <= 0 || d >= 0.6 {
		t.Fatalf("distance after one new key = %v, want a small positive value", d)
	}
	login := ShapeOf(200, "text/html", nil, []byte(`<html><body><form><input type="password" name="p"></form></body></html>`), nil)
	fault := ShapeOf(500, "text/html", nil, []byte(`<html><body><pre>You have an error in your SQL syntax near ''</pre></body></html>`), nil)
	if login.Skeleton == fault.Skeleton {
		t.Fatal("a login page and an SQL error page read as the same structure")
	}
	if d := Distance(base.Sketch, fault.Sketch); d < 0.4 {
		t.Fatalf("distance between unrelated answers = %v, want a large value", d)
	}
	same := ShapeOf(500, "text/html", nil, []byte(`<html><body><pre>You have an error in your SQL syntax near '1'</pre></body></html>`), nil)
	if same.Skeleton != fault.Skeleton {
		t.Fatal("the same error page read as two structures")
	}
}

func TestShapeOfBodiesWithoutStructure(t *testing.T) {
	random := make([]byte, 4096)
	rng := rand.New(rand.NewPCG(1, 2))
	for i := range random {
		random[i] = byte(rng.UintN(256))
	}
	bin := ShapeOf(200, "application/octet-stream", nil, random, nil)
	if bin.Kind != BodyBinary || bin.Skeleton != "" || bin.Entropy != 3 {
		t.Fatalf("random bytes: %+v", bin)
	}
	empty := ShapeOf(204, "", nil, nil, nil)
	if empty.Kind != BodyEmpty || empty.Skeleton != "" || empty.Size != 0 {
		t.Fatalf("empty body: %+v", empty)
	}
	// A body that claims to be JSON and is not is read as text.
	if sh := ShapeOf(200, "application/json", nil, []byte("not json at all"), nil); sh.Kind != BodyText || sh.Skeleton == "" {
		t.Fatalf("broken JSON: %+v", sh)
	}
}

// The reader is bounded whatever the target sends.
func TestShapeIsBounded(t *testing.T) {
	deep := bytes.Repeat([]byte(`{"a":`), 5000)
	huge := []byte(`{"k":"` + strings.Repeat("x", 4<<20) + `"}`)
	wide := []byte("{")
	for i := range 20000 {
		wide = append(wide, []byte(`"key`+strings.Repeat("z", i%7)+string(rune('a'+i%26))+`":1,`)...)
	}
	tags := bytes.Repeat([]byte("<div>"), 50000)
	for name, body := range map[string][]byte{"deep": deep, "huge": huge, "wide": wide, "tags": tags} {
		mime := "application/json"
		if name == "tags" {
			mime = "text/html"
		}
		sh := ShapeOf(200, mime, nil, body, nil)
		if len(sh.Sketch) != SketchDim || len(sh.Skeleton) > 16 {
			t.Fatalf("%s: %+v", name, sh)
		}
	}
}

func TestActionOf(t *testing.T) {
	cases := []struct {
		name string
		req  Request
		want Action
	}{
		{"plain get", Request{Method: "get", URL: "http://h/a"},
			Action{Method: "GET", ContentType: "none", ParamLoc: "none", Payload: "none"}},
		{"sqli in query", Request{Method: "GET", URL: "http://h/a?id=1%27%20or%201=1--&x=2"},
			Action{Method: "GET", ContentType: "none", ParamLoc: "query", Payload: "sqli", Params: 2}},
		{"traversal in path", Request{Method: "GET", URL: "http://h/files/..%2f..%2fetc/passwd"},
			Action{Method: "GET", ContentType: "none", ParamLoc: "none", Payload: "traversal"}},
		{"login form", Request{Method: "POST", URL: "http://h/login", Headers: hdr("Content-Type", "application/x-www-form-urlencoded"),
			Body: []byte("username=alice&password=hunter2")},
			Action{Method: "POST", ContentType: "form", ParamLoc: "body", Payload: "credential", Params: 2, Size: 1}},
		{"xss in json", Request{Method: "PUT", URL: "http://h/p?v=1", Headers: hdr("Content-Type", "application/json", "Authorization", "Bearer t"),
			Body: []byte(`{"bio":"<script>alert(1)</script>","age":3}`)},
			Action{Method: "PUT", ContentType: "json", ParamLoc: "mixed", Payload: "xss", Params: 3, Size: 1, AuthTier: 2}},
		{"odd method", Request{Method: "PROPFIND", URL: "http://h/", Headers: hdr("Cookie", "s=1")},
			Action{Method: "OTHER", ContentType: "none", ParamLoc: "none", Payload: "none", AuthTier: 1}},
	}
	for _, c := range cases {
		if got, _ := ActionOf(c.req); got != c.want {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
}

// What ActionOf hands to the structure reader never holds a password.
func TestActionEchoLeavesPasswordsOut(t *testing.T) {
	_, echo := ActionOf(Request{
		Method: "POST", URL: "http://h/login?next=/home", Headers: hdr("Content-Type", "application/json"),
		Body: []byte(`{"user":"alice","password":"hunter2-PASSWORD","profile":{"pwd":"second-PASSWORD"}}`),
	})
	if !slices.Contains(echo, "alice") || !slices.Contains(echo, "/home") {
		t.Fatalf("echo misses what the request sent: %q", echo)
	}
	if joined := strings.Join(echo, "|"); strings.Contains(joined, "PASSWORD") {
		t.Fatalf("a password reached the echo list: %q", echo)
	}
}

// An observation and an action hold numbers, hashes and fixed words only,
// whatever the exchange held.
func TestCanonicalFormHoldsNoValue(t *testing.T) {
	req := Request{
		Method: "POST", URL: "http://shop.example.test/account/private-path?apikey=URLSECRET5566",
		Headers: hdr("Authorization", "Bearer TOKENSECRET123456", "Cookie", "sid=COOKIESECRET998877",
			"Content-Type", "application/x-www-form-urlencoded"),
		Body: []byte("user=alice%40example.test&password=PASSWORDSECRET42"),
	}
	act, echo := ActionOf(req)
	sh := ShapeOf(200, "application/json", hdr("Set-Cookie", "sid=SETCOOKIESECRET4455; HttpOnly", "X-Request-Id", "REQIDSECRET"),
		[]byte(`{"email":"alice@example.test","reset_token":"BODYSECRET112233","BODYKEYSECRET0123456789abcdef":1}`), echo)
	key := cellKey{7, ActorAnon, endpointKey(req.Method, "shop.example.test", "/account/private-path")}
	st := newTaskState()
	_, next, _, _, _ := st.step(key, sh, 200, act.AuthTier, BlockNone)
	raw, err := json.Marshal(struct {
		Obs   Observation
		Act   Action
		Creds Credentials
	}{next, act, CredentialsOf(req.Headers, hdr("Set-Cookie", "sid=SETCOOKIESECRET4455"))})
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"SECRET", "alice", "example.test", "private-path", "hunter", "apikey", "reset_token"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatalf("%q reached the canonical form: %s", secret, raw)
		}
	}
}

func TestCredentialsOf(t *testing.T) {
	c := CredentialsOf(hdr("Authorization", "Bearer abcdefghijklmnopqrstuvwxyz0123456789", "Cookie", "a=b"), hdr("Set-Cookie", "x=y"))
	want := Credentials{Authorization: true, Scheme: "bearer", Cookie: true, SetCookie: true, Entropy: 2}
	if c != want {
		t.Fatalf("got %+v, want %+v", c, want)
	}
	if none := CredentialsOf(nil, nil); none != (Credentials{}) {
		t.Fatalf("no credentials: %+v", none)
	}
}

func TestBlockOf(t *testing.T) {
	for _, c := range []struct {
		status     int
		checkpoint bool
		want       string
	}{{200, false, BlockNone}, {403, false, BlockNone}, {403, true, BlockFilter}, {429, false, BlockRateLimit}, {503, false, BlockUnavailable}} {
		if got := BlockOf(c.status, c.checkpoint); got != c.want {
			t.Errorf("BlockOf(%d, %v) = %q, want %q", c.status, c.checkpoint, got, c.want)
		}
	}
}

// StateSignal reports the headers that announce a state change, whatever the
// body says.
func TestShapeReportsStateSignalHeaders(t *testing.T) {
	cases := []struct {
		name    string
		headers []Header
		want    bool
	}{
		{"no state header", hdr("Content-Type", "application/json", "Server", "nginx"), false},
		{"set-cookie", hdr("Set-Cookie", "sid=1; Path=/"), true},
		{"set-cookie with case and spaces", hdr("  SET-COOKIE ", "sid=1"), true},
		{"location", hdr("Location", "/login"), true},
		{"www-authenticate", hdr("WWW-Authenticate", `Basic realm="admin"`), true},
		{"other header", hdr("X-Request-Id", "abc"), false},
	}
	for _, tc := range cases {
		sh := ShapeOf(404, "application/json", tc.headers, []byte(`{"error":"not found"}`), nil)
		if sh.StateSignal != tc.want {
			t.Fatalf("%s: StateSignal = %v, want %v", tc.name, sh.StateSignal, tc.want)
		}
	}
}
