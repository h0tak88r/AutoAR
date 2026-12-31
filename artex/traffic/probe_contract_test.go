package traffic

import (
	"slices"
	"strings"
	"testing"
)

func TestProbeFieldEdits(t *testing.T) {
	t.Parallel()
	x := AccessExchange{Body: []byte(`{"user":{"id":12345678901234567890,"tags":["a"],"on":true,"who":{},"no":null,"n":"<b>"},"list":[{"k":1}]}`)}
	fields, err := ProbeFields(x, "user")
	var got []string
	for _, f := range fields {
		got = append(got, f.Name+":"+f.Type)
	}
	if want := "id:number n:string no:null on:boolean tags:array who:object"; err != nil || strings.Join(got, " ") != want {
		t.Errorf("%v %v", got, err)
	}
	set, err := WithProbeField(x, "list.0", "k", map[string]any{"a": "<x>"})
	if err != nil || !strings.Contains(string(set.Body), `"list":[{"k":{"a":"<x>"}}]`) || !strings.Contains(string(set.Body), "12345678901234567890") {
		t.Errorf("%s %v", set.Body, err)
	}
	gone, err := WithoutProbeField(x, "user", "id")
	if err != nil || strings.Contains(string(gone.Body), "1234567") || !strings.Contains(string(x.Body), "1234567") {
		t.Errorf("%s %v", gone.Body, err)
	}
	for _, object := range []string{"nope", "user.id", "user.id.x", "list", "list.1", "list.-1", "list.x"} {
		if _, err := ProbeFields(x, object); err == nil {
			t.Errorf("%s is not an object", object)
		}
	}
}

func TestProbeSays(t *testing.T) {
	t.Parallel()
	read := func(status int, body string, masks ...ProbeMask) ProbeSays {
		return NewProbeSays(AccessAnswer{Status: status, Body: []byte(body)}, []string{"Hunter22"}, masks...)
	}
	base := read(400, `{"error":"bad","id":17,"at":"2026-01-02T03:04:05Z","req":"0a1b2c3d4e5f"}`)
	if !base.Same(read(400, `{"at":"2027-11-12T13:14:15Z","id":9999,"error":"bad","req":"ffee00112233"}`), nil) {
		t.Error("numbers, dates and ids change by themselves")
	}
	if base.Same(read(422, `{"error":"bad","id":17,"at":"2026-01-02T03:04:05Z","req":"0a1b2c3d4e5f"}`), nil) || base.Same(read(400, `{"error":"worse","id":1,"at":"2026-01-02T03:04:05Z","req":"0a1b2c3d4e5f"}`), nil) {
		t.Error("another status or text is another answer")
	}
	// What only one side has counts both ways, unless its path changes by itself.
	short := read(400, `{"error":"bad"}`)
	if short.Same(base, nil) || base.Same(short, nil) || !short.Same(base, ProbeVolatile(base, short)) || !short.Same(base, ProbeVolatile(short, base)) {
		t.Error("a missing field is a difference")
	}
	got := read(400, `{"errors":{"zqabc":["ZQABC zqabc is wrong, zqabc-zqabcd: Hunter22"]}}`, ProbeMask{"zqabc", "{name}"}).New(base, nil)
	if want := []string{"/errors/{name}/#={name} {name} is wrong, {name}-zqabcd: <redacted>"}; !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
	// A path that changes by itself still does once a name in it is masked.
	a, b := read(200, `{"role":"x"}`), read(200, `{"role":"y"}`)
	mask := ProbeMask{"role", "{name}"}
	if !read(200, `{"role":"x"}`, mask).Same(read(200, `{"role":"z"}`, mask), ProbeVolatile(a, b)) {
		t.Error("a volatile path is compared")
	}
	if page := read(400, `<html><script>var a=1</script><p>name  is required</p></html>`).New(short, nil); !slices.Equal(page, []string{"=name is required"}) {
		t.Errorf("%q", page)
	}
	// Bracketed scalar validation strings must not be discarded as container markers.
	if got := read(200, `{"error":"[email is required]","empty":"{}"}`).New(read(200, `{"ok":true}`), nil); !slices.Equal(got, []string{"/empty={}", "/error=[email is required]"}) {
		t.Errorf("bracketed scalar dropped: %q", got)
	}
	// Multi-space secrets in HTML fallback responses must be redacted before
	// whitespace normalization collapses their spaces.
	htmlSays := NewProbeSays(AccessAnswer{Status: 400, Body: []byte("<p>email is required: violet   meadow</p>")}, []string{"violet   meadow"})
	htmlNew := htmlSays.New(read(200, `{"ok":true}`), nil)
	if !slices.Equal(htmlNew, []string{"=email is required: <redacted>"}) {
		t.Errorf("HTML multi-space secret not redacted cleanly: %q", htmlNew)
	}
	// The same for spaces that only the page reader decodes, and before a long
	// page is cut.
	for _, body := range []string{"<p>wrong: violet&#32;&#32;&#x20;meadow</p>", "<p>wrong: violet&nbsp;<b>meadow</b></p>", "<p>wrong: violet&#10;meadow</p>"} {
		says := NewProbeSays(AccessAnswer{Status: 400, Body: []byte(body)}, []string{"violet   meadow"})
		if got := says.New(read(200, `{"ok":true}`), nil); !slices.Equal(got, []string{"=wrong: <redacted>"}) {
			t.Errorf("%s: %q", body, got)
		}
	}
	repeated := NewProbeSays(AccessAnswer{Status: 400, Body: []byte("<p>violet is wrong: violet&#32;&#x20;meadow, go&#160;go&#9;home, la&nbsp;la&nbsp;land, &#320;</p>")}, []string{"violet   meadow", "go go home", "la la land"})
	if got := repeated.New(read(200, `{"ok":true}`), nil); !slices.Equal(got, []string{"=violet is wrong: <redacted>, " + string(rune(320))}) {
		t.Errorf("a secret with a word the page has already: %q", got)
	}
	long := NewProbeSays(AccessAnswer{Status: 400, Body: []byte("<p>" + strings.Repeat("w", 4085) + " violet&#32;meadow</p>")}, []string{"violet meadow"})
	if got := long.New(read(200, `{"ok":true}`), nil); len(got) != 1 || strings.Contains(got[0], "viol") {
		t.Errorf("a cut page shows a part of the secret: %q", got[0][4080:])
	}
	// An empty container is something an answer says; a filled one is said by its
	// content only.
	plain := read(200, `{"ok":true}`)
	for body, want := range map[string][]string{
		`{"ok":true,"tags":[]}`:                      {"/tags=(empty array)"},
		`{"meta":{},"ok":true}`:                      {"/meta=(empty object)"},
		`{"ok":true,"a":{"b":[]},"ab":{}}`:           {"/a/b=(empty array)", "/ab=(empty object)"},
		`{"ok":true,"l":[[],{}]}`:                    {"/l/#=(empty array)", "/l/#=(empty object)"},
		`{"ok":true,"a":{"b":1},"l":[{"c":"[]"},2]}`: {"/a/b={n}", "/l/#/c=[]", "/l/#={n}"},
	} {
		slices.Sort(want)
		for range 8 { // a map has no order
			if got := read(200, body).New(plain, nil); !slices.Equal(got, want) || read(200, body).Same(plain, nil) {
				t.Fatalf("%s: %q, want %q", body, got, want)
			}
		}
	}
	if read(200, `{}`).Same(read(200, `[]`), nil) || read(200, `{"a":[]}`).Same(read(200, `{"a":{}}`), nil) || !read(200, `[]`).Same(read(200, `[]`), nil) {
		t.Error("an empty list and an empty object are two answers")
	}
	// An empty container is counted once, and the text of an answer is counted too.
	if read(200, `{"`+strings.Repeat("k", 100)+`":[[]`+strings.Repeat(",1", 25000)+"]}").Unusable || !read(200, `["`+strings.Repeat("x", probeJSONMaxBytes)+`"]`).Unusable {
		t.Error("the size limit of a JSON answer moved")
	}
	if got := read(200, `{"Hunter22":{}}`).New(plain, map[string]bool{}); !slices.Contains(got, "/<redacted>=(empty object)") {
		t.Errorf("%q", got)
	}
	// Deeply nested JSON exceeding probeJSONMaxBytes must be marked Unusable
	// and never compare as Same.
	var deep strings.Builder
	deep.WriteString(`{"`)
	deep.WriteString(strings.Repeat("k", 262144))
	deep.WriteString(`":`)
	for range 512 {
		deep.WriteString(`{"a":`)
	}
	deep.WriteString(`"before"`)
	for range 512 {
		deep.WriteString(`}`)
	}
	deep.WriteString(`}`)
	u1 := read(200, deep.String())
	u2 := read(200, strings.Replace(deep.String(), `"before"`, `"after"`, 1))
	if !u1.Unusable || !u2.Unusable || u1.Same(u2, nil) || u1.Same(u1, nil) {
		t.Errorf("expected Unusable=true and Same=false for deep JSON: u1=%v u2=%v", u1.Unusable, u2.Unusable)
	}
}

func TestProbeNames(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		text, field string
		want        bool
	}{
		{"user_id is required", "userId", true}, {"UserId is required", "user_id", true}, {"/errors/user-id=bad", "userId", true},
		{"invalid", "id", false}, {"id: invalid", "id", true}, {"email is missing", "mail", false}, {"anything", "_", false},
		{"Key: 'Login.Email' failed", "email", true},
	} {
		if got := ProbeNames(c.text, c.field); got != c.want {
			t.Errorf("%q names %q: %v", c.text, c.field, got)
		}
	}
}

func TestProbeBodySecrets(t *testing.T) {
	t.Parallel()
	got := ProbeBodySecrets([]byte(`{"name":"bob","password":"pw","auth_token":{"v":["t0ken",77]},"on":true,"api_key":"","token":false,"again":{"password":"pw"},"text":"password"}`))
	if want := []string{"t0ken", "77", "pw"}; !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
	if got := ProbeBodySecrets([]byte(`{"password":["aa","bb","aa"]}`)); !slices.Equal(got, []string{"aa", "bb"}) {
		t.Errorf("repeated: %q", got)
	}
	if got := ProbeBodySecrets([]byte("password=x")); got != nil {
		t.Errorf("%q", got)
	}
	nested := ProbeBodySecrets([]byte(`{"passphrase":"phrase-alpha","auth":{"passcode":"code-beta","pin":["pin-gamma","pin-delta"],"verification_code":{"value":"verify-epsilon"}},"opinion":"public-text"}`))
	if want := []string{"verify-epsilon", "phrase-alpha", "code-beta", "pin-delta", "pin-gamma"}; !slices.Equal(nested, want) {
		t.Errorf("login/verification secrets: got %q, want %q", nested, want)
	}
}

func TestProbeRefusalWords(t *testing.T) {
	t.Parallel()
	for _, s := range []string{`json: unknown field "{name}"`, "Unrecognized key(s) in object: '{name}'", "property {name} should not exist", "Additional properties are not allowed", "/detail/#/type=extra_forbidden"} {
		if !ProbeUnknownField(s) {
			t.Errorf("%q refuses an unknown field", s)
		}
	}
	for _, s := range []string{"{name} must be a boolean", "{name} is required", "Expected string, received object"} {
		if ProbeUnknownField(s) || !ProbeRefuses(s) {
			t.Errorf("%q refuses a value", s)
		}
	}
	if ProbeRefuses("/received/{name}={value}") {
		t.Error("an echo is no refusal")
	}
	// Field paths named "error" must not trigger refusal when their values are benign.
	for _, s := range []string{"/error={n}", "/error/{value}={value}", "/invalid=ok", "=ok"} {
		if ProbeRefuses(s) {
			t.Errorf("%q must not read as a refusal", s)
		}
	}
	for _, s := range []string{"/error=email is required", "/errors/email=invalid", "=email is required"} {
		if !ProbeRefuses(s) {
			t.Errorf("%q must read as a refusal", s)
		}
	}
}
