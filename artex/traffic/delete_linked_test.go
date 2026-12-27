package traffic

import (
	"net/http"
	"net/url"
	"testing"
	"time"
)

type linkedStep struct{ method, path, headers, sent, form, answer string }

// linkedProxy is a proxy whose hunt 7 has two linked browsers: attacker and victim.
func linkedProxy(t *testing.T, logins ...string) (add func(...linkedStep), ask func(method, path string) string) {
	t.Helper()
	tr, _, _ := startProxy(t)
	tr.SetDeleteHooks(DeleteHooks{
		Logins: func(string) []string { return logins },
		LinkedAccount: func(task string, h http.Header) string {
			if task != "7" || h.Get("X-Uid") != "" {
				return ""
			}
			return map[string]string{"sid=browser": "attacker", "sid=second": "victim"}[h.Get("Cookie")]
		},
	})
	add = func(steps ...linkedStep) {
		t.Helper()
		for _, s := range steps {
			if s.headers == "" {
				s.headers = "Cookie: sid=browser\r\n"
			}
			if s.sent != "" {
				s.headers += "Content-Type: application/json\r\n"
			}
			kind := map[string]string{"<html>": "text/html", "var a;": "text/javascript"}[s.answer]
			if kind == "" {
				kind = "application/json"
			}
			if _, err := tr.RecordWireExchange(WireExchange{TaskID: "7", Method: s.method, URL: "https://app.example.com" + s.path,
				RequestHead: []byte(s.method + " " + s.path + " HTTP/1.1\r\n" + s.headers + "\r\n"), RequestBody: []byte(s.sent + s.form),
				ResponseHead: []byte("HTTP/1.1 200 OK\r\nDate: " + time.Now().UTC().Format(http.TimeFormat) + "\r\nContent-Type: " + kind + "\r\n\r\n"), ResponseBody: []byte(s.answer)}); err != nil {
				t.Fatal(err)
			}
		}
	}
	ask = func(method, path string) string {
		t.Helper()
		u, err := url.Parse("https://app.example.com" + path)
		if err != nil {
			t.Fatal(err)
		}
		h, body := http.Header{"Cookie": {"sid=browser"}}, []byte(nil)
		if method != "DELETE" {
			h.Set("Content-Type", "application/json")
			body = []byte(`{"role":"admin"}`)
		}
		return tr.CheckRequest("7", method, u, h, body)
	}
	return add, ask
}

const (
	bossAnswer  = `{"id":4711,"email":"Boss@example.com","account":{"id":4710,"name":"acme"}}`
	guestAnswer = `{"id":4712,"email":"guest@example.org"}`
	profilePath = "/api/v1/users/me/"
)

var (
	bossAsks  = linkedStep{method: "GET", path: profilePath, answer: bossAnswer}
	bossRead  = linkedStep{method: "GET", path: "/api/v1/users/4711/", answer: `{"id":4711,"email":"boss@example.com"}`}
	guestRead = linkedStep{method: "GET", path: "/api/v1/users/4712/", answer: guestAnswer}
)

// The account of a linked browser is no stranger as soon as the target has said whose it is.
// Nobody has to type it in. What else such an answer could mean says nothing.
func TestAccountOfALinkedBrowserIsNoStranger(t *testing.T) {
	get := func(path, answer string) linkedStep { return linkedStep{method: "GET", path: path, answer: answer} }
	boss, guest := "/api/v1/users/4711/", "/api/v1/users/4712/"
	for _, c := range []struct {
		name  string
		steps []linkedStep
		path  string
		sent  bool
	}{
		{"its profile", []linkedStep{bossAsks, bossRead}, boss, true},
		{"read before it was known", []linkedStep{bossRead, bossAsks}, boss, true},
		{"in a wrapper", []linkedStep{get("/api/me", `{"data":{"user":`+bossAnswer+`}}`), bossRead}, boss, true},
		{"as a JSON:API resource", []linkedStep{get("/api/me", `{"data":{"type":"users","id":"4711","attributes":{"email":"boss@example.com"}}}`), bossRead}, boss, true},
		{"beside its company", []linkedStep{get("/api/me", `{"user":`+bossAnswer+`,"account":{"id":4710,"name":"acme"}}`), bossRead}, boss, true},
		{"nobody asked who it is", []linkedStep{bossRead}, boss, false},
		{"another user", []linkedStep{bossAsks, bossRead, guestRead}, guest, false},
		{"signed in as somebody else", []linkedStep{{method: "GET", path: profilePath, headers: "Cookie: sid=stolen\r\n", answer: guestAnswer}, guestRead}, guest, false},
		{"a header that names a user", []linkedStep{{method: "GET", path: profilePath, headers: "Cookie: sid=browser\r\nX-Uid: 4712\r\n", answer: guestAnswer}, guestRead}, guest, false},
		{"a flaw shows another profile", []linkedStep{bossAsks, get(profilePath, guestAnswer), guestRead}, guest, false},
		{"a flaw shows another profile first", []linkedStep{get(profilePath, guestAnswer), bossAsks, guestRead}, guest, false},
		{"a user in the query", []linkedStep{get(profilePath+"?user=4712", guestAnswer), guestRead}, guest, false},
		{"a user in front of it", []linkedStep{get("/api/v1/users/4712/me", guestAnswer), guestRead}, guest, false},
		{"a user name in front of it", []linkedStep{get("/api/v1/users/guest/me", guestAnswer), guestRead}, guest, false},
		{"a path with two readings", []linkedStep{get("/api/v1/users/4712%3f/me", guestAnswer), guestRead}, guest, false},
		{"a part of the profile", []linkedStep{get(profilePath+"manager/", guestAnswer), guestRead}, guest, false},
		{"what is delivered to somebody", []linkedStep{get("/api/deliveries/me", `{"id":31,"customer":`+guestAnswer+`}`), guestRead}, guest, false},
		{"a customer in it", []linkedStep{get(profilePath, `{"sub":"4711","customer":`+guestAnswer+`}`), guestRead}, guest, false},
		{"after it posed as somebody", []linkedStep{{method: "POST", path: "/api/admin/users/4712/impersonate", sent: `{}`, answer: `{}`}, get(profilePath, guestAnswer), guestRead}, guest, false},
		{"after it posed by a link", []linkedStep{{method: "GET", path: "/admin/users/4712/impersonate", answer: "<html>"}, get(profilePath, guestAnswer), guestRead}, guest, false},
		{"after it posed by a word in the query", []linkedStep{{method: "GET", path: "/admin?_switch_user=guest", answer: "<html>"}, get(profilePath, guestAnswer), guestRead}, guest, false},
		{"after it posed by a mutation", []linkedStep{{method: "POST", path: "/graphql", sent: `{"query":"mutation{impersonateUser(id:4712){ok}}"}`, answer: `{"data":{"impersonateUser":{"ok":true}}}`}, get(profilePath, guestAnswer), guestRead}, guest, false},
		{"after a file with such a name", []linkedStep{{method: "GET", path: "/assets/bootstrap-switch.min.js", answer: "var a;"}, bossAsks, bossRead}, boss, true},
		{"known before it posed as somebody", []linkedStep{bossAsks, {method: "POST", path: "/api/admin/users/4712/impersonate", sent: `{}`, answer: `{}`}, get(profilePath, guestAnswer), bossRead}, boss, true},
		{"its address changed by the hunt", []linkedStep{bossAsks, {method: "PATCH", path: boss, sent: `{"email":"boss+new@example.net"}`, answer: `{}`}, get(boss, `{"id":4711,"email":"boss+new@example.net"}`)}, boss, true},
		{"the id of its profile", []linkedStep{get(profilePath, `{"id":4712,"user_id":4711,"email":"boss@example.com"}`), guestRead}, guest, false},
		{"its only invitation", []linkedStep{get("/api/invitations/my", `[`+guestAnswer+`]`), guestRead}, guest, false},
		{"a list with one user", []linkedStep{get(profilePath, `[`+guestAnswer+`]`), guestRead}, guest, false},
		{"a delegate beside it", []linkedStep{get(profilePath, `{"sub":"4711","email":"boss@example.com","delegates":[`+guestAnswer+`]}`), guestRead}, guest, false},
		{"a manager in it", []linkedStep{get(profilePath, `{"sub":"4711","name":"Boss","manager":`+guestAnswer+`}`), guestRead}, guest, false},
		{"an address the hunt wrote", []linkedStep{{method: "PATCH", path: boss, sent: `{"email":"guest@example.org"}`, answer: `{}`},
			get(profilePath, `{"id":4711,"email":"guest@example.org"}`), guestRead}, guest, false},
		{"an address the hunt wrote in a form", []linkedStep{{method: "POST", path: boss, headers: "Cookie: sid=browser\r\nContent-Type: application/x-www-form-urlencoded\r\n", form: "_method=patch&user%5Bemail%5D=guest%40example.org", answer: `{}`},
			get(profilePath, `{"id":4711,"email":"guest@example.org"}`), guestRead}, guest, false},
		{"a masked address", []linkedStep{get(profilePath, `{"id":4711,"email":"g***@example.org"}`), get(guest, `{"id":4712,"email":"g***@example.org"}`)}, guest, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			add, ask := linkedProxy(t)
			add(c.steps...)
			if why := ask("PATCH", c.path); (why == "") != c.sent {
				t.Errorf("PATCH %s: %q", c.path, why)
			}
			if why := ask("DELETE", c.path); why == "" {
				t.Error("the account itself may be deleted")
			}
		})
	}
}

// What a hunt may do with the things of a linked account: change them, and delete what it made.
func TestWhatALinkedAccountOwns(t *testing.T) {
	const owner = `"owner":{"id":4711,"email":"boss@example.com"}`
	add, ask := linkedProxy(t, "tester@example.com")
	add(linkedStep{method: "GET", path: "/api/v1/users/1/", headers: "Cookie: sid=typed\r\n", answer: `{"id":1,"email":"tester@example.com"}`}, bossAsks,
		linkedStep{method: "GET", path: "/api/v1/companies/4710", answer: `{"id":4710,"name":"acme",` + owner + `}`},
		linkedStep{method: "GET", path: "/api/v1/projects/77", answer: `{"id":77,"name":"old",` + owner + `}`},
		linkedStep{method: "GET", path: "/api/v1/projects/76", answer: `{"id":76,"owner_id":4711}`},
		linkedStep{method: "GET", path: "/api/v1/projects/75", answer: `{"id":75,"owner_id":4711,"creator":{"email":"guest@example.org"}}`},
		linkedStep{method: "GET", path: "/api/v1/me/sessions", answer: `[{"id":91,"user":{"id":4711,"email":"boss@example.com"}}]`},
		linkedStep{method: "GET", path: "/api/v1/tickets", answer: `[{"id":70,"created_by":"tester@example.com"}]`},
		linkedStep{method: "GET", path: "/api/v1/tickets/70", answer: `{"id":70,` + owner + `}`},
		linkedStep{method: "GET", path: "/api/v1/tickets/71", answer: `{"id":71,"owner_username":"boss@example.com","requester_username":"tester@example.com"}`},
		linkedStep{method: "GET", path: "/api/v1/projects/78", answer: `{"id":78,"name":"theirs","owner":` + guestAnswer + `}`},
		linkedStep{method: "POST", path: "/api/v1/projects", sent: `{"name":"hunt 7f3a"}`, answer: `{"id":79,"name":"hunt 7f3a","created_at":"` + time.Now().UTC().Format(time.RFC3339) + `",` + owner + `}`},
		linkedStep{method: "GET", path: "/api/v1/projects/79", answer: `{"id":79,"name":"hunt 7f3a",` + owner + `}`})
	for _, c := range []struct {
		method, path string
		sent         bool
	}{
		{"PATCH", "/api/v1/companies/4710", true}, {"PATCH", "/api/v1/projects/77", true}, {"PATCH", "/api/v1/projects/79", true}, {"PATCH", "/api/v1/projects/78", false},
		{"PATCH", "/api/v1/projects/76", true}, {"PATCH", "/api/v1/projects/75", false},
		{"DELETE", "/api/v1/me/sessions/91", false}, {"DELETE", "/api/v1/tickets/70", false}, {"DELETE", "/api/v1/tickets/71", false}, {"DELETE", "/api/v1/projects/76", false},
		{"DELETE", "/api/v1/companies/4710", false}, {"DELETE", "/api/v1/projects/77", false}, {"DELETE", "/api/v1/projects/78", false}, {"DELETE", "/api/v1/projects/79", true},
	} {
		if why := ask(c.method, c.path); (why == "") != c.sent {
			t.Errorf("%s %s: %q", c.method, c.path, why)
		}
	}
}

// A linked account that is known makes nobody else a stranger: not the second one, nor the
// company of the first.
func TestALinkedAccountMakesNobodyAStranger(t *testing.T) {
	add, ask := linkedProxy(t)
	add(bossAsks,
		linkedStep{method: "GET", path: "/api/v1/orders/55", headers: "Cookie: sid=second\r\n", answer: `{"id":55,"user_id":4800}`},
		linkedStep{method: "GET", path: "/api/v1/accounts/4710", answer: `{"id":4710,"name":"acme"}`})
	for _, path := range []string{"/api/v1/orders/55", "/api/v1/accounts/4710"} {
		if why := ask("PATCH", path); why != "" {
			t.Errorf("PATCH %s: %s", path, why)
		}
	}
}

// The number of a profile is not the number of a user.
func TestLinkedProfileHasANumberOfItsOwn(t *testing.T) {
	const guest = `{"id":31,"email":"guest@example.org"}`
	for path, answer := range map[string]string{
		"/api/v1/profiles/me": `{"id":31,"email":"boss@example.com"}`,
		"/api/v1/accounts/me": `{"id":31,"email":"boss@example.com"}`,
		"/api/me":             `{"profile":{"id":31,"email":"boss@example.com"}}`,
		"/api/v1/me":          `{"id":31,"email":"boss@example.com"}`, // and here an answer says so
	} {
		add, ask := linkedProxy(t)
		add(linkedStep{method: "GET", path: path, answer: answer}, linkedStep{method: "GET", path: "/api/v1/users/31", answer: guest},
			linkedStep{method: "GET", path: "/api/v1/projects/78", answer: `{"id":78,"owner_id":31}`})
		if why := ask("PATCH", "/api/v1/projects/78"); why == "" {
			t.Errorf("%s: a stranger's project was changed", path)
		}
	}
}

// The same where no answer shows the stranger's address, so that nothing speaks against the
// number: of an account it is no user id either.
func TestLinkedAccountNumberIsNoUserID(t *testing.T) {
	for name, c := range map[string]struct {
		path, answer string
		allowed      bool
	}{
		"path":      {"/api/v1/accounts/me", `{"id":31,"email":"boss@example.com"}`, false},
		"wrapped":   {"/api/me", `{"account":{"id":31,"email":"boss@example.com"}}`, false},
		"json:api":  {"/api/me", `{"data":{"type":"accounts","id":"31","attributes":{"email":"boss@example.com"}}}`, false},
		"profile":   {"/api/me", `{"profile":{"id":31,"email":"boss@example.com"}}`, false},
		"user":      {"/api/me", `{"user":{"id":31,"email":"boss@example.com"}}`, true},
		"users":     {"/api/v1/users/me", `{"id":31,"email":"boss@example.com"}`, true},
		"api:users": {"/api/me", `{"data":{"type":"users","id":"31","attributes":{"email":"boss@example.com"}}}`, true},
		"named":     {"/api/v1/accounts/me", `{"id":9,"user_id":31,"email":"boss@example.com"}`, true},
	} {
		add, ask := linkedProxy(t, "tester@example.com")
		add(linkedStep{method: "GET", path: "/api/v1/users/1", answer: `{"id":1,"email":"tester@example.com"}`},
			linkedStep{method: "GET", path: c.path, answer: c.answer},
			linkedStep{method: "GET", path: "/api/v1/users/31", answer: `{"id":31,"username":"guest"}`},
			linkedStep{method: "GET", path: "/api/v1/projects/78", answer: `{"id":78,"owner_id":31}`})
		for _, path := range []string{"/api/v1/users/31", "/api/v1/projects/78"} {
			if why := ask("PATCH", path); (why == "") != c.allowed {
				t.Errorf("%s: PATCH %s: %q", name, path, why)
			}
			if why := ask("DELETE", path); why == "" {
				t.Errorf("%s: DELETE %s was sent", name, path)
			}
		}
	}
}

// Two addresses for one sign-in: nobody knows which is which, however often one comes back.
func TestLinkedAccountWithTwoAddresses(t *testing.T) {
	add, ask := linkedProxy(t)
	add(bossAsks, linkedStep{method: "GET", path: profilePath, answer: guestAnswer}, guestRead)
	for range 2 {
		if why := ask("PATCH", "/api/v1/users/4712/"); why == "" {
			t.Fatal("a stranger was changed")
		}
		add(linkedStep{method: "GET", path: profilePath, answer: guestAnswer})
	}
}

// A change that was refused goes through at once when the agent has done what it was told.
func TestLinkedAccountIsKnownAtOnce(t *testing.T) {
	add, ask := linkedProxy(t)
	add(bossRead)
	if why := ask("PATCH", "/api/v1/users/4711/"); why == "" {
		t.Fatal("a stranger was changed")
	}
	add(bossAsks)
	if why := ask("PATCH", "/api/v1/users/4711/"); why != "" {
		t.Errorf("after /me: %s", why)
	}
}

// An account that the operator typed in by its user name stays a test account when its
// browser is linked too.
func TestLinkedAccountThatWasTypedIn(t *testing.T) {
	add, ask := linkedProxy(t, "tess")
	add(linkedStep{method: "GET", path: profilePath, answer: `{"id":4711,"email":"boss@example.com","username":"tess"}`},
		linkedStep{method: "GET", path: "/api/v1/users/4711", answer: `{"id":4711,"username":"tess"}`},
		linkedStep{method: "GET", path: "/api/v1/projects/77", answer: `{"id":77,"owner_id":4711}`})
	for _, method := range []string{"PATCH", "DELETE"} {
		if why := ask(method, "/api/v1/projects/77"); why != "" {
			t.Errorf("%s: %s", method, why)
		}
	}
}
