package intercept

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

func signInOf(host, account string) string {
	return "curl -s -X POST https://" + host + "/api/auth/login -H 'Content-Type: application/json' -d '{\"email\":\"" + account + "\",\"code\":\"1\"}'"
}

func TestSignInsAndSearchesNeedNoReservation(t *testing.T) {
	code := func(s string) json.RawMessage {
		in, _ := json.Marshal(map[string]string{"code": s})
		return in
	}
	raw := func(s string) json.RawMessage { return json.RawMessage(s) }
	for _, c := range []struct {
		tool   string
		in     json.RawMessage
		takes  bool // the host
		signs  bool
		method string
		text   string
	}{
		{tool: "Bash", in: bash(signInOf(lineApp, "hunter+a1@example.com")), signs: true},
		{tool: "Bash", in: bash("T=$(curl -s https://app.example.com/oauth/token -d grant_type=refresh_token -d \"refresh_token=$R\" | jq -r .access_token); curl -s https://app.example.com/me -H \"Authorization: Bearer $T\""), signs: true},
		{tool: "Bash", in: bash("curl -s \"$B/v1/token/refresh\" -d a=1 -o out.json; cat https://app.example.com"), signs: true},
		{tool: "Bash", in: bash("curl -s -X POST 'https://app.example.com/api/items/search?page=2' --json '{\"q\":\"a\"}'")},
		{tool: "Bash", in: bash("python3 - <<'E'\nimport requests\nr = requests.post('https://app.example.com/api/v1/api-token-refresh/', json={'token': t})\nprint(requests.get('https://app.example.com/me', headers={'A': r.json()['token']}).text)\nE"), signs: true},
		{tool: "py_exec", in: code("import urllib.request as u\nq = u.Request(B + '/api/auth/refresh', data=b'', method='POST')\nprint(u.urlopen(q).read(), 'https://app.example.com')"), signs: true},
		{tool: "py_exec", in: code("import requests\ns = requests.Session()\ns.post(f\"https://app.example.com/login\", data={'a': (1, 2)})\nprint(s.get('https://app.example.com/me').text)"), signs: true},
		{tool: "py_exec", in: code("requests.request('POST', 'https://app.example.com/api/lookup', json={})")},
		{tool: "RawHTTP", in: raw(`{"method":"POST","url":"https://app.example.com/session","body":"a=1"}`), signs: true},
		{tool: "RawHTTP", in: raw(`{"requests":[{"method":"POST","url":"https://app.example.com/login","body":"a=1"},{"url":"https://app.example.com/me"}]}`), signs: true},
		{tool: "RawHTTP", in: raw(`{"url":"https://app.example.com/","raw_wire":"POST /login HTTP/1.1\r\nHost: app.example.com\r\nContent-Length: 3\r\n\r\na=1"}`), signs: true},
		{tool: "own", text: "https://app.example.com/login", method: "POST", signs: true},
		{tool: "own", text: "curl -s https://app.example.com/login -d a=1", signs: true},
		{tool: "Bash", in: bash("curl -X POST https://app.example.com/login -d \"code=$(jq -r .code a.json)\"; cat <(curl -s https://app.example.com/me)"), signs: true},
		{tool: "Bash", in: bash("curl -X POST https://app.example.com/items/search -d \"token=$(curl -s https://app.example.com/oauth/token -d a=1)\""), signs: true},

		{tool: "Bash", in: bash("curl -X POST https://app.example.com/items -d a=1"), takes: true},
		{tool: "Bash", in: bash(signInOf(lineApp, "hunter+a1@example.com") + "; curl -X POST https://app.example.com/items -d a=1"), takes: true, signs: true},
		{tool: "Bash", in: bash("curl -X DELETE https://app.example.com/session"), takes: true},
		{tool: "Bash", in: bash("curl -X POST https://app.example.com/login -d \"id=$(curl -s -X POST https://app.example.com/items -d a=1)\""), takes: true, signs: true},
		{tool: "Bash", in: bash("curl -X POST https://app.example.com/login -H \"A: `python3 make.py`\""), takes: true, signs: true},
		{tool: "Bash", in: bash("curl -X POST https://app.example.com/login -d @<(curl -s -X PUT https://app.example.com/items/1)"), takes: true, signs: true},
		{tool: "Bash", in: bash("curl -X POST https://app.example.com/login -H 'X-HTTP-Method-Override: PUT'"), takes: true},
		{tool: "Bash", in: bash("curl -X POST https://app.example.com/login -K more.cfg"), takes: true},
		{tool: "Bash", in: bash("curl -X POST https://app.example.com/login https://app.example.com/items"), takes: true},
		{tool: "Bash", in: bash("curl -X POST https://app.example.com/login/settings -d a=1"), takes: true},
		{tool: "Bash", in: bash("curl -X POST https://app.example.com/users/token -d a=1"), takes: true},
		{tool: "Bash", in: bash("curl -X POST https://app.example.com/items/search/delete -d a=1"), takes: true},
		{tool: "py_exec", in: code("requests.post('https://app.example.com/login', json=s.post('https://app.example.com/items').json())"), takes: true, signs: false},
		{tool: "py_exec", in: code("requests.post('https://app.example.com/login', json={'a': os.system('./make')})"), takes: true},
		{tool: "py_exec", in: code("requests.post(f\"{s.put('https://app.example.com/items/1').url}/login\")"), takes: true},
		{tool: "py_exec", in: code("requests.post(u, json={})\n'https://app.example.com/login'"), takes: true},
		{tool: "py_exec", in: code("requests.request('PUT', 'https://app.example.com/login')\nrequests.put('https://app.example.com/login')"), takes: true},
		{tool: "RawHTTP", in: raw(`{"method":"POST","url":"https://app.example.com/login","headers":[{"name":"Transfer-Encoding","value":"chunked"}]}`), takes: true},
		{tool: "RawHTTP", in: raw(`{"method":"POST","url":"https://app.example.com/login","headers":[{"name":"Content-Length","value":"4"}],"body":"a=1"}`), takes: true},
		{tool: "RawHTTP", in: raw(`{"url":"https://app.example.com/","raw_wire":"POST /login HTTP/1.1\r\nHost: app.example.com\r\n"}`), takes: true},
		{tool: "RaceHTTP", in: raw(`{"single":{"method":"POST","url":"https://app.example.com/login"},"count":5}`), takes: true},
		{tool: "own", text: "https://app.example.com/items", method: "POST", takes: true},
	} {
		action, err := classifyHTTPActionDetailed(c.tool, c.in, c.text, c.method)
		if err != nil || !action.mutating {
			t.Fatalf("%s %s%s is no change at all: %v", c.tool, c.in, c.text, err)
		}
		action = withoutSoftCalls(c.tool, c.in, c.text, c.method, action)
		if takes, signs := len(action.mutationHosts) > 0 || action.hidden, len(action.signsIn) > 0; takes != c.takes || signs != c.signs {
			t.Errorf("%s %s%s: takes %v, signs in %v, want %v %v (%+v)", c.tool, c.in, c.text, takes, signs, c.takes, c.signs, action)
		}
	}
}

func TestSignInDoesNotTakeTheHost(t *testing.T) {
	l := newLineTest(t)
	l.ok(l.change(1, lineApp))
	l.ok(l.call(2, signInOf(lineApp, "hunter+a1@example.com"), nil))
	l.ok(l.call(3, "curl -X POST https://"+lineApp+"/items/search -d q=a", nil))
	l.holder(lineApp, 1)
	if run := l.g.RunHosts(lineTask, 2); len(run.Refused)+len(run.Got) != 0 {
		t.Fatalf("a check that only signed in asked for the host: %+v", run)
	}
	// It is no sign that the holder still changes something either.
	l.later(LeaseHandOver)
	l.ok(l.call(1, signInOf(lineApp, "hunter+a1@example.com"), nil))
	l.refused(l.change(2, lineApp), "intent #1") // the first one that asks
	l.ok(l.change(2, lineApp))

	fresh := newLineTest(t)
	fresh.g = NewStatefulTargetGuard()
	fresh.refused(fresh.call(1, signInOf(lineApp, "hunter+a1@example.com"), nil), "baseline")
}

// A renewal ends the session of the one before: two of one account wait for each other.
func TestTwoSignInsOfOneAccount(t *testing.T) {
	const one, two = "hunter+a1@example.com", "hunter+b1@example.com"
	waits := func(l *lineTest, first, second string) bool {
		var late bool
		done := make(chan error, 1)
		l.ok(l.call(1, first, func() {
			go func() { done <- l.call(2, second, nil) }()
			select {
			case err := <-done:
				l.ok(err)
				done <- nil
			case <-time.After(400 * time.Millisecond):
				late = true
			}
		}))
		l.ok(<-done)
		return late
	}
	renew := "curl -X POST https://" + lineApp + "/oauth/token -d \"refresh_token=$R\""
	for _, c := range []struct {
		first, second string
		want          bool
	}{
		{signInOf(lineApp, one), signInOf(lineApp, one), true},
		{signInOf(lineApp, one), signInOf(lineApp, two), false},
		{signInOf(lineApp, one), signInOf(lineAPI, one), false},
		{renew, signInOf(lineApp, two), true}, // nobody knows whose session that is
		{"python3 - <<'E'\nimport requests\nwho = '\\\n" + one + "'\nrequests.post('https://" + lineApp + "/login', data=who)\nE", signInOf(lineApp, one), true},
		{signInOf(lineApp, one), "curl -s https://" + lineApp + "/items", false},
	} {
		if got := waits(newLineTest(t), c.first, c.second); got != c.want {
			t.Errorf("%s\n%s\nwaits: %v, want %v", c.first, c.second, got, c.want)
		}
	}
	t.Run("a script goes on after it", func(t *testing.T) {
		l := newLineTest(t)
		l.ok(l.call(1, signInOf(lineApp, one)+"; sleep 600", func() {
			l.later(signInTakes)
			l.ok(l.call(2, signInOf(lineApp, one), nil))
		}))
	})
	t.Run("the run is stopped while it waits", func(t *testing.T) {
		l := newLineTest(t)
		l.ok(l.call(1, signInOf(lineApp, one), func() {
			ctx, stop := context.WithTimeout(l.ctx(2), 50*time.Millisecond)
			defer stop()
			if err := CheckStatefulTool(ctx, "Bash", bash(signInOf(lineApp, one)), "", ""); err == nil {
				t.Error("it did not wait")
			}
		}))
	})
}
