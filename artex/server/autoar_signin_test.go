package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// fakeSignIns is AutoAR's side of the saved sign-ins (its internal/api/hunt_signins.go).
type fakeSignIns struct {
	*httptest.Server
	mu      sync.Mutex
	saved   map[string]*fakeSignIn // by login and site
	calls   []string               // open, save and checked, with the login
	refuse  string                 // the next save
	at      int64
	savedBy string
}

type fakeSignIn struct {
	host, site, login, state string
	at, checked              int64
	in                       json.RawMessage
}

func newFakeSignIns(t *testing.T) *fakeSignIns {
	f := &fakeSignIns{saved: map[string]*fakeSignIn{}, at: time.Now().UnixMicro()}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Task                  int64
			Host, Login, Site, By string
			Works                 bool
			SavedAt               int64           `json:"saved_at"`
			SignIn                json.RawMessage `json:"sign_in"`
			Accounts              []struct{ Host, Login string }
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		do, ours := strings.CutPrefix(r.URL.Path, signInsPath)
		if !ours {
			_, _ = w.Write([]byte(`{"open":false,"linked":[],"sessions":[]}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+engineTokenVector {
			t.Errorf("AutoAR cannot tell who asks: %v", r.Header)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if do != "list" {
			f.calls = append(f.calls, do+" "+in.Login)
		}
		key := strings.ToLower(in.Login) + " " + in.Site
		s := f.saved[key]
		out := map[string]any{"ok": true}
		switch {
		case do == "list":
			rows := []map[string]any{}
			for _, s := range f.saved {
				for _, a := range in.Accounts {
					if strings.EqualFold(a.Login, s.login) && a.Host == s.host {
						rows = append(rows, map[string]any{"host": s.host, "login": s.login, "site": s.site, "state": s.state, "saved_at": s.at, "checked_at": s.checked})
					}
				}
			}
			slices.SortFunc(rows, func(a, b map[string]any) int { return strings.Compare(fmt.Sprint(a), fmt.Sprint(b)) })
			out = map[string]any{"sign_ins": rows}
		case do == "save" && f.refuse != "":
			w.WriteHeader(409)
			out = map[string]any{"error": f.refuse}
		case do == "save":
			f.at++
			f.savedBy = in.By
			f.saved[key] = &fakeSignIn{host: in.Host, site: in.Site, login: in.Login, state: "ok", at: f.at, checked: time.Now().Unix(), in: in.SignIn}
		case s == nil:
			w.WriteHeader(404)
			out = map[string]any{"error": "There is no saved sign-in."}
		case do == "open":
			out = map[string]any{"sign_in": s.in, "saved_at": s.at, "state": s.state}
		case do == "checked" && in.SavedAt == s.at:
			s.checked, s.state = time.Now().Unix(), "expired"
			if in.Works {
				s.state = "ok"
				if len(in.SignIn) > 0 {
					s.in = in.SignIn
				}
			}
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
	t.Cleanup(f.Close)
	return f
}

// put saves one that nobody made in a browser.
func (f *fakeSignIns) put(t *testing.T, host, site, login, state string, checked time.Time, in signIn) {
	t.Helper()
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.at++
	f.saved[strings.ToLower(login)+" "+site] = &fakeSignIn{host: host, site: site, login: login, state: state, at: f.at, checked: checked.Unix(), in: raw}
}

func (f *fakeSignIns) look(login, site string) fakeSignIn {
	f.mu.Lock()
	defer f.mu.Unlock()
	if s := f.saved[strings.ToLower(login)+" "+site]; s != nil {
		return *s
	}
	return fakeSignIn{}
}

func cookieOf(name, value, domain string, expires float64) browserCookie {
	return browserCookie{"name": name, "value": value, "domain": domain, "path": "/", "expires": expires}
}

// What leaves the browser is what the hosts of the program get, and never what a check for
// bots gave this one browser.
func TestSignInKeepsWhatIsInScope(t *testing.T) {
	now := time.Now()
	value := func(name string) string { return "fake-" + name + "-value-1" } // not real ones
	in := signIn{
		URL: "https://app.acme.test/home",
		State: browserState{
			Cookies: []browserCookie{
				cookieOf("sid", value("own"), "app.acme.test", -1),
				cookieOf("all", value("parent"), ".acme.test", float64(now.Unix()+3600)),
				cookieOf("old", value("old"), "app.acme.test", float64(now.Unix()-1)),
				cookieOf("cf_clearance", value("check"), ".acme.test", -1),
				cookieOf("aws-waf-token", value("waf"), "app.acme.test", -1),
				cookieOf("idp", value("elsewhere"), "sso.other.test", -1),
				cookieOf("idp", value("lookalike"), "notacme.test", -1),
			},
			Origins: []browserOrigin{
				{Origin: "https://app.acme.test", LocalStorage: []storedItem{{"token", value("stored") + "-0123456789"}}, IndexedDB: []map[string]any{{"name": firebaseSignIn}, {"name": "photos"}}},
				{Origin: "https://sso.other.test", LocalStorage: []storedItem{{"token", value("other") + "-0123456789"}}},
			},
		},
		Session: map[string]map[string]string{"https://app.acme.test": {"tab": "1"}, "https://sso.other.test": {"tab": "2"}},
	}
	in.only(func(host string) bool { return host == "acme.test" || strings.HasSuffix(host, ".acme.test") }, now)
	raw, _ := json.Marshal(in)
	for _, gone := range []string{"old", "check", "waf", "elsewhere", "lookalike", "other"} {
		if strings.Contains(string(raw), value(gone)) {
			t.Errorf("%s is kept", gone)
		}
	}
	if strings.Contains(string(raw), "photos") || !strings.Contains(string(raw), firebaseSignIn) || len(in.Session) != 1 {
		t.Errorf("kept: %s", raw)
	}
	for _, want := range []string{value("own"), value("parent"), value("stored") + "-0123456789"} {
		if !slices.Contains(in.Secrets, want) {
			t.Errorf("%s is not hidden from members: %q", want, in.Secrets)
		}
	}

	// A cookie of a domain that is not in scope itself goes along when the browser sends it to
	// a host that is, and nothing more of that domain.
	in = signIn{URL: "https://app.acme.test/", State: browserState{Cookies: []browserCookie{cookieOf("all", value("parent"), ".acme.test", -1), cookieOf("other", value("own"), "acme.test", -1)}}}
	in.only(func(host string) bool { return host == "app.acme.test" }, now)
	if len(in.State.Cookies) != 1 || in.State.Cookies[0].text("name") != "all" {
		t.Errorf("for one host of the domain: %v", in.State.Cookies)
	}
	if one, ok := in.sessionFor("one", "app.acme.test"); !ok || one.Cookie != "all="+value("parent") {
		t.Errorf("for commands: %+v", one)
	}
	if one, ok := in.sessionFor("one", "acme.test.evil.test"); ok {
		t.Errorf("another host gets %+v", one)
	}
}

func TestSignInTokensInStorage(t *testing.T) {
	jwt := strings.Join([]string{"eyJhbGciOiJub25lIn0", "eyJzdWIiOiIxMjM0In0", "c2lnbmF0dXJlMTIz"}, ".") // signs nothing
	uuid := "0b0e2c1e-5d2f-4a53-9d0a-6f1f4f1a2b3c"
	in := signIn{State: browserState{Origins: []browserOrigin{{Origin: "https://app.acme.test", LocalStorage: []storedItem{
		{"persist:auth", `{"user":"{\"token\":\"` + jwt + `\",\"name\":\"Somebody With A Long Name\"}"}`},
		{"deviceId", uuid}, {"home", "https://app.acme.test/a/long/address/1234567890"}, {"theme", "dark"},
	}}}}, Session: map[string]map[string]string{"https://app.acme.test": {"session_id": uuid}}}
	got := in.tokens()
	slices.Sort(got)
	if want := []string{uuid, jwt}; !slices.Equal(got, want) {
		t.Errorf("tokens: %q", got)
	}
}

func TestSignInAddresses(t *testing.T) {
	for raw, want := range map[string]string{
		"https://app.acme.test/home":                                   "https://app.acme.test/home",
		"https://u:p@app.acme.test/cb?code=1&state=2&tab=me&x_token=3": "https://app.acme.test/cb?tab=me",
		"https://app.acme.test/#access_token=1":                        "https://app.acme.test/",
		"https://app.acme.test/#/users/me":                             "https://app.acme.test/#/users/me",
		"about:blank":                                                  "",
		"javascript:alert(1)":                                          "",
	} {
		if got := pageAddress(raw); got != want {
			t.Errorf("%s: %q", raw, got)
		}
	}
	for got, want := range map[string]bool{
		"https://app.acme.test/home":           true,
		"https://APP.acme.test/lessons/3":      true,
		"https://app.acme.test/login?next=/me": false,
		"https://app.acme.test/oauth/start":    false,
		"https://sso.acme.test/home":           false,
	} {
		if sameArea("https://app.acme.test/home", got) != want {
			t.Errorf("%s: %v", got, !want)
		}
	}
	if !sameArea("https://app.acme.test/account/sign-in/devices", "https://app.acme.test/account/sign-in/devices") {
		t.Error("the page that was saved is not where the account was seen")
	}
	page := seenPage{URL: "https://app.acme.test/home", Title: "Acme Shop - Home"}
	for shows, ok := range map[string]bool{"one@example.com": true, "User 4711": true, "abc": false, "acme.test": false, "Acme Shop": false, strings.Repeat("a", 201): false} {
		if err := checkShows(shows, page); (err == nil) != ok {
			t.Errorf("%q: %v", shows, err)
		}
	}
}

func signInWorker(task int64) context.Context {
	return agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: task, IntentID: task * 10})
}

func (g *gateServer) account(t *testing.T, task int64, host, login, note string) {
	t.Helper()
	if _, err := g.m.pg.UpsertTaskCredential(task, db.TaskCredentialInput{Domain: host, Username: login, Source: "user", Note: note}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = g.m.pg.Exec(`DELETE FROM task_credential_history WHERE task_id=$1`, task)
		_, _ = g.m.pg.Exec(`DELETE FROM task_credentials WHERE task_id=$1`, task)
	})
}

// The tool is for the workers of a hunt. Without a browser it says what is saved, and
// refuses the rest with words that help.
func TestSavedSignInTool(t *testing.T) {
	g := newGateServer(t)
	hunt, _ := g.linkedHunt(t, shopScope)
	f := newFakeSignIns(t)
	agent.SetNetworkGuard(&agent.NetworkGuard{})
	t.Cleanup(func() { agent.SetNetworkGuard(nil) })
	g.account(t, hunt, "app.acme.test", "one@example.com", savedSignInNote)
	g.account(t, hunt, "app.acme.test", "two@example.com", "")
	f.put(t, "app.acme.test", "app.acme.test", "one@example.com", "ok", time.Now(), signIn{Marker: "one@example.com", URL: "https://app.acme.test/home"})
	f.put(t, "app.acme.test", "app.acme.test", "two@example.com", "expired", time.Now(), signIn{Marker: "two@example.com", URL: "https://app.acme.test/home"})

	ctx := signInWorker(hunt)
	if g.s.signInTools(ctx) != nil {
		t.Error("an engine without AutoAR has the tool")
	}
	g.s.autoar = testAutoARMode(f.URL)
	if g.s.signInTools(agent.WithRunInfo(ctx, agent.RunInfo{TaskID: hunt})) != nil || g.s.signInTools(agent.WithRunInfo(ctx, agent.RunInfo{SessionID: "conv-1"})) != nil {
		t.Error("the planner or a chat has the tool")
	}
	tools := g.s.signInTools(ctx)
	if len(tools) != 1 {
		t.Fatal("the worker does not have the tool")
	}
	call := func(args string) string {
		t.Helper()
		res, err := tools[0].Call(ctx, json.RawMessage(args), &actool.ToolContext{})
		if err != nil {
			t.Fatal(err)
		}
		if res.IsError {
			return "refused: " + res.Flatten()
		}
		return res.Flatten()
	}
	if out := call(`{"action":"list"}`); !strings.Contains(out, "one@example.com on app.acme.test: worked at the last check") || !strings.Contains(out, "two@example.com on app.acme.test: has expired") {
		t.Errorf("list: %s", out)
	}
	for args, want := range map[string]string{
		`{"action":"use","account":"one@example.com"}`:                            "has no browser now",
		`{"action":"use","account":"three"}`:                                      "has no saved sign-in here",
		`{"action":"use"}`:                                                        "name the account",
		`{"action":"save","account":"one@example.com","shows":"one"}`:             "needs 4 to 200 characters",
		`{"action":"save","account":"three","shows":"three@example.com"}`:         "name an account of this task",
		`{"action":"save","account":"one@example.com","shows":"one@example.com"}`: "has no browser now",
		`{"action":"none"}`:                                                       "has no browser now",
		`{"action":"sing"}`:                                                       "action is list, use, none or save",
	} {
		if out := call(args); !strings.HasPrefix(out, "refused: ") || !strings.Contains(out, want) {
			t.Errorf("%s: %s", args, out)
		}
	}
	if len(f.calls) != 0 {
		t.Errorf("a sign-in was opened for nothing: %q", f.calls)
	}
	if _, err := pickSignIn([]signInRow{{Login: "one", Site: "a.acme.test"}, {Login: "ONE", Site: "b.acme.test"}}, "one", ""); err == nil || !strings.Contains(err.Error(), "a.acme.test and b.acme.test") {
		t.Errorf("two sites: %v", err)
	}
	if r, err := pickSignIn([]signInRow{{Login: "one", Site: "a.acme.test"}, {Login: "ONE", Site: "b.acme.test"}}, "one", "b.acme.test"); err != nil || r.Site != "b.acme.test" {
		t.Errorf("one of two: %+v %v", r, err)
	}
}

// Commands get a saved sign-in from browser_session, when it was checked not long ago and for
// a host in scope only. Its values are hidden from members from then on.
func TestSavedSignInForCommands(t *testing.T) {
	g := newGateServer(t)
	hunt, _ := g.linkedHunt(t, shopScope)
	f := newFakeSignIns(t)
	g.s.autoar = testAutoARMode(f.URL)
	value := "fake-saved-session-1&2"
	of := func(site, cookie string) signIn {
		in := signIn{Marker: "x@example.com", URL: "https://" + site + "/home", UserAgent: "Pretend/1",
			State: browserState{Cookies: []browserCookie{cookieOf("sid", cookie, site, -1)}, Origins: []browserOrigin{{Origin: "https://" + site, LocalStorage: []storedItem{{"theme", "a&b"}}}}}}
		in.Secrets = in.secrets()
		return in
	}
	for _, login := range []string{"one@example.com", "two@example.com", "old@example.com", "far@example.com"} {
		g.account(t, hunt, "app.acme.test", login, "")
	}
	now := time.Now()
	f.put(t, "app.acme.test", "app.acme.test", "one@example.com", "ok", now, of("app.acme.test", value))
	f.put(t, "app.acme.test", "app.acme.test", "two@example.com", "expired", now, of("app.acme.test", "fake-expired-session-1"))
	f.put(t, "app.acme.test", "app.acme.test", "old@example.com", "ok", now.Add(-2*signInFresh), of("app.acme.test", "fake-unchecked-session-1"))
	f.put(t, "app.acme.test", "elsewhere.test", "far@example.com", "ok", now, of("elsewhere.test", "fake-far-session-1"))

	out := string(g.s.addSavedSessions(t.Context(), hunt, "app.acme.test", "", json.RawMessage(`{"sessions":[{"account":"linked"}]}`)))
	var got struct {
		Sessions []savedSession                         `json:"sessions"`
		Unsure   []struct{ Account, Site, Next string } `json:"unchecked"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Sessions) != 2 || got.Sessions[0].Account != "linked" || got.Sessions[1].Account != "one@example.com" || got.Sessions[1].Cookie != "sid="+value || got.Sessions[1].LocalStorage["theme"] != "a&b" {
		t.Errorf("sessions: %s", out)
	}
	if len(got.Unsure) != 2 || strings.Contains(out, "fake-expired") || strings.Contains(out, "fake-unchecked") || strings.Contains(out, "fake-far") || !strings.Contains(out, value) {
		t.Errorf("unchecked: %s", out)
	}
	if out := string(g.s.addSavedSessions(t.Context(), hunt, "app.acme.test", "TWO@example.com", json.RawMessage(`{"sessions":[]}`))); strings.Contains(out, value) || !strings.Contains(out, `"unchecked"`) {
		t.Errorf("another account: %s", out)
	}
	if out := string(g.s.addSavedSessions(t.Context(), hunt, "only.shop.test", "one@example.com", json.RawMessage(`{"sessions":[]}`))); strings.Contains(out, value) {
		t.Errorf("another host: %s", out)
	}
	mask, err := g.s.membersMask(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	if got := mask.Replace("curl -b 'sid=" + value + "' https://app.acme.test/"); strings.Contains(got, "fake-") {
		t.Errorf("a member reads %s", got)
	}
}
