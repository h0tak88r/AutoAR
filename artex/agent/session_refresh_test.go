package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/wire"
	actool "github.com/Autumn-27/norma/tool"
)

// refreshApp is a target with accounts whose sessions the test can end.
type refreshApp struct {
	*httptest.Server
	mu          sync.Mutex
	n           int
	sessions    map[string]string // value -> user
	passwords   map[string]string
	redirect    bool // a dead session goes to the login page instead of a 401
	csrf        int  // status of a POST whose token is not the one of the session
	oneUse      bool // a session dies with its first use after the login
	echo        bool // the account page shows the cookies of the request
	publicNonce bool // /public includes a changing request id in its body
	publicUser  bool // /public includes the user name when authenticated
	seen        []string
	auth        string // Authorization header of the last request
	cookie      string // Cookie header of the last request
}

func newRefreshApp(t *testing.T) *refreshApp {
	t.Helper()
	a := &refreshApp{sessions: map[string]string{}, passwords: map[string]string{"alice": "alice-pass-1", "bob": "bob-pass-1"}}
	a.Server = httptest.NewServer(http.HandlerFunc(a.serve))
	t.Cleanup(a.Close)
	return a
}

func (a *refreshApp) open(user string) string {
	a.n++
	value := fmt.Sprintf("%s-session-%04d-abcdef", user, a.n)
	a.sessions[value] = user
	return value
}

func (a *refreshApp) serve(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	_ = r.ParseForm()
	bearerValue := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	cookieValue := ""
	for _, name := range []string{"sid", "PHPSESSID"} {
		if c, err := r.Cookie(name); err == nil {
			cookieValue = c.Value
		}
	}
	value := cookieValue
	user := a.sessions[cookieValue]
	if user == "" && bearerValue != "" {
		value = bearerValue
		user = a.sessions[bearerValue]
	}
	a.auth = r.Header.Get("Authorization")
	a.cookie = r.Header.Get("Cookie")
	a.seen = append(a.seen, r.Method+" "+r.URL.Path+" "+strings.TrimPrefix(user, "guest"))
	switch r.URL.Path {
	case "/login", "/register": // the session comes with the answer
		name, password := r.Form.Get("username"), r.Form.Get("password")
		if r.URL.Path == "/register" {
			a.passwords[name] = password
		}
		if password == "" || a.passwords[name] != password {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: a.open(name), Path: "/", HttpOnly: true})
		w.Header().Set("Location", "/account")
		w.WriteHeader(http.StatusFound)
	case "/login.php": // the session starts on the page, which has a token
		if r.Method == http.MethodGet {
			value = a.open("guest")
			http.SetCookie(w, &http.Cookie{Name: "PHPSESSID", Value: value, Path: "/"})
			fmt.Fprintf(w, `<form method="post"><input name="username"><input type="password" name="password"><input type="hidden" name="user_token" value="token-%s"></form>`, value)
			return
		}
		to := "/login.php"
		if name := r.Form.Get("username"); user != "" && r.Form.Get("user_token") == "token-"+value && a.passwords[name] == r.Form.Get("password") {
			a.sessions[value], to = name, "/index.php"
		}
		w.Header().Set("Location", to)
		w.WriteHeader(http.StatusFound)
	case "/api/login":
		var in struct{ Username, Password string }
		_ = json.NewDecoder(r.Body).Decode(&in)
		if in.Password == "" || a.passwords[in.Username] != in.Password {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"user":%q,"access_token":%q}`, in.Username, a.open(in.Username))
	case "/logout":
		delete(a.sessions, value)
	case "/public":
		switch {
		case a.publicNonce:
			a.n++
			fmt.Fprintf(w, "hello req-%d", a.n)
		case a.publicUser && user != "" && !strings.HasPrefix(user, "guest"):
			fmt.Fprintf(w, "hello %s", user)
		default:
			fmt.Fprint(w, "hello")
		}
	default:
		switch {
		case a.csrf != 0 && r.Method == http.MethodPost && r.Form.Get("csrf_token") != "token-"+value:
			w.WriteHeader(a.csrf)
			fmt.Fprint(w, "CSRF token mismatch.")
		case user == "" || strings.HasPrefix(user, "guest"):
			if a.redirect {
				w.Header().Set("Location", "/login?next="+r.URL.Path)
				w.WriteHeader(http.StatusFound)
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		case strings.HasPrefix(r.URL.Path, "/admin"):
			w.WriteHeader(http.StatusUnauthorized) // not for this account
		case r.URL.Path == "/rotate-plain" || r.URL.Path == "/rotate-gzip":
			const freshSID = "fresh-issued-C-9999"
			const freshTok = "fresh-bearer-D-8888"
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: freshSID, Path: "/", HttpOnly: true})
			w.Header().Set("X-Echo", freshSID)
			w.Header().Set("Content-Type", "application/json")
			payload := fmt.Sprintf(`{"ok":true,"echo":%q,"access_token":%q}`, freshSID, freshTok)
			if r.URL.Path == "/rotate-gzip" {
				var buf bytes.Buffer
				gz := gzip.NewWriter(&buf)
				_, _ = gz.Write([]byte(payload))
				_ = gz.Close()
				w.Header().Set("Content-Encoding", "gzip")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(buf.Bytes())
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(payload))
		case r.URL.Path == "/lzma":
			w.Header().Set("Content-Encoding", "lzma")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("lzma-payload-secret-1234"))
		default:
			fmt.Fprintf(w, "page %s of %s", r.URL.Path, user)
			if a.echo {
				w.Header().Set("X-Echo", value)
				fmt.Fprintf(w, " with %s", r.Header.Get("Cookie"))
			}
			if a.oneUse {
				delete(a.sessions, value)
			}
		}
	}
}

func (a *refreshApp) set(fn func()) {
	a.mu.Lock()
	defer a.mu.Unlock()
	fn()
}

// expire ends every session.
func (a *refreshApp) expire() { a.set(func() { clear(a.sessions) }) }

// take returns the requests since the last take.
func (a *refreshApp) take() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	seen := a.seen
	a.seen = nil
	return seen
}

type refreshRun struct {
	*matrixRun
	app *refreshApp
}

func newRefreshRun(t *testing.T) *refreshRun {
	t.Helper()
	m := newMatrixRun(t)
	m.ctx = WithSessionRefresh(m.ctx)
	return &refreshRun{matrixRun: m, app: newRefreshApp(t)}
}

type refreshAnswer struct {
	Status  int           `json:"status"`
	Headers []wire.Header `json:"headers"`
	Body    string        `json:"body"`
	ID      string        `json:"exchange_id"`
	Refresh *refreshNote  `json:"session_refresh"`
	text    string
}

func (r *refreshRun) raw(in map[string]any) refreshAnswer {
	r.t.Helper()
	b, _ := json.Marshal(in)
	res, err := NewToolSet(nil, "worker").rawHTTPTool().Call(r.ctx, b, &actool.ToolContext{})
	out := refreshAnswer{text: res.Flatten()}
	if err != nil || res.IsError || json.Unmarshal([]byte(out.text), &out) != nil {
		r.t.Fatalf("RawHTTP %v: %v %s", in, err, out.text)
	}
	return out
}

func (r *refreshRun) send(method, path, body string, headers ...wire.Header) refreshAnswer {
	r.t.Helper()
	if body != "" {
		headers = append(slices.Clone(headers), wire.Header{Name: "Content-Length", Value: strconv.Itoa(len(body))})
	}
	return r.raw(map[string]any{"method": method, "url": r.app.URL + path, "body": body, "headers": headers})
}

func (r *refreshRun) get(path string, headers ...wire.Header) refreshAnswer {
	r.t.Helper()
	return r.send("GET", path, "", headers...)
}

var refreshForm = wire.Header{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}

// login signs in on /login and returns the cookie header, after one page read with it.
func (r *refreshRun) login(user string) wire.Header {
	r.t.Helper()
	return r.enter("/login", user)
}

func (r *refreshRun) enter(path, user string) wire.Header {
	r.t.Helper()
	res := r.send("POST", path, "username="+user+"&password="+user+"-pass-1", refreshForm)
	for _, h := range res.Headers {
		if h.Name == "Set-Cookie" {
			value, _, _ := strings.Cut(h.Value, ";")
			cookie := wire.Header{Name: "Cookie", Value: "lang=en; " + value}
			if got := r.get("/account", cookie); got.Status != 200 || got.Refresh != nil {
				r.t.Fatalf("account after the login: %s", got.text)
			}
			r.app.take()
			return cookie
		}
	}
	r.t.Fatalf("no session: %s", res.text)
	return wire.Header{}
}

func (r *refreshRun) wantSeen(step string, want ...string) {
	r.t.Helper()
	if got := r.app.take(); !slices.Equal(got, want) {
		r.t.Fatalf("%s: target saw %q, want %q", step, got, want)
	}
}

// wantPlain sends reads that are refused, and wants nothing else to be sent or said.
func (r *refreshRun) wantPlain(step string, headers ...wire.Header) {
	r.t.Helper()
	r.app.take()
	for range 4 {
		if got := r.get("/orders", headers...); got.Status != 401 || got.Refresh != nil {
			r.t.Fatalf("%s: %s", step, got.text)
		}
	}
	if got := r.app.take(); len(got) != 4 {
		r.t.Fatalf("%s: target saw %q", step, got)
	}
}

func TestSessionRefreshAfterRefusals(t *testing.T) {
	t.Parallel()
	for _, redirect := range []bool{false, true} {
		t.Run(fmt.Sprintf("redirect=%v", redirect), func(t *testing.T) {
			t.Parallel()
			r := newRefreshRun(t)
			cookie := r.login("alice")
			r.app.set(func() { r.app.redirect = redirect })
			r.app.expire()

			first := r.get("/orders", cookie)
			if first.Status == 200 || first.Refresh != nil {
				t.Fatalf("one refusal is no run: %s", first.text)
			}
			r.wantSeen("first refusal", "GET /orders ")

			got := r.get("/profile", cookie)
			r.wantSeen("refresh", "GET /profile ", "GET /account ", "POST /login ", "GET /profile alice")
			note := got.Refresh
			if got.Status != 200 || got.Body != "page /profile of alice" || note == nil || note.Result != "refreshed" || note.Source != "login" ||
				note.Next != refreshNextSent ||
				note.OriginalStatus != first.Status || note.OriginalExchangeID == "" || note.OriginalExchangeID == got.ID || note.LoginExchangeID == "" || note.ControlExchangeID == "" {
				t.Fatalf("after the second refusal: %s", got.text)
			}
			if strings.Contains(got.text, "alice-session") || strings.Contains(got.text, "alice-pass") {
				t.Fatalf("the output holds a credential: %s", got.text)
			}
			refused, err := r.tr.AccessExchange(r.ctx, 7, note.OriginalExchangeID)
			if err != nil || refused.Answer.Status != first.Status {
				t.Fatalf("the refusal is not on record: %+v, %v", refused, err)
			}
			opened, err := r.tr.AccessExchange(r.ctx, 7, note.LoginExchangeID)
			if err != nil || opened.Method != "POST" || !strings.HasSuffix(opened.URL, "/login") {
				t.Fatalf("the login is not on record: %+v, %v", opened, err)
			}

			// The worker goes on with the old cookie.
			got = r.get("/orders", cookie)
			r.wantSeen("next call", "GET /orders alice")
			if got.Status != 200 || got.Refresh == nil || got.Refresh.Result != "sent_with_new_session" || got.Refresh.LoginExchangeID != note.LoginExchangeID {
				t.Fatalf("next call: %s", got.text)
			}
			// The same cookie to another origin, and exact bytes, go out as they are.
			other := newRefreshApp(t)
			if got := r.raw(map[string]any{"url": other.URL + "/orders", "headers": []wire.Header{cookie}}); got.Status != 401 || got.Refresh != nil {
				t.Fatalf("other origin: %s", got.text)
			}
			got = r.raw(map[string]any{"url": r.app.URL + "/orders", "raw_wire": "GET /orders HTTP/1.1\r\nHost: x\r\nCookie: " + cookie.Value + "\r\nConnection: close\r\n\r\n"})
			if got.Status == 200 || got.Refresh != nil {
				t.Fatalf("raw_wire: %s", got.text)
			}
			r.wantSeen("raw_wire", "GET /orders ")
		})
	}
}

// The session starts on the login page and is not in the answer to the login, which needs
// the token of that page.
func TestSessionRefreshLoginPageToken(t *testing.T) {
	t.Parallel()
	r := newRefreshRun(t)
	page := r.get("/login.php")
	i := strings.Index(page.Body, "token-")
	token := page.Body[i : i+strings.Index(page.Body[i:], `"`)]
	cookie := wire.Header{Name: "Cookie", Value: "security=low; PHPSESSID=" + strings.TrimPrefix(token, "token-")}
	r.send("POST", "/login.php", "username=alice&password=alice-pass-1&user_token="+token, refreshForm, cookie)
	if got := r.get("/account", cookie); got.Status != 200 {
		t.Fatalf("account after the login: %s", got.text)
	}
	r.app.expire()
	r.app.take()
	r.get("/orders", cookie)
	got := r.get("/orders", cookie)
	r.wantSeen("refresh", "GET /orders ", "GET /orders ", "GET /account ", "GET /login.php ", "POST /login.php ", "GET /orders alice")
	if got.Status != 200 || got.Refresh == nil || got.Refresh.Result != "refreshed" {
		t.Fatalf("refresh: %s", got.text)
	}
}

func TestSessionRefreshBearerToken(t *testing.T) {
	t.Parallel()
	r := newRefreshRun(t)
	res := r.send("POST", "/api/login", `{"username":"alice","password":"alice-pass-1"}`, wire.Header{Name: "Content-Type", Value: "application/json"})
	var in struct {
		Token string `json:"access_token"`
	}
	if json.Unmarshal([]byte(res.Body), &in) != nil || in.Token == "" {
		t.Fatalf("login: %s", res.text)
	}
	auth := wire.Header{Name: "authorization", Value: "Bearer " + in.Token}
	r.get("/account", auth)
	r.app.expire()
	r.get("/orders", auth)
	r.app.take()
	got := r.get("/orders", auth)
	r.wantSeen("refresh", "GET /orders ", "GET /account ", "POST /api/login ", "GET /orders alice")
	if got.Status != 200 || got.Refresh == nil || strings.Contains(got.text, "alice-session") {
		t.Fatalf("refresh: %s", got.text)
	}
	if got := r.get("/account", auth); got.Status != 200 || got.Refresh == nil {
		t.Fatalf("next call: %s", got.text)
	}
}

// A refusal of a session that works is the answer to the test: it stays, and costs at most
// two control requests.
func TestSessionRefreshLeavesValidSession(t *testing.T) {
	t.Parallel()
	r := newRefreshRun(t)
	cookie := r.login("bob")
	r.get("/admin/users", cookie)
	got := r.get("/admin/users", cookie)
	if got.Status != 401 || got.Refresh == nil || got.Refresh.Result != "session_still_valid" || got.Refresh.LoginExchangeID != "" {
		t.Fatalf("second refusal: %s", got.text)
	}
	for range 10 {
		if got := r.get("/admin/users", cookie); got.Status != 401 {
			t.Fatalf("refusal: %s", got.text)
		}
	}
	seen := r.app.take()
	if controls := len(slices.DeleteFunc(slices.Clone(seen), func(s string) bool { return s != "GET /account bob" })); controls != 2 || len(seen) != 16 {
		t.Fatalf("target saw %q, want 12 reads and 2 controls with and without the session", seen)
	}
}

// A page that everybody can read does not show that the session works.
func TestSessionRefreshPublicPage(t *testing.T) {
	t.Parallel()
	r := newRefreshRun(t)
	cookie := r.login("alice")
	r.get("/public", cookie)
	r.app.expire()
	r.get("/orders", cookie)
	r.app.take()
	if got := r.get("/orders", cookie); got.Status != 200 || got.Refresh == nil || got.Refresh.Result != "refreshed" {
		t.Fatalf("refresh: %s", got.text)
	}
	r.wantSeen("refresh", "GET /orders ", "GET /public ", "GET /public ", "GET /account ", "POST /login ", "GET /orders alice")

	r = newRefreshRun(t)
	res := r.send("POST", "/login", "username=alice&password=alice-pass-1", refreshForm)
	i := slices.IndexFunc(res.Headers, func(h wire.Header) bool { return h.Name == "Set-Cookie" })
	value, _, _ := strings.Cut(res.Headers[i].Value, ";")
	cookie = wire.Header{Name: "Cookie", Value: value}
	r.get("/public", cookie)
	r.get("/admin", cookie)
	r.app.take()
	if got := r.get("/admin", cookie); got.Status != 401 || got.Refresh == nil || got.Refresh.Result != "session_check_failed" || got.Refresh.Next != "" {
		t.Fatalf("only a public page: %s", got.text)
	}
	r.wantSeen("only a public page", "GET /admin alice", "GET /public alice", "GET /public ")
}

// An unstable public page (such as one with a changing request id or timestamp) must not
// be mistaken for an authenticated page: renewal continues to /account.
func TestSessionRefreshUnstablePublicPage(t *testing.T) {
	t.Parallel()
	t.Run("expired session continues to account", func(t *testing.T) {
		t.Parallel()
		r := newRefreshRun(t)
		cookie := r.login("alice")
		r.app.set(func() { r.app.publicNonce = true })
		r.get("/public", cookie)
		r.app.expire()
		r.get("/orders", cookie)
		r.app.take()
		got := r.get("/orders", cookie)
		if got.Status != 200 || got.Body != "page /orders of alice" || got.Refresh == nil || got.Refresh.Result != "refreshed" || got.Refresh.Next != refreshNextSent {
			t.Fatalf("refresh after unstable public page: %s", got.text)
		}
		r.wantSeen("unstable public page", "GET /orders ", "GET /public ", "GET /public ", "GET /public ", "GET /account ", "POST /login ", "GET /orders alice")
	})

	t.Run("only unstable public page is inconclusive", func(t *testing.T) {
		t.Parallel()
		r := newRefreshRun(t)
		r.app.set(func() { r.app.publicNonce = true })
		res := r.send("POST", "/login", "username=alice&password=alice-pass-1", refreshForm)
		i := slices.IndexFunc(res.Headers, func(h wire.Header) bool { return h.Name == "Set-Cookie" })
		value, _, _ := strings.Cut(res.Headers[i].Value, ";")
		cookie := wire.Header{Name: "Cookie", Value: value}
		r.get("/public", cookie)
		r.get("/admin", cookie)
		r.app.take()
		if got := r.get("/admin", cookie); got.Status != 401 || got.Refresh == nil || got.Refresh.Result != "session_check_failed" || got.Refresh.Next != "" {
			t.Fatalf("only unstable public page: %s", got.text)
		}
		r.wantSeen("only unstable public page", "GET /admin alice", "GET /public alice", "GET /public ", "GET /public ")
	})

	t.Run("stable authenticated diff on 200 page still proves valid", func(t *testing.T) {
		t.Parallel()
		r := newRefreshRun(t)
		r.app.set(func() { r.app.publicUser = true })
		res := r.send("POST", "/login", "username=alice&password=alice-pass-1", refreshForm)
		i := slices.IndexFunc(res.Headers, func(h wire.Header) bool { return h.Name == "Set-Cookie" })
		value, _, _ := strings.Cut(res.Headers[i].Value, ";")
		cookie := wire.Header{Name: "Cookie", Value: value}
		r.get("/public", cookie)
		r.get("/admin", cookie)
		r.app.take()
		if got := r.get("/admin", cookie); got.Status != 401 || got.Refresh == nil || got.Refresh.Result != "session_still_valid" || got.Refresh.Next != refreshNextAlive {
			t.Fatalf("stable 200 auth diff: %s", got.text)
		}
		r.wantSeen("stable 200 auth diff", "GET /admin alice", "GET /public alice", "GET /public ", "GET /public ")
	})
}

func TestSessionRefreshIgnores(t *testing.T) {
	t.Parallel()
	t.Run("no credentials, other values and a login", func(t *testing.T) {
		t.Parallel()
		r := newRefreshRun(t)
		cookie := r.login("alice")
		r.app.expire()
		r.wantPlain("no credentials")
		r.wantPlain("the other cookies alone", wire.Header{Name: "Cookie", Value: "lang=en"})
		r.wantPlain("altered cookie", wire.Header{Name: "Cookie", Value: cookie.Value + "x"})
		r.wantPlain("forged token", wire.Header{Name: "Authorization", Value: "Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiJhbGljZSJ9."})
		r.wantPlain("password in a header", wire.Header{Name: "Authorization", Value: "Basic YWxpY2U6YWxpY2UtcGFzcy0x"})
		for range 4 {
			if got := r.send("POST", "/login", "username=alice&password=wrong", refreshForm, cookie); got.Status != 401 || got.Refresh != nil {
				t.Fatalf("login attempt: %s", got.text)
			}
		}
		if got := r.app.take(); len(got) != 4 {
			t.Fatalf("login attempts: target saw %q", got)
		}
	})
	t.Run("logged out", func(t *testing.T) {
		t.Parallel()
		r := newRefreshRun(t)
		cookie := r.login("alice")
		r.get("/logout", cookie)
		r.wantPlain("logged out", cookie)
	})
	t.Run("session of a registration", func(t *testing.T) {
		t.Parallel()
		r := newRefreshRun(t)
		cookie := r.enter("/register", "carol")
		r.app.expire()
		r.wantPlain("registration", cookie)
	})
	t.Run("login with a payload", func(t *testing.T) {
		t.Parallel()
		r := newRefreshRun(t)
		r.app.set(func() { r.app.passwords["alice"] = "x' or 1=1" })
		res := r.send("POST", "/login", "username=alice&password=x%27+or+1%3D1", refreshForm)
		cookie := wire.Header{Name: "Cookie", Value: "sid=alice-session-0001-abcdef"}
		if got := r.get("/account", cookie); got.Status != 200 {
			t.Fatalf("account: %s after %s", got.text, res.text)
		}
		r.app.expire()
		r.wantPlain("payload", cookie)
	})
	t.Run("a run without refresh", func(t *testing.T) {
		t.Parallel()
		r := newRefreshRun(t)
		cookie := r.login("alice")
		r.ctx = context.WithValue(r.ctx, sessionRefreshKey{}, nil)
		r.app.expire()
		r.wantPlain("clean room", cookie)
	})
}

// Each session is replaced by its own account.
func TestSessionRefreshKeepsIdentity(t *testing.T) {
	t.Parallel()
	r := newRefreshRun(t)
	alice, bob := r.login("alice"), r.login("bob")
	r.app.expire()
	r.get("/orders", bob)
	if got := r.get("/orders", bob); got.Body != "page /orders of bob" {
		t.Fatalf("bob: %s", got.text)
	}
	if got := r.get("/orders", alice); got.Status != 401 || got.Refresh != nil {
		t.Fatalf("alice before a run of refusals: %s", got.text)
	}
	if got := r.get("/orders", alice); got.Body != "page /orders of alice" {
		t.Fatalf("alice: %s", got.text)
	}
}

func TestSessionRefreshIsBounded(t *testing.T) {
	t.Parallel()
	r := newRefreshRun(t)
	cookie := r.login("alice")
	r.app.set(func() { r.app.oneUse = true })
	r.app.expire()
	for range 20 {
		r.get("/orders", cookie)
	}
	logins := 0
	for _, s := range r.app.take() {
		if strings.HasPrefix(s, "POST /login") {
			logins++
		}
	}
	if logins != sessionRefreshMax {
		t.Fatalf("%d logins, want %d", logins, sessionRefreshMax)
	}
}

func TestSessionRefreshLoginRefused(t *testing.T) {
	t.Parallel()
	r := newRefreshRun(t)
	cookie := r.login("alice")
	r.app.set(func() { r.app.passwords["alice"] = "changed" })
	r.app.expire()
	r.get("/orders", cookie)
	got := r.get("/orders", cookie)
	if got.Status != 401 || got.Refresh == nil || got.Refresh.Result != "session_ended" || got.Refresh.OriginalStatus != 401 {
		t.Fatalf("refused login: %s", got.text)
	}
	r.wantSeen("refused login", "GET /orders ", "GET /orders ", "GET /account ", "POST /login ")
}

// A request that may have been applied, or that holds a token of the old session, is not
// repeated.
func TestSessionRefreshOfMutations(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, method, path, body string
		extra                    []wire.Header
		redirect                 bool
		resent                   bool
	}{
		{"401", "POST", "/orders", "qty=1", []wire.Header{refreshForm}, false, true},
		{"redirect", "POST", "/orders", "qty=1", []wire.Header{refreshForm}, true, false},
		{"anti-forgery token", "POST", "/orders", "qty=1&csrf_token=abcdef0123456789", []wire.Header{refreshForm}, false, false},
		{"state-changing GET redirect", "GET", "/transfer?amount=1", "", nil, true, false},
		{"state-changing GET 401", "GET", "/transfer?amount=1", "", nil, false, true},
		{"method override GET redirect", "GET", "/orders", "", []wire.Header{{Name: "X-HTTP-Method-Override", Value: "DELETE"}}, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newRefreshRun(t)
			cookie := r.login("alice")
			r.app.set(func() { r.app.redirect = tc.redirect })
			r.app.expire()
			r.get("/orders", cookie)
			r.app.take()
			headers := append(slices.Clone(tc.extra), cookie)
			got := r.send(tc.method, tc.path, tc.body, headers...)
			pathOnly, _, _ := strings.Cut(tc.path, "?")
			wantPrefix := tc.method + " " + pathOnly
			hits := 0
			for _, s := range r.app.take() {
				if strings.HasPrefix(s, wantPrefix) {
					hits++
				}
			}
			wantNext := refreshNextNotSent
			if tc.resent {
				wantNext = refreshNextSent
			}
			if got.Refresh == nil || got.Refresh.Result != "refreshed" || got.Refresh.Next != wantNext || (got.Status == 200) != tc.resent || (hits == 2) != tc.resent {
				t.Fatalf("%d hits for %s: %s", hits, wantPrefix, got.text)
			}
			if got := r.send("POST", "/orders", "qty=1", refreshForm, cookie); got.Status != 200 {
				t.Fatalf("next post: %s", got.text)
			}
		})
	}
}

// Posts whose anti-forgery token is refused: the session is replaced when it is over, and
// the worker hears of the token when it is not.
func TestSessionRefreshTokenRefused(t *testing.T) {
	t.Parallel()
	for _, status := range []int{419, 403} {
		for _, ended := range []bool{true, false} {
			t.Run(fmt.Sprintf("%d ended=%v", status, ended), func(t *testing.T) {
				t.Parallel()
				r := newRefreshRun(t)
				cookie := r.login("alice")
				r.app.set(func() { r.app.csrf = status })
				if ended {
					r.app.expire()
				}
				post := func() refreshAnswer {
					return r.send("POST", "/orders", "qty=1&csrf_token=token-of-another-page", refreshForm, cookie)
				}
				if got := post(); got.Status != status || got.Refresh != nil {
					t.Fatalf("first refusal: %s", got.text)
				}
				got := post()
				want, next := "session_still_valid", refreshNextToken
				if ended {
					want, next = "refreshed", refreshNextNotSent
				}
				if got.Status != status || got.Refresh == nil || got.Refresh.Result != want || got.Refresh.Next != next {
					t.Fatalf("second refusal: %s", got.text)
				}
				posts := 0
				for _, s := range r.app.take() {
					if strings.HasPrefix(s, "POST /orders") {
						posts++
					}
				}
				if posts != 2 {
					t.Fatalf("the refused request went out %d times, want 2", posts)
				}
				if got := r.get("/account", cookie); got.Status != 200 {
					t.Fatalf("next read: %s", got.text)
				}
			})
		}
	}

	// A 403 that says nothing of a token is an answer about access.
	r := newRefreshRun(t)
	cookie := r.login("alice")
	r.app.set(func() { r.app.csrf = 404 })
	for range 3 {
		if got := r.send("POST", "/orders", "qty=1", refreshForm, cookie); got.Refresh != nil {
			t.Fatalf("a refusal without a session: %s", got.text)
		}
	}
}

func (r *refreshRun) browser(label, value string, tokens ...traffic.SessionToken) {
	r.t.Helper()
	for i := range tokens {
		tokens[i].Host = "127.0.0.1"
	}
	if _, err := r.tr.Sessions().Upsert(traffic.SessionUpsert{Label: label, Jar: "normal", Sites: []string{"127.0.0.1"},
		Cookies: []traffic.SessionCookie{{Name: "sid", Value: value, Domain: "127.0.0.1", Path: "/", HostOnly: true, HTTPOnly: true}}, Tokens: tokens}); err != nil {
		r.t.Fatal(err)
	}
}

func (r *refreshRun) opened(user string) (value string) {
	r.app.set(func() { value = r.app.open(user) })
	return value
}

// A cookie that a browser session held before takes the newer one of that session. It is
// neither shown nor stored.
func TestSessionRefreshFromBrowser(t *testing.T) {
	t.Parallel()
	r := newRefreshRun(t)
	old := r.opened("alice")
	r.browser("alice", old, traffic.SessionToken{Name: "Authorization", Value: "Bearer alice-token-000001"})
	r.browser("bob", r.opened("bob"))
	cookie := wire.Header{Name: "Cookie", Value: "sid=" + old}
	r.get("/account", cookie)
	r.app.expire()
	r.wantPlain("the browser has nothing newer", cookie)

	fresh := r.opened("alice")
	r.browser("alice", fresh, traffic.SessionToken{Name: "Authorization", Value: "Bearer alice-token-000002"})
	r.browser("bob", r.opened("bob"))
	r.app.set(func() { r.app.echo = true })
	r.app.take()
	r.get("/orders", cookie)
	got := r.get("/orders", cookie)
	r.wantSeen("refresh", "GET /orders ", "GET /orders ", "GET /account ", "GET /orders alice")
	if got.Status != 200 || !strings.HasPrefix(got.Body, "page /orders of alice") || got.Refresh == nil || got.Refresh.Source != "browser session alice" || got.Refresh.OriginalStatus != 401 || got.Refresh.Next != refreshNextBrowserSent {
		t.Fatalf("refresh: %s", got.text)
	}
	if strings.Contains(got.Refresh.Next, "same account") {
		t.Fatalf("browser renewal note claimed same account: %s", got.Refresh.Next)
	}
	// A token of somebody else next to the old cookie is the test of the worker.
	foreign := wire.Header{Name: "Authorization", Value: "Bearer foreign-token-0001"}
	if got := r.get("/account", foreign, cookie); got.Status != 200 {
		t.Fatalf("with another token: %s", got.text)
	}
	r.app.set(func() {
		if r.app.auth != foreign.Value {
			t.Fatalf("the token of the request was replaced: %s", r.app.auth)
		}
	})
	// It follows the browser from here on.
	newest := r.opened("alice")
	r.browser("alice", newest, traffic.SessionToken{Name: "Authorization", Value: "Bearer alice-token-000003"})
	next := r.get("/account", cookie)
	if next.Status != 200 || next.Refresh == nil || next.Refresh.Result != "sent_with_new_session" {
		t.Fatalf("next call: %s", next.text)
	}
	for _, secret := range []string{fresh, newest} {
		if strings.Contains(got.text+next.text, secret) {
			t.Fatalf("the output holds the browser session: %s %s", got.text, next.text)
		}
		for _, x := range r.tr.exchanges {
			if strings.Contains(string(x.RequestHead)+string(x.ResponseHead)+string(x.ResponseBody), secret) {
				t.Fatalf("the record of %s %s holds the browser session", x.Method, x.URL)
			}
		}
	}
}

// The browser signed in as somebody else under the same label.
func TestSessionRefreshBrowserOtherSubject(t *testing.T) {
	t.Parallel()
	r := newRefreshRun(t)
	const alice, bob = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJlLWE", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJib2IifQ.c2lnbmF0dXJlLWI"
	r.app.set(func() { r.app.sessions[alice], r.app.sessions[bob] = "alice", "bob" })
	r.browser("shared", alice)
	cookie := wire.Header{Name: "Cookie", Value: "sid=" + alice}
	r.get("/account", cookie)
	r.app.set(func() { delete(r.app.sessions, alice) })
	r.browser("shared", bob)
	r.get("/orders", cookie)
	got := r.get("/orders", cookie)
	if got.Status != 401 || got.Refresh == nil || got.Refresh.Result != "session_ended" {
		t.Fatalf("other subject: %s", got.text)
	}
	if seen := strings.Join(r.app.take(), ","); strings.Contains(seen, "bob") {
		t.Fatalf("the session of bob was used: %s", seen)
	}
}

// Browser renewal that does not resend also reports the browser-label wording (account not verified).
func TestSessionRefreshFromBrowserNotSentNote(t *testing.T) {
	t.Parallel()
	r := newRefreshRun(t)
	old := r.opened("alice")
	r.browser("alice", old)
	cookie := wire.Header{Name: "Cookie", Value: "sid=" + old}
	r.get("/account", cookie)
	r.app.set(func() { r.app.redirect = true })
	r.app.expire()
	r.browser("alice", r.opened("alice"))
	r.get("/orders", cookie)
	r.app.take()
	got := r.send("POST", "/orders", "qty=1", refreshForm, cookie)
	if got.Status != 302 || got.Refresh == nil || got.Refresh.Result != "refreshed" || got.Refresh.Source != "browser session alice" || got.Refresh.Next != refreshNextBrowserNotSent {
		t.Fatalf("browser not-sent refresh: %s", got.text)
	}
	if strings.Contains(got.Refresh.Next, "same account") {
		t.Fatalf("browser renewal note claimed same account: %s", got.Refresh.Next)
	}
	r.wantSeen("browser not-sent", "POST /orders ", "GET /account ")
}

type disappearingSessionStore struct {
	*matrixStore
	mu        sync.Mutex
	onResolve func(label string)
}

func (d *disappearingSessionStore) ResolveSessionCredentials(label string, rawURLs []string) (map[string][]traffic.HARHeader, func(), error) {
	found, release, err := d.matrixStore.ResolveSessionCredentials(label, rawURLs)
	d.mu.Lock()
	fn := d.onResolve
	d.onResolve = nil
	d.mu.Unlock()
	if fn != nil {
		fn(label)
	}
	return found, release, err
}

// If a browser session label disappears between renew and put, RawHTTP must not resend
// the ended credential and must not report refreshed.
func TestSessionRefreshBrowserLabelDeletedBeforePut(t *testing.T) {
	t.Parallel()
	r := newRefreshRun(t)
	wrapped := &disappearingSessionStore{matrixStore: r.tr}
	r.ctx = WithSessionRefresh(WithRunInfo(wireTestContext("7", []string{"127.0.0.1/32"}, wrapped), RunInfo{TaskID: 7, IntentID: 99}))

	old := r.opened("alice")
	r.browser("alice", old)
	cookie := wire.Header{Name: "Cookie", Value: "sid=" + old}
	r.get("/account", cookie)
	r.app.expire()
	r.browser("alice", r.opened("alice"))
	r.get("/orders", cookie)
	r.app.take()

	wrapped.mu.Lock()
	wrapped.onResolve = func(label string) {
		r.tr.Sessions().Delete(label)
	}
	wrapped.mu.Unlock()

	got := r.get("/orders", cookie)
	if got.Status != 401 || got.Refresh == nil || got.Refresh.Result != "session_ended" || got.Refresh.Source != "" || got.Refresh.Next != refreshNextFailed || got.Refresh.OriginalStatus != 401 {
		t.Fatalf("label deleted before put: %s", got.text)
	}
	r.wantSeen("label deleted before put", "GET /orders ", "GET /account ")
}

// After a session renewal, subsequent login attempts (by login route or password field)
// must not have their cookies rewritten before sending.
func TestSessionRefreshLoginAttemptAfterRenewal(t *testing.T) {
	t.Parallel()
	r := newRefreshRun(t)
	cookie := r.login("alice")
	r.app.expire()
	r.get("/orders", cookie)
	if got := r.get("/orders", cookie); got.Status != 200 || got.Refresh == nil || got.Refresh.Result != "refreshed" {
		t.Fatalf("initial refresh: %s", got.text)
	}
	// Ordinary request uses the renewed session.
	if got := r.get("/orders", cookie); got.Status != 200 || got.Refresh == nil || got.Refresh.Result != "sent_with_new_session" {
		t.Fatalf("ordinary request after renewal: %s", got.text)
	}

	// Login route carrying the old cookie must send the old cookie unchanged.
	got := r.send("POST", "/login", "username=alice&password=wrong", refreshForm, cookie)
	if got.Status != 401 || got.Refresh != nil {
		t.Fatalf("POST /login after renewal: %s", got.text)
	}
	r.app.set(func() {
		if r.app.cookie != cookie.Value {
			t.Fatalf("POST /login cookie was rewritten to %q, want %q", r.app.cookie, cookie.Value)
		}
	})

	// Non-login route carrying a password field and the old cookie must also stay untouched.
	got = r.send("POST", "/custom-auth", "username=alice&password=wrong", refreshForm, cookie)
	if got.Status != 401 || got.Refresh != nil {
		t.Fatalf("password POST after renewal: %s", got.text)
	}
	r.app.set(func() {
		if r.app.cookie != cookie.Value {
			t.Fatalf("password POST cookie was rewritten to %q, want %q", r.app.cookie, cookie.Value)
		}
	})

	// Ordinary requests continue using the renewed session.
	if got := r.get("/orders", cookie); got.Status != 200 || got.Refresh == nil || got.Refresh.Result != "sent_with_new_session" {
		t.Fatalf("ordinary request after login attempts: %s", got.text)
	}
}

// A control page carrying both an expired cookie and another still-valid credential must
// not mark the expired cookie valid: renewal isolates the selected credential and falls
// through to /account.
func TestSessionRefreshMixedCredentialsControlPage(t *testing.T) {
	t.Parallel()
	r := newRefreshRun(t)
	cookie := r.login("alice")
	_, oldSID, _ := strings.Cut(cookie.Value, "sid=")
	bearer := r.opened("alice")
	auth := wire.Header{Name: "Authorization", Value: "Bearer " + bearer}

	// Record /profile with both the cookie and the bearer token (newer than /account).
	if got := r.get("/profile", cookie, auth); got.Status != 200 {
		t.Fatalf("mixed /profile read: %s", got.text)
	}
	// Expire only the cookie; keep the bearer token alive.
	r.app.set(func() { delete(r.app.sessions, oldSID) })
	r.get("/orders", cookie)
	r.app.take()

	got := r.get("/orders", cookie)
	if got.Status != 200 || got.Body != "page /orders of alice" || got.Refresh == nil || got.Refresh.Result != "refreshed" || got.Refresh.Source != "login" {
		t.Fatalf("refresh with mixed-credential control page: %s", got.text)
	}
	r.wantSeen("mixed credentials control", "GET /orders ", "GET /profile alice", "GET /profile alice", "GET /account ", "POST /login ", "GET /orders alice")
}

// Fresh credentials issued in a blind RawHTTP response (Set-Cookie echoed in body, plus
// secret JSON fields) must be redacted from both worker output and stored traffic records,
// including for gzip-encoded responses.
func TestSessionRefreshBlindRedactsFreshResponseCredentials(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"/rotate-plain", "/rotate-gzip"} {
		t.Run(strings.TrimPrefix(path, "/"), func(t *testing.T) {
			t.Parallel()
			r := newRefreshRun(t)
			old := r.opened("alice")
			r.browser("alice", old)
			cookie := wire.Header{Name: "Cookie", Value: "sid=" + old}
			r.get("/account", cookie)
			r.app.expire()
			fresh := r.opened("alice")
			r.browser("alice", fresh)

			r.get("/orders", cookie)
			if got := r.get("/orders", cookie); got.Status != 200 || got.Refresh == nil || got.Refresh.Result != "refreshed" {
				t.Fatalf("initial browser refresh: %s", got.text)
			}

			got := r.get(path, cookie)
			if got.Status != 200 || !strings.Contains(got.Body, `"ok":true`) || !strings.Contains(got.Body, `[hidden]`) {
				t.Fatalf("blind %s response unexpected: %s", path, got.text)
			}
			for _, secret := range []string{fresh, "fresh-issued-C-9999", "fresh-bearer-D-8888"} {
				if strings.Contains(got.text, secret) {
					t.Fatalf("worker output for %s leaked %q: %s", path, secret, got.text)
				}
				for _, x := range r.tr.exchanges {
					if strings.Contains(string(x.RequestHead)+string(x.ResponseHead)+string(x.ResponseBody), secret) {
						t.Fatalf("recorded exchange for %s %s leaked %q", x.Method, x.URL, secret)
					}
				}
				var hits int
				if err := r.tr.DB().QueryRow(
					`SELECT count(*) FROM exchange_bodies WHERE req_head LIKE ? OR req_body LIKE ? OR resp_head LIKE ? OR resp_body LIKE ?`,
					"%"+secret+"%", "%"+secret+"%", "%"+secret+"%", "%"+secret+"%",
				).Scan(&hits); err != nil {
					t.Fatal(err)
				}
				if hits != 0 {
					t.Fatalf("SQLite exchange_bodies for %s leaked %q (%d rows)", path, secret, hits)
				}
			}
		})
	}
}

// When a blind response body uses an unsupported Content-Encoding such as lzma and is
// omitted by fail-closed redaction, RawHTTP must propagate truncation/error instead of
// returning a clean complete success.
func TestSessionRefreshBlindOmittedEncodedBodyReturnsError(t *testing.T) {
	t.Parallel()
	r := newRefreshRun(t)
	old := r.opened("alice")
	r.browser("alice", old)
	cookie := wire.Header{Name: "Cookie", Value: "sid=" + old}
	r.get("/account", cookie)
	r.app.expire()
	r.browser("alice", r.opened("alice"))

	r.get("/orders", cookie)
	if got := r.get("/orders", cookie); got.Status != 200 || got.Refresh == nil || got.Refresh.Result != "refreshed" {
		t.Fatalf("initial browser refresh: %s", got.text)
	}

	b, _ := json.Marshal(map[string]any{"method": "GET", "url": r.app.URL + "/lzma", "headers": []wire.Header{cookie}})
	res, err := NewToolSet(nil, "worker").rawHTTPTool().Call(r.ctx, b, &actool.ToolContext{})
	if err != nil {
		t.Fatalf("RawHTTP transport error: %v", err)
	}
	text := res.Flatten()
	if !res.IsError {
		t.Fatalf("expected IsError=true when blind response body was omitted, got clean success: %s", text)
	}
	if strings.Contains(text, "lzma-payload-secret-1234") {
		t.Fatalf("worker output leaked raw lzma bytes: %s", text)
	}
	var out struct {
		Status    int    `json:"status"`
		Body      string `json:"body"`
		Truncated bool   `json:"truncated"`
		Error     string `json:"error"`
		ID        string `json:"exchange_id"`
	}
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("unmarshal omitted blind response: %v (%s)", err, text)
	}
	if !out.Truncated || out.Body != blindOmittedEncodedBodyMarker || strings.TrimSpace(out.Error) == "" {
		t.Fatalf("expected truncated=true, omission marker, and error, got: %s", text)
	}
	var storedIncomplete int
	var storedBody []byte
	if err := r.tr.DB().QueryRow(
		`SELECT e.incomplete, b.resp_body FROM exchanges e JOIN exchange_bodies b ON b.id = e.id WHERE e.id = ?`, out.ID,
	).Scan(&storedIncomplete, &storedBody); err != nil {
		t.Fatal(err)
	}
	if storedIncomplete != 1 || string(storedBody) != blindOmittedEncodedBodyMarker {
		t.Fatalf("SQLite row incomplete=%d body=%q", storedIncomplete, storedBody)
	}
}

// When a second refused request carries credentials from two logins, renewal must bind
// exclusively to the tracked held credential (Alice) and never renew from Bob's newer login.
func TestSessionRefreshBindsRenewalToTrackedHeldCredential(t *testing.T) {
	t.Parallel()
	r := newRefreshRun(t)
	aliceCookie := r.login("alice")
	bobCookie := r.login("bob")
	_, aliceSID, _ := strings.Cut(aliceCookie.Value, "sid=")
	_, bobSID, _ := strings.Cut(bobCookie.Value, "sid=")
	r.app.expire()

	// First refusal tracks Alice's credential.
	if first := r.get("/orders", aliceCookie); first.Status != 401 || first.Refresh != nil {
		t.Fatalf("first alice refusal: %s", first.text)
	}
	// Second refusal carries both Alice's tracked cookie and Bob's newer cookie.
	both := wire.Header{Name: "Cookie", Value: "sid=" + aliceSID + "; sid=" + bobSID}
	second := r.get("/orders", both)
	if second.Status != 200 || second.Refresh == nil || second.Refresh.Result != "refreshed" || second.Refresh.Source != "login" {
		t.Fatalf("second refusal refresh: %s", second.text)
	}
	// Later Alice-only request must receive Alice's renewed session, never Bob's.
	next := r.get("/orders", aliceCookie)
	if next.Status != 200 || next.Body != "page /orders of alice" {
		t.Fatalf("alice-only request after renewal got %q (full: %s), want page /orders of alice", next.Body, next.text)
	}
}

// put must treat an empty replacement (or an unapplied rewrite) as no replacement and
// must never record sent_with_new_session when the outgoing request was unchanged.
func TestSessionRefreshPutRejectsEmptySwap(t *testing.T) {
	t.Parallel()
	r := newRefreshRun(t)
	held := traffic.SessionCredential{Cookie: "sid", Value: "alice-old-0001"}
	req := wire.RawHTTPRequest{
		Method:  "GET",
		URL:     r.app.URL + "/orders",
		Headers: []wire.Header{{Name: "Cookie", Value: "sid=alice-old-0001"}},
	}
	s := &runSession{swap: &traffic.SessionSwap{}}
	got := s.put(r.tr, req, held)
	defer got.release()
	if got.note != nil {
		t.Fatalf("empty swap unexpectedly produced note %+v", got.note)
	}
	if !slices.Equal(got.req.Headers, req.Headers) {
		t.Fatalf("empty swap mutated headers: %+v", got.req.Headers)
	}
}
