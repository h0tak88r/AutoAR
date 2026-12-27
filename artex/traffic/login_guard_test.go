package traffic

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/traffic/rewrite"
)

// guardedTraffic is a store whose task 42 has the predefined accounts alice and
// bob@corp.test, and an account an agent registered.
type guardedTraffic struct {
	*Traffic
	g    *loginGuard
	mu   sync.Mutex
	at   time.Time
	list []TaskLogin
	err  error
	asks int
}

func guardLogins(tr *Traffic) *guardedTraffic {
	s := &guardedTraffic{Traffic: tr, at: time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC), list: []TaskLogin{
		{Username: "Alice", Password: "Right-1", Predefined: true},
		{Username: "bob@corp.test", Password: "bob-pw", Predefined: true},
		{Username: "guest", Password: "guest", Predefined: true},
		{Username: "probe-user", Password: "made-up"},
	}}
	tr.SetTaskLogins(func(taskID int64) ([]TaskLogin, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.asks++
		if taskID != 42 {
			return nil, nil
		}
		return s.list, s.err
	})
	s.g = tr.logins.Load()
	s.g.now = func() time.Time { s.mu.Lock(); defer s.mu.Unlock(); return s.at }
	return s
}

func (s *guardedTraffic) pass(d time.Duration) { s.mu.Lock(); s.at = s.at.Add(d); s.mu.Unlock() }

func (s *guardedTraffic) store(list ...TaskLogin) {
	s.mu.Lock()
	s.list = list
	s.mu.Unlock()
	s.pass(loginStoredFor)
}

func (s *guardedTraffic) read(t *testing.T, rawURL, contentType, body string) *loginAttempt {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	h := http.Header{}
	if contentType != "" {
		h.Set("Content-Type", contentType)
	}
	return s.g.attempt("42", u, h, []byte(body))
}

// login sends one login through the guard and reports whether it was let out.
func (s *guardedTraffic) login(t *testing.T, host, pass string, status int) bool {
	t.Helper()
	a := s.read(t, "https://"+host+"/login", "application/x-www-form-urlencoded", "user=alice&password="+pass)
	if a == nil {
		t.Fatal("the login was not recognised")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel() // a login that would have to wait is refused at once
	if s.g.admit(ctx, a) != "" {
		return false
	}
	s.g.observe(a, status)
	return true
}

const formType = "application/x-www-form-urlencoded"

func TestLoginGuardRecognisesLogins(t *testing.T) {
	s := guardLogins(&Traffic{})
	const at = "https://shop.example.test:8443/login"
	for _, tc := range []struct{ name, url, kind, body, want, pass string }{
		{"form", at, formType, "user=ALICE&password=guess", "alice", "guess"},
		{"form without a type", at, "", "login=alice&passwd=guess", "alice", "guess"},
		{"nested form names", at, formType, "user%5Bemail%5D=bob%40corp.test&user%5Bpassword%5D=x", "bob@corp.test", "x"},
		{"json", at, "application/json", `{"email":"bob@corp.test","password":"x"}`, "bob@corp.test", "x"},
		{"graphql variables", at, "application/json", `{"query":"mutation","variables":{"in":{"login":"alice","password":"x"}}}`, "alice", "x"},
		{"numeric pin", at, "application/json", `{"account":"alice","pin":4711}`, "alice", "4711"},
		{"multipart", at, "multipart/form-data; boundary=B", "--B\r\nContent-Disposition: form-data; name=\"user\"\r\n\r\nalice\r\n--B\r\nContent-Disposition: form-data; name=\"pwd\"\r\n\r\nx\r\n--B--\r\n", "alice", "x"},
		{"query", at + "?user=alice&pass=x", "", "", "alice", "x"},
		{"field with another name, stored password", at, formType, "u=alice&p=Right-1", "alice", "Right-1"},
		{"password equal to the name", at, formType, "user=alice&password=alice", "alice", "alice"},
		{"no password", at, formType, "user=alice&remember=1", "", ""},
		{"empty password", at, formType, "user=alice&password=", "", ""},
		{"unknown account", at, formType, "user=mallory&password=x", "", ""},
		{"account of an agent", at, formType, "user=probe-user&password=x", "", ""},
		{"name in the password field only", at, formType, "user=mallory&password=alice", "", ""},
		{"account created with its name as the password", at, formType, "user=mallory&password=alice&password2=alice", "", ""},
		{"password that is the stored name", at, formType, "user=guest&password=guest", "guest", "guest"},
		{"name that is also a password, alone", at, formType, "user=guest&remember=1", "", ""},
		{"not a login", at + "?q=alice", "", "", "", ""},
		{"body too large", at, formType, "user=alice&password=x&pad=" + strings.Repeat("a", loginMaxBody), "", ""},
	} {
		a := s.read(t, tc.url, tc.kind, tc.body)
		if tc.want == "" {
			if a != nil {
				t.Errorf("%s: read as a login of %q", tc.name, a.name)
			}
			continue
		}
		if a == nil || a.name != tc.want || a.secret != loginSecretOf(tc.pass) || a.basic || a.site != "example.test" {
			t.Errorf("%s: %+v, want a login of %s", tc.name, a, tc.want)
		}
	}
	if s.asks != 1 {
		t.Errorf("the accounts were read %d times within %s", s.asks, loginStoredFor)
	}
	basic := func(task, user string) *loginAttempt {
		h := http.Header{"Authorization": {"Basic " + base64.StdEncoding.EncodeToString([]byte(user+":pw"))}}
		return s.g.attempt(task, &url.URL{Scheme: "https", Host: "a.test"}, h, nil)
	}
	if a := basic("42", "alice"); a == nil || !a.basic || a.secret != loginSecretOf("pw") {
		t.Errorf("basic: %+v", a)
	}
	for _, a := range []*loginAttempt{basic("42", "mallory"), basic("7", "alice"), basic("", "alice"), basic("x", "alice"), (*loginGuard)(nil).attempt("42", &url.URL{Host: "a"}, nil, nil)} {
		if a != nil {
			t.Errorf("a login of nobody's account: %+v", a)
		}
	}
	for host, want := range map[string]string{"vpn.corp.example.co.uk": "example.co.uk", "10.0.0.5": "10.0.0.5", "::1": "::1", "localhost": "localhost", "App.Corp.Local.": "corp.local"} {
		if got := loginSite(host); got != want {
			t.Errorf("site of %s = %s, want %s", host, got, want)
		}
	}
}

func TestLoginGuardStopsAfterTwoRefusals(t *testing.T) {
	const app, vpn = "app.example.test", "vpn.example.test"
	s := guardLogins(&Traffic{})
	step := func(host, pass string, status int, sent bool) {
		t.Helper()
		if got := s.login(t, host, pass, status); got != sent {
			t.Fatalf("login on %s with %s answered %d: sent=%v, want %v", host, pass, status, got, sent)
		}
	}
	// Two refusals with an accepted login between them are not in a row.
	step(app, "a", 401, true)
	step(app, "Right-1", 200, true)
	step(app, "b", 403, true)
	// Neither a server error nor a redirect says anything.
	step(app, "c", 503, true)
	step(app, "c", 302, true)
	step(app, "c", 0, true)
	// The second refusal in a row, on another host of the same company.
	step(vpn, "d", 401, true)
	step(vpn, "e", 200, false)
	step(app, "f", 200, false)
	// The password this host accepted last time cannot lock the account.
	step(app, "Right-1", 200, true)
	step(vpn, "g", 401, true)
	step(vpn, "g", 401, true)
	step(vpn, "Right-1", 200, false) // never accepted there
	// Another company is another directory.
	step("app.other.test", "a", 401, true)

	// After the pause one login goes out; refused, the next pause starts.
	s.pass(loginPause - time.Second)
	step(vpn, "h", 200, false)
	s.pass(time.Second)
	step(vpn, "h", 401, true)
	step(vpn, "h", 401, false)
	s.pass(loginPause)
	step(vpn, "Right-1", 200, true)
	step(vpn, "h", 401, true)
	step(vpn, "h", 401, true)
	step(vpn, "h", 401, false)

	// An agent that stores a guess gains nothing, the operator's change does.
	s.store(TaskLogin{Username: "alice", Password: "guess"})
	step(vpn, "guess", 200, false)
	s.store(TaskLogin{Username: "alice", Password: "New-2", Predefined: true})
	step(vpn, "New-2", 401, true)
	// While the accounts cannot be read the last ones stay protected.
	s.mu.Lock()
	s.err = errors.New("database down")
	s.mu.Unlock()
	s.pass(loginStoredFor)
	step(vpn, "New-2", 401, true)
	step(vpn, "New-2", 401, false)
	// An account taken off the task is nobody's any more.
	s.mu.Lock()
	s.err = nil
	s.mu.Unlock()
	s.store(TaskLogin{Username: "bob@corp.test", Password: "bob-pw", Predefined: true})
	if a := s.read(t, "https://"+vpn+"/", formType, "user=alice&password=x"); a != nil {
		t.Fatal("a removed account is still held")
	}
}

// A password that was accepted once and is refused twice in a row was changed on
// the target: it loses its free pass.
func TestLoginGuardStopsAnOutdatedPassword(t *testing.T) {
	s := guardLogins(&Traffic{})
	for i, tc := range []struct {
		status int
		sent   bool
	}{{200, true}, {401, true}, {401, true}, {401, false}} {
		if got := s.login(t, "a.test", "Right-1", tc.status); got != tc.sent {
			t.Fatalf("login %d: sent=%v", i, got)
		}
	}
}

// HTTP Basic sends the password with every request. A 403 there means the
// password was accepted and the page is not for this account.
func TestLoginGuardLeavesBasicAccessTestsAlone(t *testing.T) {
	s := guardLogins(&Traffic{})
	u, h := &url.URL{Scheme: "https", Host: "a.test"}, http.Header{"Authorization": {"Basic " + base64.StdEncoding.EncodeToString([]byte("alice:Right-1"))}}
	send := func(status int) string {
		a := s.g.attempt("42", u, h, nil)
		why := s.g.admit(t.Context(), a)
		if why == "" {
			s.g.observe(a, status)
		}
		return why
	}
	for range 5 {
		if why := send(403); why != "" {
			t.Fatal(why)
		}
	}
	send(401)
	send(401)
	if send(200) == "" {
		t.Fatal("a refused Basic password is still sent")
	}
}

// Logins sent in parallel are held until it is known that they cannot be one
// too many.
func TestLoginGuardProxyHoldsParallelLogins(t *testing.T) {
	var hits atomic.Int64
	var good atomic.Bool
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.URL.Path != "/login" {
			_, _ = io.WriteString(w, "page")
			return
		}
		hits.Add(1)
		time.Sleep(20 * time.Millisecond)
		if good.Load() {
			_, _ = io.WriteString(w, "welcome")
			return
		}
		http.Error(w, "wrong password", http.StatusUnauthorized)
	}))
	defer origin.Close()
	tr, _, proxyURL := startProxy(t)
	s := guardLogins(tr)
	call := tr.BashLoopGuard().BeginBashCall("42", nil)
	bash := proxyClient(t, tr, tr.BashCallProxyURL(proxyURL, "42", call.Token()))
	fetch := proxyClient(t, tr, tr.TaskProxyURL(proxyURL, "42", false))
	other := proxyClient(t, tr, tr.TaskProxyURL(proxyURL, "43", false))
	post := func(c *http.Client, user string) (int, string) {
		resp, err := c.PostForm(origin.URL+"/login", url.Values{"user": {user}, "password": {"guess"}})
		if err != nil {
			t.Error(err)
			return 0, ""
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	many := func(c *http.Client, user string, n int) map[int]int {
		codes, mu, wg := map[int]int{}, sync.Mutex{}, sync.WaitGroup{}
		for range n {
			wg.Go(func() {
				code, _ := post(c, user)
				mu.Lock()
				codes[code]++
				mu.Unlock()
			})
		}
		wg.Wait()
		return codes
	}
	if codes := many(bash, "alice", 8); codes[401] != 2 || codes[429] != 6 || hits.Load() != 2 {
		t.Fatalf("8 parallel logins: answers %v, %d reached the target, want 2", codes, hits.Load())
	}
	// The same account is held for every tool of the task.
	if code, body := post(fetch, "Alice"); code != 429 || !strings.Contains(body, "[ARTEX-PROXY: login not sent: the predefined account alice was refused 2 times in a row on 127.0.0.1.") || !strings.Contains(body, "after 10:30 UTC") {
		t.Fatalf("held login: %d %s", code, body)
	}
	if note := call.Finish(); strings.Count(note, "[ARTEX login guard]") != 1 || strings.Contains(note, "guess") {
		t.Fatalf("note of the Bash call: %q", note)
	}
	// Other accounts, other pages and other tasks go on.
	if codes := many(bash, "mallory", 5); codes[401] != 5 {
		t.Fatalf("an account that is not predefined was held: %v", codes)
	}
	if codes := many(other, "alice", 5); codes[401] != 5 {
		t.Fatalf("another task was held: %v", codes)
	}
	resp, err := bash.Get(origin.URL + "/page?user=alice")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("a page that is no login was held: %v %v", resp, err)
	}
	resp.Body.Close()
	// Once a password is accepted, any number of logins with it goes out.
	s.pass(loginPause)
	good.Store(true)
	if codes := many(bash, "alice", 12); codes[200] != 12 {
		t.Fatalf("logins with the right password: %v", codes)
	}
	left := 0
	tr.loginFlows.Range(func(any, any) bool { left++; return true })
	if left != 0 {
		t.Fatalf("%d flows left behind", left)
	}
	// A refused login never reached the target, so it is not in the record.
	var stored int
	if err := tr.db.QueryRow(`SELECT count(*) FROM exchanges WHERE status=429`).Scan(&stored); err != nil || stored != 0 {
		t.Fatalf("%d refusals recorded as answers of the target (%v)", stored, err)
	}
}

// A login whose connection breaks is no answer: it neither counts nor keeps the
// next one waiting.
func TestLoginGuardProxyForgetsBrokenLogins(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }))
	defer origin.Close()
	tr, _, proxyURL := startProxy(t)
	guardLogins(tr)
	c := proxyClient(t, tr, tr.TaskProxyURL(proxyURL, "42", false))
	for i := range 4 {
		start := time.Now()
		resp, err := c.PostForm(origin.URL+"/login", url.Values{"user": {"alice"}, "password": {"x"}})
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusTooManyRequests {
				t.Fatalf("login %d was held after broken connections", i)
			}
		}
		if time.Since(start) > 10*time.Second {
			t.Fatalf("login %d waited for a broken one", i)
		}
	}
}

func TestLoginGuardUnansweredLoginExpires(t *testing.T) {
	s := guardLogins(&Traffic{})
	for range 2 {
		if why := s.g.admit(t.Context(), s.read(t, "https://a.test/", formType, "user=alice&password=x")); why != "" {
			t.Fatal(why)
		}
	}
	if s.login(t, "a.test", "x", 200) {
		t.Fatal("a third login went out while two were unanswered")
	}
	s.pass(loginPendingMax)
	if !s.login(t, "a.test", "x", 200) {
		t.Fatal("logins without an answer block the account forever")
	}
	now := func(pass string) bool { // sent at once, not answered yet
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		return s.g.admit(ctx, s.read(t, "https://a.test/", formType, "user=alice&password="+pass)) == ""
	}
	// Unanswered logins with the accepted password do not hold up another one.
	if !now("x") || !now("x") || !now("y") {
		t.Fatal("a login waits for others that cannot fail")
	}
	s.pass(loginPendingMax)
	s.login(t, "a.test", "y", 401)
	s.login(t, "a.test", "y", 401)
	s.pass(loginPause)
	if !now("z") || now("z") {
		t.Fatal("after the pause exactly one login goes out")
	}
}

func TestCheckWireLogins(t *testing.T) {
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	login := func(host, user, pass string) WireExchange {
		return WireExchange{TaskID: "42", Method: "POST", URL: "https://" + host + "/login",
			RequestHead: []byte("POST /login HTTP/1.1\r\nHost: " + host + "\r\nContent-Type: " + formType + "\r\n\r\n"), RequestBody: []byte("user=" + user + "&password=" + pass)}
	}
	check := func(times int, reqs ...WireExchange) string {
		release, err := tr.CheckWireLogins(reqs, times)
		if release != nil {
			defer release()
		}
		if err != nil {
			return err.Error()
		}
		return ""
	}
	alice := login("a.test", "alice", "x")
	if why := check(50, alice); why != "" {
		t.Fatalf("held without a guard: %s", why)
	}
	guardLogins(tr)
	if why := check(2, alice); why != "" {
		t.Fatal(why)
	}
	if why := check(3, alice); !strings.Contains(why, "3 logins at once") {
		t.Fatalf("three logins at once: %q", why)
	}
	if why := check(1, alice, login("a.test", "alice", "y"), login("b.a.test", "alice", "z")); why == "" {
		t.Fatal("three passwords for one account were let through")
	}
	if why := check(1, alice, login("a.test", "bob@corp.test", "y"), login("a.test", "mallory", "z")); why != "" {
		t.Fatal(why)
	}
	record := func(w WireExchange, status string) {
		t.Helper()
		w.ResponseHead = []byte("HTTP/1.1 " + status + "\r\n\r\n")
		if _, err := tr.RecordWireExchange(w); err != nil {
			t.Fatal(err)
		}
	}
	record(alice, "401 Unauthorized")
	if check(1, alice) != "" || check(2, alice) == "" {
		t.Fatal("after one refusal exactly one login is left")
	}
	record(alice, "200 OK")
	if why := check(40, alice); why != "" {
		t.Fatalf("a race with the accepted password: %s", why)
	}
	// An accepted password does not consume failure-budget capacity for
	// unverified probes in the same batch (e.g., WAF baseline + 2 probes).
	if why := check(1, alice, login("a.test", "alice", "y"), login("a.test", "alice", "z")); why != "" {
		t.Fatalf("accepted password plus two unverified probes was held: %s", why)
	}
	if check(1, alice, login("a.test", "alice", "y"), login("a.test", "alice", "z"), login("a.test", "alice", "w")) == "" {
		t.Fatal("three unverified guesses next to the accepted password were let through")
	}
	record(login("a.test", "alice", "y"), "403 Forbidden")
	record(login("a.test", "alice", "y"), "403 Forbidden")
	if why := check(1, login("a.test", "alice", "z")); !strings.Contains(why, "refused 2 times in a row") {
		t.Fatalf("held login: %q", why)
	}
}

func TestCheckWireLoginsReservesCapacity(t *testing.T) {
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	s := guardLogins(tr)
	login := func(user, pass string) WireExchange {
		return WireExchange{
			TaskID:      "42",
			Method:      "GET",
			URL:         "https://a.test/protected",
			RequestHead: []byte("GET /protected HTTP/1.1\r\nHost: a.test\r\nAuthorization: Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass)) + "\r\n\r\n"),
		}
	}
	alice := login("alice", "guess")
	bob := login("bob@corp.test", "guess")

	// Two concurrent single-login wire admissions consume both slots; a third
	// cannot pass before one settles.
	rel1, err := tr.CheckWireLogins([]WireExchange{alice}, 1)
	if err != nil {
		t.Fatalf("first wire admission: %v", err)
	}
	rel2, err := tr.CheckWireLogins([]WireExchange{alice}, 1)
	if err != nil {
		t.Fatalf("second wire admission: %v", err)
	}
	if rel3, err := tr.CheckWireLogins([]WireExchange{alice}, 1); err == nil {
		rel3()
		t.Fatal("third concurrent wire login oversubscribed the budget")
	}

	// An in-flight wire login is visible to proxy admission: it waits until the
	// wire reservations settle, then sees the recorded refusal.
	proxyAttempt := s.g.wireAttempt(alice)
	proxyDone := make(chan string, 1)
	go func() {
		proxyDone <- s.g.admit(t.Context(), proxyAttempt)
	}()
	select {
	case why := <-proxyDone:
		t.Fatalf("proxy admission did not wait on in-flight wire logins: %q", why)
	case <-time.After(40 * time.Millisecond):
	}

	// Record two 401s and release both reservations: the waiting proxy login
	// wakes immediately and receives the refusal.
	record401 := func() {
		w := alice
		w.ResponseHead = []byte("HTTP/1.1 401 Unauthorized\r\n\r\n")
		if _, err := tr.RecordWireExchange(w); err != nil {
			t.Fatal(err)
		}
	}
	record401()
	rel1()
	record401()
	rel2()
	// Calling release a second time must be a safe no-op.
	rel2()

	select {
	case why := <-proxyDone:
		if !strings.Contains(why, "refused 2 times in a row") {
			t.Fatalf("proxy waiter got %q, want refusal after 2 wire failures", why)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("proxy waiter did not wake after wire reservations released")
	}

	// A multi-account batch where bob passes and alice fails must not leak bob's
	// reservation.
	if rel, err := tr.CheckWireLogins([]WireExchange{bob, alice}, 1); err == nil {
		rel()
		t.Fatal("batch with held alice should have been refused")
	}
	relBob, err := tr.CheckWireLogins([]WireExchange{bob}, 2)
	if err != nil {
		t.Fatalf("bob reservation leaked after failed multi-account batch: %v", err)
	}
	relBob()

	// Wire reservations stay active past loginPendingMax until release() runs
	// (e.g., for long-timeout RawHTTP calls).
	wBob := bob
	wBob.ResponseHead = []byte("HTTP/1.1 401 Unauthorized\r\n\r\n")
	if _, err := tr.RecordWireExchange(wBob); err != nil {
		t.Fatal(err)
	}
	relLong, err := tr.CheckWireLogins([]WireExchange{bob}, 1)
	if err != nil {
		t.Fatalf("long wire reservation: %v", err)
	}
	s.pass(2 * loginPendingMax)
	if relExtra, err := tr.CheckWireLogins([]WireExchange{bob}, 1); err == nil {
		relExtra()
		t.Fatal("long wire reservation expired before release()")
	}
	relLong()
	relAfter, err := tr.CheckWireLogins([]WireExchange{bob}, 1)
	if err != nil {
		t.Fatalf("wire reservation did not free on release(): %v", err)
	}
	relAfter()
}

func TestLoginGuardEvictionPreservesPendingTasks(t *testing.T) {
	s := guardLogins(&Traffic{})
	for range 2 {
		if why := s.g.admit(t.Context(), s.read(t, "https://a.test/login", formType, "user=alice&password=x")); why != "" {
			t.Fatal(why)
		}
	}
	queued := make(chan string, 1)
	go func() {
		queued <- s.g.admit(t.Context(), s.read(t, "https://a.test/login", formType, "user=alice&password=y"))
	}()
	select {
	case why := <-queued:
		t.Fatalf("third login did not queue: %q", why)
	case <-time.After(40 * time.Millisecond):
	}

	// Fill the task table to loginMaxTasks with newer idle tasks, making task 42
	// the oldest entry, then trigger eviction.
	s.g.mu.Lock()
	for i := 1; len(s.g.tasks) < loginMaxTasks; i++ {
		id := strconv.Itoa(1000 + i)
		s.g.tasks[id] = &loginTask{
			read:     s.at.Add(time.Duration(i) * time.Second),
			used:     s.at.Add(time.Duration(i) * time.Second),
			names:    map[string][]loginSecret{},
			accounts: map[string]*loginAccount{},
		}
	}
	s.g.dropOldestTask()
	_, kept := s.g.tasks["42"]
	s.g.mu.Unlock()
	if !kept {
		t.Fatal("task with pending logins was evicted")
	}
	select {
	case why := <-queued:
		t.Fatalf("queued login was released by task eviction: %q", why)
	case <-time.After(40 * time.Millisecond):
	}
	// Clean up by completing pending logins via password refresh.
	s.store(TaskLogin{Username: "alice", Password: "New-2", Predefined: true})
	_ = s.g.task("42")
	select {
	case why := <-queued:
		if why != "" {
			t.Fatalf("cleanup refresh failed: %q", why)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("queued login did not finish during cleanup")
	}
}

func TestLoginGuardPasswordRefreshWakesQueuedLogins(t *testing.T) {
	s := guardLogins(&Traffic{})
	for range 2 {
		if why := s.g.admit(t.Context(), s.read(t, "https://a.test/login", formType, "user=alice&password=x")); why != "" {
			t.Fatal(why)
		}
	}
	queued := make(chan string, 1)
	go func() {
		queued <- s.g.admit(t.Context(), s.read(t, "https://a.test/login", formType, "user=alice&password=New-2"))
	}()
	select {
	case why := <-queued:
		t.Fatalf("third login did not queue while two were pending: %q", why)
	case <-time.After(40 * time.Millisecond):
	}

	// Operator refreshes alice's password: the queued login must wake promptly
	// instead of waiting for loginWaitMax (30s).
	s.store(TaskLogin{Username: "alice", Password: "New-2", Predefined: true})
	_ = s.g.task("42")

	select {
	case why := <-queued:
		if why != "" {
			t.Fatalf("queued login was refused after password refresh: %q", why)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("queued login did not wake when password refresh replaced account state")
	}
}

func TestLoginGuardRunsAfterCredentialRewrites(t *testing.T) {
	var hits atomic.Int64
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		user, pass, ok := r.BasicAuth()
		if ok && user == "alice" && pass == "Right-1" {
			_, _ = io.WriteString(w, "ok")
			return
		}
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}))
	defer origin.Close()

	// 1. A request rewrite that injects Basic Authorization for a predefined
	// account must be tracked and held on the 3rd refusal.
	tr, _, proxyURL := startProxy(t)
	guardLogins(tr)
	badAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:wrong"))
	tr.SetRewriteRules(rules(t, nil, nil, rewrite.Rule{
		ID:       1,
		Phase:    rewrite.PhaseRequest,
		Matchers: rewrite.Matchers{Host: "http://127.0.0.1"},
		Actions:  []rewrite.Action{{Type: rewrite.ActionSetHeader, Name: "Authorization", Value: badAuth}},
	}))
	client := proxyClient(t, tr, tr.TaskProxyURL(proxyURL, "42", false))

	for i := range 2 {
		resp, err := client.Get(origin.URL + "/protected")
		if err != nil {
			t.Fatalf("attempt %d: %v", i, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d: status=%d, want 401", i, resp.StatusCode)
		}
	}
	resp, err := client.Get(origin.URL + "/protected")
	if err != nil {
		t.Fatalf("attempt 3: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests || !strings.Contains(string(body), "refused 2 times in a row") {
		t.Fatalf("3rd rewritten login was not held: %d %s", resp.StatusCode, body)
	}
	if hits.Load() != 2 {
		t.Fatalf("%d rewritten logins reached origin, want 2", hits.Load())
	}
	if entries, tombs := tr.snaps.counts(); entries != 0 || tombs != 0 {
		t.Fatalf("snapshot table leaked entries=%d tombs=%d after login refusal", entries, tombs)
	}

	// 2. Replacing existing credentials updates the guard for the rewritten
	// password actually sent to the target, not the client's original password.
	tr2, _, proxyURL2 := startProxy(t)
	s2 := guardLogins(tr2)
	goodAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:Right-1"))
	tr2.SetRewriteRules(rules(t, nil, nil, rewrite.Rule{
		ID:       2,
		Phase:    rewrite.PhaseRequest,
		Matchers: rewrite.Matchers{Host: "http://127.0.0.1"},
		Actions:  []rewrite.Action{{Type: rewrite.ActionSetHeader, Name: "Authorization", Value: goodAuth}},
	}))
	client2 := proxyClient(t, tr2, tr2.TaskProxyURL(proxyURL2, "42", false))
	req, err := http.NewRequest(http.MethodGet, origin.URL+"/protected", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", badAuth)
	resp2, err := client2.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("rewritten valid login status=%d, want 200", resp2.StatusCode)
	}
	u, _ := url.Parse(origin.URL)
	goodAttempt := s2.g.attempt("42", u, http.Header{"Authorization": {goodAuth}}, nil)
	badAttempt := s2.g.attempt("42", u, http.Header{"Authorization": {badAuth}}, nil)
	s2.g.mu.Lock()
	acc := s2.g.account(goodAttempt)
	goodVerified := acc != nil && acc.accepted(goodAttempt)
	badVerified := acc != nil && acc.accepted(badAttempt)
	s2.g.mu.Unlock()
	if !goodVerified || badVerified {
		t.Fatalf("verified good=%v bad=%v, want true/false", goodVerified, badVerified)
	}
}

func TestLoginGuardIgnoresOutcomesAfterAccountReplaced(t *testing.T) {
	s := guardLogins(&Traffic{})
	old1 := s.read(t, "https://a.test/login", formType, "user=alice&password=old")
	old2 := s.read(t, "https://a.test/login", formType, "user=alice&password=old")
	if why := s.g.admit(t.Context(), old1); why != "" {
		t.Fatal(why)
	}
	if why := s.g.admit(t.Context(), old2); why != "" {
		t.Fatal(why)
	}
	// Operator rotates alice's password while the two old attempts are still in flight.
	s.store(TaskLogin{Username: "alice", Password: "New-2", Predefined: true})
	_ = s.g.task("42")

	// Late 401 responses for the pre-refresh attempts must not count against the replacement account.
	s.g.observe(old1, http.StatusUnauthorized)
	s.g.observe(old2, http.StatusUnauthorized)

	fresh := s.read(t, "https://a.test/login", formType, "user=alice&password=New-2")
	if why := s.g.admit(t.Context(), fresh); why != "" {
		t.Fatalf("new password was blocked by stale pre-refresh 401s: %q", why)
	}
	s.g.mu.Lock()
	acc := s.g.currentAccount(fresh)
	failures := 0
	if acc != nil {
		failures = acc.failures
	}
	s.g.mu.Unlock()
	if failures != 0 {
		t.Fatalf("replacement account failures=%d, want 0", failures)
	}
}

func TestLoginGuardWireLoginTaskIDAttribution(t *testing.T) {
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	s := guardLogins(tr)

	const targetURL = "https://shop.example.test/protected"
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:Right-1"))
	reqHead := []byte("GET /protected HTTP/1.1\r\nHost: shop.example.test\r\nAuthorization: " + auth + "\r\n\r\n")

	// Mark the Basic credential as previously accepted for task 42.
	seedAdm, err := tr.AdmitWireLogin(WireExchange{TaskID: "42", URL: targetURL, RequestHead: reqHead})
	if err != nil {
		t.Fatalf("seed admit failed: %v", err)
	}
	if _, err := tr.RecordWireExchange(WireExchange{
		TaskID:         "cleanroom-replay-1",
		LoginAdmission: seedAdm,
		Method:         "GET",
		URL:            targetURL,
		Status:         http.StatusOK,
		RequestHead:    reqHead,
	}); err != nil {
		seedAdm.Release()
		t.Fatal(err)
	}
	seedAdm.Release()

	u, _ := url.Parse(targetURL)
	attempt := s.g.attempt("42", u, http.Header{"Authorization": {auth}}, nil)
	s.g.mu.Lock()
	acc := s.g.account(attempt)
	if acc == nil || !acc.accepted(attempt) {
		s.g.mu.Unlock()
		t.Fatal("accepted replay login was not attributed to task 42")
	}
	s.g.mu.Unlock()

	// Now suppose the credential starts returning 401 during clean-room replays.
	// Each replay stores under its own owner ("cleanroom-replay-*") while reporting
	// the failure via its LoginAdmission before releasing its reservation.
	for i := range loginMaxFailures {
		adm, err := tr.AdmitWireLogin(WireExchange{TaskID: "42", URL: targetURL, RequestHead: reqHead})
		if err != nil {
			t.Fatalf("attempt %d unexpectedly refused: %v", i+1, err)
		}
		owner := "cleanroom-replay-" + strconv.Itoa(i+2)
		id, err := tr.RecordWireExchange(WireExchange{
			TaskID:         owner,
			LoginAdmission: adm,
			Method:         "GET",
			URL:            targetURL,
			Status:         http.StatusUnauthorized,
			RequestHead:    reqHead,
		})
		adm.Release()
		if err != nil {
			t.Fatalf("attempt %d record failed: %v", i+1, err)
		}
		var storedOwner string
		if err := tr.DB().QueryRow(`SELECT task_id FROM exchanges WHERE id=?`, id).Scan(&storedOwner); err != nil {
			t.Fatal(err)
		}
		if storedOwner != owner {
			t.Fatalf("stored owner = %q, want %q", storedOwner, owner)
		}
	}

	// After two 401s, the previously accepted credential must be cleared and a
	// third attempt must be held by the guard.
	if adm, err := tr.AdmitWireLogin(WireExchange{TaskID: "42", URL: targetURL, RequestHead: reqHead}); err == nil {
		adm.Release()
		t.Fatal("third login after two replay 401s was not held by login guard")
	}
	s.g.mu.Lock()
	acc = s.g.currentAccount(attempt)
	if acc == nil || acc.failures != loginMaxFailures || acc.accepted(attempt) {
		s.g.mu.Unlock()
		t.Fatalf("unexpected account state after replay 401s: %+v", acc)
	}
	s.g.mu.Unlock()
}

func TestLoginGuardWireAdmissionIgnoresStaleOutcomesAfterRotation(t *testing.T) {
	t.Run("accepted basic credentials rotated before late 401s", func(t *testing.T) {
		tr, err := Open(t.TempDir(), "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tr.Close() })
		s := guardLogins(tr)

		const targetURL = "https://shop.example.test/protected"
		oldAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:Right-1"))
		oldHead := []byte("GET /protected HTTP/1.1\r\nHost: shop.example.test\r\nAuthorization: " + oldAuth + "\r\n\r\n")
		newAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:New-2"))
		newHead := []byte("GET /protected HTTP/1.1\r\nHost: shop.example.test\r\nAuthorization: " + newAuth + "\r\n\r\n")

		// Seed accepted status for old Basic credentials.
		seedAdm, err := tr.AdmitWireLogin(WireExchange{TaskID: "42", URL: targetURL, RequestHead: oldHead})
		if err != nil {
			t.Fatalf("seed admit failed: %v", err)
		}
		if _, err := tr.RecordWireExchange(WireExchange{
			TaskID: "42", LoginAdmission: seedAdm, Method: "GET", URL: targetURL, Status: http.StatusOK, RequestHead: oldHead,
		}); err != nil {
			seedAdm.Release()
			t.Fatal(err)
		}
		seedAdm.Release()

		// Two concurrent replays are admitted under the accepted old account.
		adm1, err := tr.AdmitWireLogin(WireExchange{TaskID: "42", URL: targetURL, RequestHead: oldHead})
		if err != nil {
			t.Fatalf("replay 1 admit: %v", err)
		}
		adm2, err := tr.AdmitWireLogin(WireExchange{TaskID: "42", URL: targetURL, RequestHead: oldHead})
		if err != nil {
			adm1.Release()
			t.Fatalf("replay 2 admit: %v", err)
		}

		// Operator rotates alice's password and the cache TTL expires.
		s.store(TaskLogin{Username: "alice", Password: "New-2", Predefined: true})

		// Late 401s for both pre-rotation replays arrive and record under replay owners.
		for i, adm := range []*WireLoginAdmission{adm1, adm2} {
			if _, err := tr.RecordWireExchange(WireExchange{
				TaskID:         "cleanroom-replay-" + strconv.Itoa(i+1),
				LoginAdmission: adm,
				Method:         "GET",
				URL:            targetURL,
				Status:         http.StatusUnauthorized,
				RequestHead:    oldHead,
			}); err != nil {
				adm.Release()
				t.Fatalf("late replay %d record failed: %v", i+1, err)
			}
			adm.Release()
		}

		// Fresh credentials must NOT be blocked or charged with failures.
		freshAdm, err := tr.AdmitWireLogin(WireExchange{TaskID: "42", URL: targetURL, RequestHead: newHead})
		if err != nil {
			t.Fatalf("fresh password was held by stale pre-rotation 401s: %v", err)
		}
		defer freshAdm.Release()
		s.g.mu.Lock()
		acc := s.g.currentAccount(freshAdm.attempt)
		failures := 0
		if acc != nil {
			failures = acc.failures
		}
		s.g.mu.Unlock()
		if failures != 0 {
			t.Fatalf("replacement account failures = %d, want 0", failures)
		}
	})

	t.Run("unaccepted reservations released without charging replacement account", func(t *testing.T) {
		tr, err := Open(t.TempDir(), "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tr.Close() })
		s := guardLogins(tr)

		const targetURL = "https://shop.example.test/protected"
		oldAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:old-guess"))
		oldHead := []byte("GET /protected HTTP/1.1\r\nHost: shop.example.test\r\nAuthorization: " + oldAuth + "\r\n\r\n")
		newAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:New-2"))
		newHead := []byte("GET /protected HTTP/1.1\r\nHost: shop.example.test\r\nAuthorization: " + newAuth + "\r\n\r\n")

		adm1, err := tr.AdmitWireLogin(WireExchange{TaskID: "42", URL: targetURL, RequestHead: oldHead})
		if err != nil {
			t.Fatalf("admit 1: %v", err)
		}
		adm2, err := tr.AdmitWireLogin(WireExchange{TaskID: "42", URL: targetURL, RequestHead: oldHead})
		if err != nil {
			adm1.Release()
			t.Fatalf("admit 2: %v", err)
		}
		oldAcc := adm1.attempt.acc
		if oldAcc == nil {
			t.Fatal("expected admitted account state on admission")
		}
		s.g.mu.Lock()
		pendingBefore := len(oldAcc.pending)
		s.g.mu.Unlock()
		if pendingBefore != 2 {
			t.Fatalf("pending reservations before rotation = %d, want 2", pendingBefore)
		}

		// Operator rotates the password and a fresh login creates the replacement account.
		s.store(TaskLogin{Username: "alice", Password: "New-2", Predefined: true})
		fresh1, err := tr.AdmitWireLogin(WireExchange{TaskID: "42", URL: targetURL, RequestHead: newHead})
		if err != nil {
			t.Fatalf("fresh login after rotation was refused: %v", err)
		}
		newAcc := fresh1.attempt.acc
		if newAcc == nil || newAcc == oldAcc {
			t.Fatalf("expected distinct replacement account generation")
		}
		fresh1.Release()

		// Late 401s for the pre-rotation admissions must ignore the replacement
		// account and still release their reservations on the original account.
		for i, adm := range []*WireLoginAdmission{adm1, adm2} {
			if _, err := tr.RecordWireExchange(WireExchange{
				TaskID:         "cleanroom-replay-" + strconv.Itoa(i+1),
				LoginAdmission: adm,
				Method:         "GET",
				URL:            targetURL,
				Status:         http.StatusUnauthorized,
				RequestHead:    oldHead,
			}); err != nil {
				adm.Release()
				t.Fatalf("late record %d: %v", i+1, err)
			}
			adm.Release()
		}

		s.g.mu.Lock()
		oldPending := len(oldAcc.pending)
		newFailures := newAcc.failures
		s.g.mu.Unlock()
		if oldPending != 0 {
			t.Fatalf("original account still holds %d pending reservations, want 0", oldPending)
		}
		if newFailures != 0 {
			t.Fatalf("replacement account failures = %d, want 0", newFailures)
		}
		// Another attempt with the fresh password must still be admitted.
		fresh2, err := tr.AdmitWireLogin(WireExchange{TaskID: "42", URL: targetURL, RequestHead: newHead})
		if err != nil {
			t.Fatalf("subsequent fresh login was held: %v", err)
		}
		fresh2.Release()
	})
}
