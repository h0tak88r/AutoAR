package api

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/gmail"
	"github.com/h0tak88r/AutoAR/internal/gmail/fakegoogle"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

// signupTest is an AutoAR with a connected Gmail and an engine that asks for sign-ups.
type signupTest struct {
	*gmailTest
	e     *fakeEngine
	token string
}

func newSignupTest(t *testing.T) *signupTest {
	t.Helper()
	x := &signupTest{gmailTest: newGmailTest(t), e: newFakeEngine(t)}
	cfg, err := huntengine.Load()
	if err != nil {
		t.Fatal(err)
	}
	x.token = cfg.EngineToken()
	x.connect()
	return x
}

func (x *signupTest) start(role string, in map[string]any) (int, map[string]any) {
	x.t.Helper()
	body := map[string]any{"platform": "h1", "handle": "acme"}
	for k, v := range in {
		body[k] = v
	}
	return x.do("s1", "POST", "/api/hunt/engine/tasks", body, "X-Role", role)
}

// shown is what a hunt shows AutoAR.
type shown struct{ task, grant string }

// hunt starts one that may sign up.
func (x *signupTest) hunt() shown { x.t.Helper(); return x.huntOn("acme") }

func (x *signupTest) huntOn(handle string) shown { x.t.Helper(); return x.huntOnPlatform("h1", handle) }

func (x *signupTest) huntOnPlatform(platform, handle string) shown {
	x.t.Helper()
	code, out := x.start(roleAdmin, map[string]any{"platform": platform, "handle": handle, "signups": true})
	if code != http.StatusCreated {
		x.t.Fatalf("start: %d %v", code, out)
	}
	grant, _ := x.e.created[len(x.e.created)-1]["signup_grant"].(string)
	if len(grant) < 20 {
		x.t.Fatalf("the hunt was given %q", grant)
	}
	return shown{fmt.Sprint(out["id"]), grant}
}

func (h shown) asks(name, value string) map[string]any {
	return map[string]any{"grant": h.grant, "task": json.Number(h.task), name: value}
}

func (x *signupTest) ask(what string, in map[string]any) (int, map[string]any) {
	x.t.Helper()
	return x.do(x.token, "POST", huntengine.SignupsPath+"/"+what, in)
}

func (x *signupTest) address(h shown, host string) string {
	x.t.Helper()
	code, out := x.ask("address", h.asks("host", host))
	if code != http.StatusCreated {
		x.t.Fatalf("address for %s: %d %v", host, code, out)
	}
	return out["address"].(string)
}

// Sign-ups are off unless the admin allows them for this one hunt.
func TestHuntMaySignUp(t *testing.T) {
	x := newSignupTest(t)
	hunt := x.hunt()
	id, grant := hunt.task, hunt.grant
	text := fmt.Sprint(huntSent(x.e.created[0], "constraints"))
	for _, want := range []string{"allow", "the target's own form, at most 5 accounts", "signup_mail", "save_task_credential", "CAPTCHA", "really send it", "is no block", "ask_operator", "Bulk sign-ups"} {
		if !strings.Contains(text, want) {
			t.Errorf("the hunt is not told about %q", want)
		}
	}
	if s, ok, err := db.GetHuntSignups(grant, 99); err != nil || ok {
		t.Errorf("another hunt has the permission: %+v %v", s, err)
	}
	number, _ := strconv.ParseInt(id, 10, 64)
	if s, ok, err := db.GetHuntSignups(grant, number); err != nil || !ok || s.TaskID != number || s.Handle != "acme" {
		t.Errorf("permission: %+v %v %v", s, ok, err)
	}
	if log := x.audited("hunt.signups."); !slices.Equal(log, []string{"ann-admin | hunt.signups.allow | hunt " + id + " | at most 5 accounts"}) {
		t.Errorf("audited: %v", log)
	}
	if strings.Contains(x.seen.String(), grant) {
		t.Error("an answer to a browser holds what the hunt shows AutoAR")
	}

	for _, role := range []string{roleAdmin, roleMember} {
		if code, out := x.start(role, nil); code != http.StatusCreated {
			t.Fatalf("a hunt without sign-ups: %d %v", code, out)
		}
		task := x.e.created[len(x.e.created)-1]
		if _, given := task["signup_grant"]; given || strings.Contains(fmt.Sprint(huntSent(task, "constraints")), "signup_mail") {
			t.Errorf("sign-ups without a person's word (%s)", role)
		}
	}
	made := len(x.e.created)
	refused := func(what, role string, status int, says string) {
		t.Helper()
		if code, out := x.start(role, map[string]any{"signups": true}); code != status || !strings.Contains(fmt.Sprint(out["error"]), says) || len(x.e.created) != made {
			t.Errorf("%s: %d %v", what, code, out)
		}
	}
	offered := func(want bool, missing ...string) {
		t.Helper()
		if _, out := x.do("s1", "GET", "/api/hunt/engine/signups", nil); out["available"] != want || fmt.Sprint(out["missing"]) != fmt.Sprint(missing) {
			t.Errorf("offered: %v, want %v without %v", out, want, missing)
		}
	}
	offered(true)
	if code, out := x.start(roleMember, map[string]any{"signups": true}); code != http.StatusCreated {
		t.Errorf("a member: %d %v", code, out)
	}
	made++

	// A hunt that was not created leaves no permission.
	for says, status := range map[string]int{"The AutoAi run was not started: no": http.StatusBadRequest, "no task number": http.StatusOK} {
		var sent struct {
			Grant string `json:"signup_grant"`
		}
		x.e.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.URL.Path != "/api/tasks" {
				x.e.ServeHTTP(w, r)
				return
			}
			_ = json.NewDecoder(r.Body).Decode(&sent)
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"error":"no"}`))
		})
		refused(says, roleAdmin, map[int]int{http.StatusBadRequest: http.StatusBadRequest, http.StatusOK: http.StatusBadGateway}[status], says)
		if _, ok, err := db.GetHuntSignups(sent.Grant, 99); ok || err != nil || len(sent.Grant) < 20 {
			t.Errorf("%s: the permission %q is still there (%v)", says, sent.Grant, err)
		}
	}
	x.e.srv.Config.Handler = x.e
	if x.hunt().grant == grant {
		t.Error("two hunts share a permission")
	}
	made++

	t.Setenv(allowSensitiveEnv, "")
	offered(false, "server")
	refused("the switch is off", roleAdmin, http.StatusConflict, allowSensitiveEnv+"=1")
	t.Setenv(allowSensitiveEnv, "1")
	x.g.End()
	x.forget()
	refused("Google ended it", roleAdmin, http.StatusConflict, "Google ended the connection")
	offered(false, "mailbox")
	x.disconnect(x.g.Address)
	refused("nothing is connected", roleAdmin, http.StatusConflict, "No Gmail is connected")
	offered(false, "mailbox")
}

func TestHuntSignupAddresses(t *testing.T) {
	x := newSignupTest(t)
	hunt, other := x.hunt(), x.hunt()
	id := hunt.task
	for _, session := range []string{"s1", "", huntTestSecret} {
		if code, _ := x.do(session, "POST", huntengine.SignupsPath+"/address", hunt.asks("host", "app.acme.example")); code != http.StatusUnauthorized {
			t.Errorf("without the engine's token: %d", code)
		}
	}
	refused := func(what string, status int, in map[string]any, says string) {
		t.Helper()
		if code, out := x.ask("address", in); code != status || !strings.Contains(fmt.Sprint(out["error"]), says) || out["address"] != nil {
			t.Errorf("%s: %d %v", what, code, out)
		}
	}
	for what, h := range map[string]shown{"no permission": {id, ""}, "a made-up one": {id, "x"}, "the one of another hunt": {other.task, hunt.grant}, "no number": {"0", hunt.grant}} {
		refused(what, http.StatusForbidden, h.asks("host", "app.acme.example"), "may not sign up")
	}
	for _, host := range []string{"evil.example", "careers.acme.example", "https://careers.acme.example/signup", "accounts.google.com", "app.acme.example.evil.example"} {
		refused(host, http.StatusForbidden, hunt.asks("host", host), "not in the scope")
	}
	for _, host := range []string{"", "*.acme.example", "api-*.acme.example"} {
		refused("host "+host, http.StatusBadRequest, hunt.asks("host", host), "Name the one host")
	}

	seen := map[string]bool{}
	for i, host := range []string{"app.acme.example", "https://app.acme.example/signup?x=1", "shop.example", "APP.acme.example", "app.acme.example"} {
		code, out := x.ask("address", hunt.asks("host", host))
		address := fmt.Sprint(out["address"])
		if code != http.StatusCreated || !gmail.IsAlias(address, x.g.Address) || seen[address] || out["left"] != float64(4-i) {
			t.Fatalf("address %d: %d %v", i+1, code, out)
		}
		seen[address] = true
	}
	refused("a sixth", http.StatusConflict, hunt.asks("host", "app.acme.example"), "has had its 5 addresses")
	x.address(other, "app.acme.example") // counted for each hunt

	t.Setenv(allowSensitiveEnv, "")
	refused("the switch is off", http.StatusForbidden, other.asks("host", "app.acme.example"), "turned off")
	t.Setenv(allowSensitiveEnv, "1")

	log := x.audited("hunt.signups.")
	for _, want := range []string{"hunt.signups.refused | hunt " + id + " | evil.example is not in the scope of this hunt.",
		"hunt.signups.refused | hunt " + id + " | This hunt has had its 5 addresses."} {
		if !slices.Contains(log, "autoar-hunt | "+want) {
			t.Errorf("the log lacks %q:\n%s", want, strings.Join(log, "\n"))
		}
	}
	for address := range seen {
		if !slices.ContainsFunc(log, func(l string) bool {
			return strings.HasPrefix(l, "autoar-hunt | hunt.signups.address | hunt "+id+" | "+address+" for ")
		}) {
			t.Errorf("the log lacks the address %s", address)
		}
	}

	if err := db.SetSetting(programWatchPauseKeyV2, `{"programs":{"h1|acme":{"s":"paused"}}}`); err != nil {
		t.Fatal(err)
	}
	programPauseStatesInvalidate()
	refused("a paused program", http.StatusForbidden, other.asks("host", "app.acme.example"), "right now")
}

// signupsPath is where the admin sees how many addresses a hunt has had, and allows more.
func (h shown) signupsPath() string { return "/api/hunt/engine/signups/" + h.task }

// The admin lets one hunt have 5 more, as often as it needs up to 20 in all. No member does,
// and no agent of a hunt.
func TestHuntGetsMoreSignups(t *testing.T) {
	x := newSignupTest(t)
	hunt, other := x.hunt(), x.hunt()
	is := func(what string, code int, out map[string]any, used, limit int) {
		t.Helper()
		if want := (map[string]any{"used": float64(used), "limit": float64(limit), "max": 20.0}); code != http.StatusOK || !maps.Equal(out, want) {
			t.Errorf("%s: %d %v, want %v", what, code, out, want)
		}
	}
	has := func(h shown, used, limit int) {
		t.Helper()
		code, out := x.do("s1", "GET", h.signupsPath(), nil)
		is("hunt "+h.task, code, out, used, limit)
	}
	usedUp := func(limit int) string {
		t.Helper()
		code, out := x.ask("address", hunt.asks("host", "app.acme.example"))
		says := fmt.Sprint(out["error"])
		if code != http.StatusConflict || !strings.HasPrefix(says, fmt.Sprintf("This hunt has had its %d addresses. Use the accounts it already has first, list_task_credentials", limit)) {
			t.Errorf("one more than %d: %d %v", limit, code, out)
		}
		return says
	}
	has(hunt, 0, 5)
	for range 5 {
		x.address(hunt, "app.acme.example")
	}
	has(hunt, 5, 5)
	if says := usedUp(5); !strings.Contains(says, "ask_operator") || !strings.Contains(says, "the operator can allow 5 more") {
		t.Errorf("the hunt is not told how it goes on: %s", says)
	}

	// An agent of a hunt has at most the token of the engine.
	t.Setenv("AUTOAR_JWT_SECRET", "unit-test-secret-key-please-ignore")
	t.Setenv("AUTOAR_API_AUTH_DISABLED", "")
	t.Setenv("DASHBOARD_USER", "ann")
	t.Setenv("DASHBOARD_PASSWORD", "fixture-"+strings.Repeat("p", 6))
	resetAuthStateForTest()
	t.Cleanup(resetAuthStateForTest)
	pages := gin.New()
	registerHuntEngineRoutes(pages, supabaseJWTAuth())
	for _, tok := range []string{x.token, huntTestSecret, hunt.grant, ""} {
		for method, path := range map[string]string{"GET": hunt.signupsPath(), "POST": hunt.signupsPath() + "/more"} {
			r := httptest.NewRequest(method, path, nil)
			if tok != "" {
				r.Header.Set("Authorization", "Bearer "+tok)
			}
			w := httptest.NewRecorder()
			if pages.ServeHTTP(w, r); w.Code != http.StatusUnauthorized {
				t.Errorf("%s with what a hunt could hold: %d %s", method, w.Code, w.Body)
			}
		}
	}
	has(hunt, 5, 5)

	code, out := x.do("s1", "POST", hunt.signupsPath()+"/more", nil, "X-Role", roleMember)
	is("5 more, by a member", code, out, 5, 10)
	if code, out := x.ask("address", hunt.asks("host", "app.acme.example")); code != http.StatusCreated || out["left"] != 4.0 {
		t.Errorf("the sixth: %d %v", code, out)
	}
	if code, out := x.ask("given", hunt.asks("", "")); code != http.StatusOK || len(out["addresses"].([]any)) != 6 {
		t.Errorf("what the engine learns: %d %v", code, out)
	}
	// Two clicks at once are two times 5.
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			w := httptest.NewRecorder()
			if x.r.ServeHTTP(w, httptest.NewRequest("POST", hunt.signupsPath()+"/more", nil)); w.Code != http.StatusOK {
				t.Errorf("one of two at once: %d %s", w.Code, w.Body)
			}
		})
	}
	wg.Wait()
	if code, out := x.do("s1", "POST", hunt.signupsPath()+"/more", nil); code != http.StatusConflict || !strings.Contains(fmt.Sprint(out["error"]), "20 accounts") {
		t.Errorf("more than 20: %d %v", code, out)
	}
	has(hunt, 6, 20)
	has(other, 0, 5)
	for range 14 {
		x.address(hunt, "app.acme.example")
	}
	if says := usedUp(20); strings.Contains(says, "ask_operator") {
		t.Errorf("the hunt is told to ask for what it cannot get: %s", says)
	}
	log := x.audited("hunt.signups.more")
	slices.Sort(log)
	line := " | hunt.signups.more | hunt " + hunt.task + " | at most "
	if !slices.Equal(log, []string{"ann-admin" + line + "15 accounts", "ann-admin" + line + "20 accounts", "ann-member" + line + "10 accounts"}) {
		t.Errorf("audited: %q", log)
	}

	// Only a hunt that may sign up has any, and with a new database of the engine the same
	// number is another hunt.
	if code, out := x.start(roleAdmin, nil); code != http.StatusCreated {
		t.Fatalf("a hunt without sign-ups: %d %v", code, out)
	}
	without := fmt.Sprint(x.e.tasks[len(x.e.tasks)-1]["id"])
	for _, task := range x.e.tasks {
		if task["id"] == other.task {
			task["created_unix"] = time.Now().Add(time.Hour).Unix()
		}
	}
	for _, task := range []string{without, other.task, "0", "-1", "x", "999999"} {
		for method, path := range map[string]string{"GET": "", "POST": "/more"} {
			if code, out := x.do("s1", method, "/api/hunt/engine/signups/"+task+path, nil); code != http.StatusNotFound || out["error"] == nil {
				t.Errorf("%s of hunt %s: %d %v", method, task, code, out)
			}
		}
	}
}

// The same over MCP.
func TestHuntGetsMoreSignupsOverMCP(t *testing.T) {
	x := newSignupTest(t)
	hunt := x.hunt()
	r, admin := mcpTestEngine(t)
	_, member := mcpMemberIssue(t, "team")
	call := huntMCPCaller(t, r)
	args := func(action string) map[string]any { return map[string]any{"action": action, "id": hunt.task} }
	has := func(limit int) {
		t.Helper()
		if text, isErr := call(admin, "hunt_runs", args("signups_left")); isErr || !strings.Contains(text, `"used": 0`) || !strings.Contains(text, fmt.Sprintf(`"limit": %d`, limit)) || !strings.Contains(text, `"max": 20`) {
			t.Errorf("signups_left, want %d: %s", limit, text)
		}
	}
	has(5)
	if text, isErr := call(member, "hunt_runs", args("signups_left")); isErr || !strings.Contains(text, `"limit": 5`) {
		t.Errorf("signups_left by a member: %s", text)
	}
	if got := mcpErrText(mcpCallToolRole(mcpRoleAdmin, "hunt_runs", args("signups_more"))); !strings.Contains(got, "only reads AutoAi runs") {
		t.Errorf("the assistant inside AutoAR: %q", got)
	}
	for _, tok := range []string{x.token, huntTestSecret, hunt.grant} {
		if code, _ := mcpCall(t, r, tok, "tools/call", map[string]any{"name": "hunt_runs", "arguments": args("signups_more")}, 1); code != http.StatusUnauthorized {
			t.Errorf("/mcp answers %d to what a hunt could hold", code)
		}
	}
	has(5)
	for i, tok := range []string{member, admin, admin} {
		limit := 10 + 5*i
		if text, isErr := call(tok, "hunt_runs", args("signups_more")); isErr || !strings.Contains(text, fmt.Sprintf(`"limit": %d`, limit)) {
			t.Errorf("signups_more, want %d: %s", limit, text)
		}
	}
	if text, isErr := call(admin, "hunt_runs", args("signups_more")); !isErr || !strings.Contains(text, "A run cannot get more") {
		t.Errorf("more than 20: %s", text)
	}
	has(20)
	if text, isErr := call(admin, "hunt_runs", map[string]any{"action": "signups_more", "id": "999999"}); !isErr || !strings.Contains(text, "may not sign up") {
		t.Errorf("a hunt without sign-ups: %s", text)
	}
	if log := x.audited("hunt.signups.more"); len(log) != 3 || !strings.HasPrefix(log[0], "mcp-member:team | hunt.signups.more | hunt "+hunt.task+" | at most 10 accounts") {
		t.Errorf("audited: %q", log)
	}
}

// A program also lists pages on a site of many, apps and networks. None of them is a host the
// hunt reaches, so there is no address for one, and none is used up.
func TestHuntSignsUpWhereItCanGo(t *testing.T) {
	x := newSignupTest(t)
	if res, err := importPrograms([]importProgramInput{{Name: "Gamma", Handle: "gamma", Platform: "HackerOne", Scope: []importScopeInput{
		{Asset: "app.gamma.example", Type: "URL"}, {Asset: "https://shop.gamma.example/store", Type: "URL"}, {Asset: "192.0.2.0/24", Type: "CIDR"},
		{Asset: "https://github.com/acme/repo", Type: "SOURCE_CODE"}, {Asset: "https://github.com/acme/web", Type: "URL"},
		{Asset: "com.acme.app", Type: "GOOGLE_PLAY_APP_ID"}, {Asset: "https://apps.apple.com/us/app/acme/id2", Type: "APPLE_STORE_APP_ID"},
	}}}, "test"); err != nil || res[0].Error != "" {
		t.Fatal(res, err)
	}
	hunt := x.huntOn("gamma")
	for host, want := range map[string]string{
		"https://github.com/acme/repo": "github.com is not in the scope", "https://github.com/acme/web": "github.com is not in the scope", "github.com": "github.com is not in the scope",
		"com.acme.app": "com.acme.app is not in the scope", "https://apps.apple.com/us/app/acme/id2": "apps.apple.com is not in the scope",
		"192.0.2.0/24": "Name the one host", "192.0.2.1-192.0.2.9": "Name the one host",
	} {
		status := http.StatusForbidden
		if strings.HasPrefix(want, "Name") {
			status = http.StatusBadRequest
		}
		if code, out := x.ask("address", hunt.asks("host", host)); code != status || !strings.Contains(fmt.Sprint(out["error"]), want) {
			t.Errorf("%s: %d %v", host, code, out)
		}
	}
	for i, host := range []string{"app.gamma.example", "https://shop.gamma.example/store/new", "shop.gamma.example", "https://192.0.2.7/signup", "192.0.2.8"} {
		if code, out := x.ask("address", hunt.asks("host", host)); code != http.StatusCreated || out["left"] != float64(4-i) {
			t.Errorf("%s: %d %v", host, code, out)
		}
	}
}

// Whatever a hunt asks, it reads the mails to its own addresses and nothing else.
func TestHuntSignupMails(t *testing.T) {
	x := newSignupTest(t)
	hunt, other := x.hunt(), x.hunt()
	id := hunt.task
	mine, theirs := x.address(hunt, "app.acme.example"), x.address(other, "app.acme.example")
	now := time.Now()
	x.g.Mails = []fakegoogle.Mail{
		{To: x.g.Address, From: "bank@example.com", Subject: "Private", Text: "the balance", At: now},
		{To: theirs, From: "a@app.acme.example", Subject: "Theirs", Text: "code 222222", At: now},
		{To: mine, From: "Acme <no-reply@app.acme.example>", Subject: "Confirm", At: now,
			Text: "Your code is 111111\nhttps://app.acme.example/c?t=1&u=2\nhttps://u1234.ct.mailer.example/ls/click?upn=1\nhttps://careers.acme.example/c\nhttps://github.com/acme"},
		{To: mine, From: "old@example.com", Subject: "Before", Text: "older than the address", At: now.Add(-time.Hour)},
	}
	read := func(h shown, address string) (int, map[string]any) {
		t.Helper()
		return x.ask("mails", h.asks("address", address))
	}
	code, out := read(hunt, mine)
	mails, _ := out["mails"].([]any)
	if code != http.StatusOK || len(mails) != 1 {
		t.Fatalf("mails: %d %v", code, out)
	}
	m := mails[0].(map[string]any)
	if m["subject"] != "Confirm" || m["from"] != "Acme <no-reply@app.acme.example>" || !strings.Contains(fmt.Sprint(m["text"]), "111111") || !strings.Contains(fmt.Sprint(m["links"]), "https://app.acme.example/c?t=1&u=2") {
		t.Errorf("mail: %v", m)
	}
	// A mail can send a link over a host the hunt does not reach, to count who opens it.
	const links = `"links":[{"url":"https://app.acme.example/c?t=1&u=2"},{"url":"https://u1234.ct.mailer.example/ls/click?upn=1","out_of_scope":true},` +
		`{"url":"https://careers.acme.example/c","out_of_scope":true},{"url":"https://github.com/acme","out_of_scope":true}]`
	if !strings.Contains(x.seen.String(), links) {
		t.Errorf("an agent gets other links than those of the mail, or is not told which it cannot open: %v", m["links"])
	}
	for _, hidden := range []string{"Private", "balance", "222222", "Before"} {
		if strings.Contains(fmt.Sprint(out), hidden) {
			t.Errorf("the hunt reads %q", hidden)
		}
	}

	reads := len(x.g.Reads())
	for _, address := range []string{x.g.Address, theirs, "", strings.Replace(mine, "+", "+x", 1), mine + " OR from:bank", "*"} {
		if code, out := read(hunt, address); code != http.StatusNotFound || out["mails"] != nil {
			t.Errorf("mails to %q: %d %v", address, code, out)
		}
	}
	if code, out := read(shown{id, ""}, mine); code != http.StatusForbidden {
		t.Errorf("without a permission: %d %v", code, out)
	}
	if len(x.g.Reads()) != reads {
		t.Errorf("Google was asked: %v", x.g.Reads()[reads:])
	}

	x.g.Expire() // the owner took the access token back, the connection still works
	if code, out := read(hunt, mine); code != http.StatusOK {
		t.Errorf("with an access token Google no longer takes: %d %v", code, out)
	}
	x.g.Down = true
	if code, out := read(hunt, mine); code != http.StatusConflict || !strings.Contains(fmt.Sprint(out["error"]), "HTTP 503") {
		t.Errorf("Google is down: %d %v", code, out)
	}
	x.g.Down = false

	log := x.audited("hunt.signups.")
	for _, want := range []string{"mails | hunt " + id + " | " + mine + ": 1", "refused | hunt " + id + " | asked for the mails to " + x.g.Address,
		"refused | hunt " + id + " | asked for the mails to " + theirs} {
		if !slices.Contains(log, "autoar-hunt | hunt.signups."+want) {
			t.Errorf("the log lacks %q:\n%s", want, strings.Join(log, "\n"))
		}
	}

	// The addresses of a mailbox go with its connection.
	x.disconnect(x.g.Address)
	if code, out := read(hunt, mine); code != http.StatusConflict || !strings.Contains(fmt.Sprint(out["error"]), "No Gmail is connected") {
		t.Errorf("disconnected: %d %v", code, out)
	}
	x.connectAs("another@example.com")
	if code, out := read(hunt, mine); code != http.StatusConflict || !strings.Contains(fmt.Sprint(out["error"]), "no longer connected") {
		t.Errorf("another mailbox: %d %v", code, out)
	}
	for _, hidden := range []string{x.g.App.Secret, "refresh-", "access-"} {
		if strings.Contains(x.seen.String(), hidden) {
			t.Errorf("an answer holds %q", hidden)
		}
	}
}

// On a platform that gives researchers an address of its own a hunt signs up with that. The
// platform forwards its mails to one of the mailboxes, and AutoAR does not know to which.
func TestHuntSignsUpWithTheResearcherAddress(t *testing.T) {
	x := newSignupTest(t)
	x.connectAs("second@example.com")
	const saved = "hunter-7@wearehackerone.com, hunter-7@bugcrowdninja.com, hunter-8@intigriti.me"
	save := func(text string) (int, map[string]any) {
		return x.do("s1", "POST", "/api/settings/gmail/aliases", map[string]string{"aliases": text})
	}
	for _, bad := range []string{"tester@example.com", "a+b@wearehackerone.com", "wearehackerone.com", "@intigriti.me", "a b@intigriti.me", "a}@intigriti.me", "a@x.intigriti.me"} {
		if code, out := save(bad); code != http.StatusBadRequest || out["error"] == nil {
			t.Errorf("%q: %d %v", bad, code, out)
		}
	}
	if code, out := save(" Hunter-7@WeAreHackerOne.com\nhunter-7@bugcrowdninja.com;hunter-8@intigriti.me "); code != http.StatusOK || fmt.Sprint(out["aliases"]) != "["+strings.ReplaceAll(saved, ",", "")+"]" || !strings.Contains(gmailsOf(out), "second@example.com works") {
		t.Fatalf("save: %d %v", code, out)
	}
	if v, _ := db.GetSetting(huntAliasesKey); v != saved {
		t.Errorf("saved %q", v)
	}
	if code, out := x.do("s1", "GET", "/api/hunt/engine/signups?platform=h1", nil); code != http.StatusOK || out["address"] != "hunter-7@wearehackerone.com" || fmt.Sprint(out["mailboxes"]) != "[tester@example.com second@example.com]" {
		t.Errorf("the form is told %d %v", code, out)
	}
	if _, out := x.do("s1", "GET", "/api/hunt/engine/signups?platform=ywh", nil); out["available"] != true || out["address"] != "" {
		t.Errorf("the form is told %v", out)
	}

	// A program added by hand that has its link on the platform takes the address of there.
	if res, err := importPrograms([]importProgramInput{{Name: "Linked", Handle: "linked", Platform: "Self-hosted", URL: "https://hackerone.com/linked",
		Scope: []importScopeInput{{Asset: "app.linked.example", Type: "URL"}}}}, "test"); err != nil || res[0].Error != "" {
		t.Fatal(res, err)
	}
	if _, out := x.do("s1", "GET", "/api/hunt/engine/signups?platform=manual&handle=linked", nil); out["address"] != "hunter-7@wearehackerone.com" {
		t.Errorf("the form is told %v", out)
	}
	linked := x.huntOnPlatform("manual", "linked")
	if said := fmt.Sprint(x.e.created[len(x.e.created)-1]["constraints"]); !strings.Contains(said, "made of hunter-7@wearehackerone.com") {
		t.Errorf("the agents are told %s", said)
	}
	if got := x.address(linked, "app.linked.example"); !gmail.IsAlias(got, "hunter-7@wearehackerone.com") {
		t.Errorf("the hunt signs up with %s", got)
	}

	hunt := x.hunt() // on h1
	if said := fmt.Sprint(x.e.created[len(x.e.created)-1]["constraints"]); !strings.Contains(said, "made of hunter-7@wearehackerone.com, the operator's researcher address") {
		t.Errorf("the agents are told %s", said)
	}
	mine := x.address(hunt, "app.acme.example")
	if !gmail.IsAlias(mine, "hunter-7@wearehackerone.com") {
		t.Fatalf("the hunt signs up with %s", mine)
	}
	now := time.Now()
	x.g.Mails = []fakegoogle.Mail{
		{Box: "second@example.com", To: mine, From: "mail-forwarder@wearehackerone.com", Subject: "Confirm", Text: "code 111111", At: now},
		{Box: "second@example.com", To: "hunter-7@wearehackerone.com", Subject: "A report", Text: "private", At: now},
		{Box: "tester@example.com", To: "tester@example.com", Subject: "Bank", Text: "private", At: now},
	}
	read := func(want string) {
		t.Helper()
		if code, out := x.ask("mails", hunt.asks("address", mine)); code != http.StatusOK || strings.Contains(fmt.Sprint(out), "private") || !strings.Contains(fmt.Sprint(out["mails"]), want) {
			t.Errorf("mails: %d %v", code, out)
		}
	}
	read("111111")
	// The addresses a hunt has go on when the saved ones change, and one mailbox is enough.
	if code, _ := save(""); code != http.StatusOK {
		t.Fatal(code)
	}
	read("111111")
	if next := x.address(hunt, "app.acme.example"); !strings.HasSuffix(next, "@example.com") {
		t.Errorf("without one the hunt signs up with %s", next)
	}
	x.disconnect("tester@example.com")
	read("111111")
	x.g.End("second@example.com")
	x.forget()
	if code, out := x.ask("mails", hunt.asks("address", mine)); code != http.StatusConflict || !strings.Contains(fmt.Sprint(out["error"]), "Google ended") {
		t.Errorf("no mailbox works: %d %v", code, out)
	}
	if code, _ := x.do("s1", "POST", "/api/settings/gmail/aliases", map[string]string{"aliases": saved}, "X-Role", roleMember); code != http.StatusOK {
		t.Errorf("a member saves them: %d", code)
	}

	// Over MCP they are checked the same way.
	if got := fmt.Sprint(mcpSettingTool(mcpRoleAdmin, "set_setting", huntAliasesKey, "a@example.com")); !strings.Contains(got, "is not such an address") {
		t.Errorf("over MCP: %s", got)
	}
	if got := fmt.Sprint(mcpSettingTool(mcpRoleAdmin, "set_setting", huntAliasesKey, "Hunter-7@bugcrowdninja.com"), mcpSettingTool(mcpRoleAdmin, "get_setting", huntAliasesKey, "")); !strings.Contains(got, "hunter-7@bugcrowdninja.com") || huntAliasFor("bc", "") != "hunter-7@bugcrowdninja.com" || huntAliasFor("h1", "hunter-7@wearehackerone.com") != "" {
		t.Errorf("over MCP: %s", got)
	}
}

// A team has several addresses at one platform: a hunt uses the first, or the one chosen for it.
func TestHuntSignsUpWithTheChosenAddress(t *testing.T) {
	x := newSignupTest(t)
	const first, second, crowd = "hunter-7@wearehackerone.com", "hunter-8@wearehackerone.com", "crowd-7@bugcrowdninja.com"
	save := func(aliases string) {
		t.Helper()
		if code, out := x.do("s1", "POST", "/api/settings/gmail/aliases", map[string]string{"aliases": aliases}); code != http.StatusOK {
			t.Fatalf("save: %d %v", code, out)
		}
	}
	save(first + ", " + second + ", " + crowd + ", " + first)
	if v, _ := db.GetSetting(huntAliasesKey); v != first+", "+second+", "+crowd {
		t.Errorf("saved %q", v)
	}
	if code, out := x.do("s1", "GET", "/api/hunt/engine/signups?platform=h1", nil); code != http.StatusOK || out["address"] != first || fmt.Sprint(out["addresses"]) != "["+first+" "+second+"]" {
		t.Errorf("the form is told %d %v", code, out)
	}
	if got := x.address(x.hunt(), "app.acme.example"); !gmail.IsAlias(got, first) {
		t.Errorf("without a choice the hunt signs up with %s", got)
	}

	start := func(address string) (int, map[string]any) {
		return x.start(roleMember, map[string]any{"signups": true, "signup_address": address})
	}
	code, out := start(" Hunter-8@WeAreHackerOne.com ")
	if code != http.StatusCreated {
		t.Fatalf("start: %d %v", code, out)
	}
	sent := x.e.created[len(x.e.created)-1]
	if said := fmt.Sprint(sent["constraints"]); !strings.Contains(said, "made of "+second) || strings.Contains(said, first) {
		t.Errorf("the agents are told %s", said)
	}
	hunt := shown{fmt.Sprint(out["id"]), fmt.Sprint(sent["signup_grant"])}
	if got := x.address(hunt, "app.acme.example"); !gmail.IsAlias(got, second) {
		t.Errorf("the hunt signs up with %s", got)
	}
	save(first) // the chosen one is taken off the list
	if got := x.address(hunt, "app.acme.example"); !gmail.IsAlias(got, first) {
		t.Errorf("the hunt goes on with %s", got)
	}
	for _, not := range []string{second, crowd, "hunter-9@wearehackerone.com"} {
		if code, out := start(not); code != http.StatusConflict || !strings.Contains(fmt.Sprint(out["error"]), "is not one of your researcher addresses") {
			t.Errorf("%s: %d %v", not, code, out)
		}
	}
}

// With several mailboxes the addresses of a hunt spread over them, and each is read where
// its mails arrive.
func TestHuntSignupsWithSeveralMailboxes(t *testing.T) {
	x := newSignupTest(t)
	x.connectAs("second@example.com")
	hunt, other := x.hunt(), x.hunt()
	of := func(address string) string {
		name, _, _ := strings.Cut(address, "+")
		return name
	}
	var mine []string
	take := func(h shown) string {
		t.Helper()
		mine = append(mine, x.address(h, "app.acme.example"))
		return of(mine[len(mine)-1])
	}
	if got := []string{take(hunt), take(other), take(hunt), take(hunt)}; !slices.Equal(got, []string{"tester", "tester", "second", "tester"}) {
		t.Errorf("addresses of the mailboxes %q", got)
	}

	now := time.Now()
	first, second := mine[0], mine[2]
	x.g.Mails = []fakegoogle.Mail{
		{Box: "tester@example.com", To: first, Subject: "In the first", Text: "code 111111", At: now},
		{Box: "second@example.com", To: first, Subject: "Forwarded", Text: "code 999999", At: now},
		{Box: "second@example.com", To: second, Subject: "In the second", Text: "code 222222", At: now},
		{Box: "tester@example.com", To: second, Subject: "Forwarded", Text: "code 999999", At: now},
	}
	for address, code := range map[string]string{first: "111111", second: "222222"} {
		status, out := x.ask("mails", hunt.asks("address", address))
		if mails, _ := out["mails"].([]any); status != http.StatusOK || len(mails) != 1 || !strings.Contains(fmt.Sprint(mails), code) {
			t.Errorf("mails to %s: %d %v", address, status, out)
		}
	}

	// Google ends the second, which has the fewest: the first takes over, and is read as before.
	x.g.End("second@example.com")
	x.forget()
	if got := take(hunt); got != "tester" {
		t.Errorf("an address of the mailbox %q, which does not work", got)
	}
	if status, out := x.ask("mails", hunt.asks("address", second)); status != http.StatusConflict || !strings.Contains(fmt.Sprint(out["error"]), "Google ended the connection") {
		t.Errorf("mails of the mailbox that ended: %d %v", status, out)
	}
	if status, out := x.ask("mails", hunt.asks("address", first)); status != http.StatusOK {
		t.Errorf("mails of the other one: %d %v", status, out)
	}
	x.hunt() // one that works is enough

	x.connectAs("second@example.com")
	if got := take(hunt); got != "second" {
		t.Errorf("the last address is of the mailbox %q", got)
	}
	if status, out := x.ask("address", hunt.asks("host", "app.acme.example")); status != http.StatusConflict || !strings.Contains(fmt.Sprint(out["error"]), "has had its 5 addresses") {
		t.Errorf("a sixth address, with two mailboxes: %d %v", status, out)
	}
	x.disconnect("tester@example.com")
	if status, out := x.ask("mails", hunt.asks("address", first)); status != http.StatusConflict || !strings.Contains(fmt.Sprint(out["error"]), "no longer connected") {
		t.Errorf("mails of a mailbox that was disconnected: %d %v", status, out)
	}
}
