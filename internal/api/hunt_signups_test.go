package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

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

func (x *signupTest) huntOn(handle string) shown {
	x.t.Helper()
	code, out := x.start(roleAdmin, map[string]any{"handle": handle, "signups": true})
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
	for _, want := range []string{"allow", "the target's own form, at most 5 accounts", "signup_mail", "save_task_credential", "CAPTCHA", "ask_operator", "Bulk sign-ups"} {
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
			t.Errorf("sign-ups without the admin's word (%s)", role)
		}
	}
	made := len(x.e.created)
	refused := func(what, role string, status int, says string) {
		t.Helper()
		if code, out := x.start(role, map[string]any{"signups": true}); code != status || !strings.Contains(fmt.Sprint(out["error"]), says) || len(x.e.created) != made {
			t.Errorf("%s: %d %v", what, code, out)
		}
	}
	offered := func(want bool) {
		t.Helper()
		if _, out := x.do("s1", "GET", "/api/hunt/engine/signups", nil); out["available"] != want {
			t.Errorf("offered: %v, want %v", out, want)
		}
	}
	offered(true)
	refused("a member", roleMember, http.StatusForbidden, "Only the admin")

	// A hunt that was not created leaves no permission.
	for says, status := range map[string]int{"The hunt was not started: no": http.StatusBadRequest, "no task number": http.StatusOK} {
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
	offered(false)
	refused("the switch is off", roleAdmin, http.StatusConflict, allowSensitiveEnv+"=1")
	t.Setenv(allowSensitiveEnv, "1")
	x.g.End()
	gmailNow.token = gmail.Token{}
	refused("Google ended it", roleAdmin, http.StatusConflict, "Google ended the connection")
	offered(false)
	x.do("s1", "DELETE", "/api/settings/gmail", nil)
	refused("nothing is connected", roleAdmin, http.StatusConflict, "No Gmail is connected")
	offered(false)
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
	x.do("s1", "DELETE", "/api/settings/gmail", nil)
	if code, out := read(hunt, mine); code != http.StatusConflict || !strings.Contains(fmt.Sprint(out["error"]), "No Gmail is connected") {
		t.Errorf("disconnected: %d %v", code, out)
	}
	x.g.Address = "another@example.com"
	x.connect()
	if code, out := read(hunt, mine); code != http.StatusConflict || !strings.Contains(fmt.Sprint(out["error"]), "no longer connected") {
		t.Errorf("another mailbox: %d %v", code, out)
	}
	for _, hidden := range []string{x.g.App.Secret, "refresh-", "access-"} {
		if strings.Contains(x.seen.String(), hidden) {
			t.Errorf("an answer holds %q", hidden)
		}
	}
}

// With an app password a hunt gets the same, and as little.
func TestHuntSignupMailsOverIMAP(t *testing.T) {
	x := newSignupTest(t)
	m := fakegoogle.NewIMAP(t)
	if code, out := x.password(m); code != http.StatusOK {
		t.Fatalf("connect: %d %v", code, out)
	}
	if _, out := x.do("s1", "GET", "/api/hunt/engine/signups", nil); out["available"] != true {
		t.Errorf("not offered: %v", out)
	}
	hunt, other := x.hunt(), x.hunt()
	mine, theirs := x.address(hunt, "app.acme.example"), x.address(other, "app.acme.example")
	now := time.Now()
	m.Add(`\All`, fakegoogle.RawMail{Raw: fakegoogle.Raw(m.Address, "Private", "the balance "+mine), At: now},
		fakegoogle.RawMail{Raw: fakegoogle.Raw(theirs, "Theirs", "code 222222"), At: now},
		fakegoogle.RawMail{Raw: fakegoogle.Raw(mine, "Before", "older than the address"), At: now.Add(-time.Hour)})
	m.Add(`\Junk`, fakegoogle.RawMail{Raw: fakegoogle.Raw(mine, "Confirm", "Your code is 111111\nhttps://app.acme.example/c?t=1&u=2\nhttps://careers.acme.example/c"), At: now})
	code, out := x.ask("mails", hunt.asks("address", mine))
	mails, _ := out["mails"].([]any)
	if code != http.StatusOK || len(mails) != 1 || !strings.Contains(fmt.Sprint(mails), "111111") ||
		!strings.Contains(x.seen.String(), `"links":[{"url":"https://app.acme.example/c?t=1&u=2"},{"url":"https://careers.acme.example/c","out_of_scope":true}]`) {
		t.Fatalf("mails: %d %v", code, out)
	}
	for _, hidden := range []string{"Private", "balance", "222222", "Before"} {
		if strings.Contains(fmt.Sprint(out), hidden) {
			t.Errorf("the hunt reads %q", hidden)
		}
	}
	asked := len(m.Commands())
	for _, address := range []string{m.Address, theirs, "", mine + `" ALL`} {
		if code, out := x.ask("mails", hunt.asks("address", address)); code != http.StatusNotFound || out["mails"] != nil {
			t.Errorf("mails to %q: %d %v", address, code, out)
		}
	}
	if more := m.Commands()[asked:]; len(more) != 0 {
		t.Errorf("Gmail was asked: %q", more)
	}

	password := m.Password
	m.Change(func() { m.Password = strings.Repeat("gone", 4) }) // the owner deleted the app password
	for range 2 {
		if code, out := x.ask("mails", hunt.asks("address", mine)); code != http.StatusConflict || !strings.Contains(fmt.Sprint(out["error"]), "Google ended the connection") {
			t.Errorf("without the app password: %d %v", code, out)
		}
	}
	if s := x.status(); s["ended"] != true {
		t.Errorf("status: %v", s)
	}
	if strings.Contains(x.seen.String(), password) {
		t.Error("an answer holds the app password")
	}
}
