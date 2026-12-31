package api

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/gmail/fakegoogle"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

func newAllMailTest(t *testing.T) *signupTest {
	t.Helper()
	x := newSignupTest(t)
	t.Chdir(t.TempDir()) // a saved setting is also written to .env
	t.Setenv(huntMailAllEnv, "")
	return x
}

// switchAll presses the switch on the Gmail card.
func (x *signupTest) switchAll(on bool) {
	x.t.Helper()
	if code, out := x.do("s1", "POST", "/api/settings/gmail/all-mail", map[string]any{"on": on}); code != http.StatusOK || out["all_mail"] != on || !strings.Contains(gmailsOf(out), "works") {
		x.t.Fatalf("switch all mail to %v: %d %v", on, code, out)
	}
}

func (h shown) finds(query string) map[string]any { return h.asks("query", query) }

// mailSubjects are the subjects of an answer.
func mailSubjects(out map[string]any) (subjects []string) {
	mails, _ := out["mails"].([]any)
	for _, m := range mails {
		subjects = append(subjects, fmt.Sprint(m.(map[string]any)["subject"]))
	}
	return subjects
}

func TestAllMailIsAPersonsSwitch(t *testing.T) {
	x := newAllMailTest(t)
	is := func(want bool) {
		t.Helper()
		_, form := x.do("s1", "GET", "/api/hunt/engine/signups?platform=h1&handle=acme", nil)
		if got := x.status(); huntReadsAllMail() != want || got["all_mail"] != want || form["all_mail"] != want {
			t.Errorf("in use %v, on the card %v, in the form %v, want %v", huntReadsAllMail(), got["all_mail"], form["all_mail"], want)
		}
	}
	is(false)
	for _, on := range []bool{true, false} {
		if code, _ := x.do("s1", "POST", "/api/settings/gmail/all-mail", map[string]any{"on": on}, "X-Role", roleMember); code != http.StatusOK {
			t.Errorf("a member switches it to %v: %d", on, code)
		}
		is(on)
	}
	for _, bad := range []any{map[string]any{}, map[string]any{"on": "yes"}, "on"} {
		if code, _ := x.do("s1", "POST", "/api/settings/gmail/all-mail", bad); code != http.StatusBadRequest {
			t.Errorf("%v: %d", bad, code)
		}
	}
	is(false)

	mcp := func(action, key, value string) string {
		return fmt.Sprint(mcpCallTool("settings", map[string]any{"action": action, "key": key, "value": value}))
	}
	for _, key := range []string{huntMailAllEnv, " hunt_mail_all ", "Hunt_Mail_All"} {
		if got := mcp("set", key, "on"); !strings.Contains(got, "isError:true") || !strings.Contains(got, "only a person") {
			t.Errorf("over MCP %q is set: %s", key, got)
		}
	}
	if v, _ := db.GetSetting(huntMailAllEnv); v != "" {
		t.Errorf("saved over MCP: %q", v)
	}
	is(false)

	x.switchAll(true)
	is(true)
	if got := mcp("get", huntMailAllEnv, ""); strings.Contains(got, "isError") || !strings.Contains(got, "text:on") {
		t.Errorf("MCP does not show that it is on: %s", got)
	}
	if got := mcp("set", huntMailAllEnv, ""); !strings.Contains(got, "isError:true") {
		t.Errorf("over MCP it is switched off: %s", got)
	}
	// It outlives a new container, and is no secret to reveal.
	t.Setenv(huntMailAllEnv, "")
	HydrateEnvFromDB()
	is(true)
	if !persistedEnvSet[huntMailAllEnv] || revealableEnvKey(huntMailAllEnv) {
		t.Error("the switch must be saved in the database and is not a secret")
	}
	if said := x.newHuntIsTold(); !strings.Contains(said, "read all mail") || !strings.Contains(said, "action=search") || !strings.Contains(said, "look there before you ask") {
		t.Errorf("a new hunt is told %s", said)
	}
	x.switchAll(false)
	is(false)
	if said := x.newHuntIsTold(); strings.Contains(said, "all mail") || !strings.Contains(said, "signup_mail") {
		t.Errorf("a new hunt is told %s", said)
	}
	if log := x.audited("gmail.all_mail"); !slices.Equal(log, []string{"ann-member | gmail.all_mail | on | ", "ann-member | gmail.all_mail | off | ", "ann-admin | gmail.all_mail | on | ", "ann-admin | gmail.all_mail | off | "}) {
		t.Errorf("audited: %q", log)
	}
}

func (x *signupTest) newHuntIsTold() string {
	x.t.Helper()
	x.hunt()
	return fmt.Sprint(huntSent(x.e.created[len(x.e.created)-1], "constraints"))
}

// Off, a hunt reads what it always read, and hears which switch would open the rest. On, a
// hunt that runs already reads all mail at its next look.
func TestHuntReadsAllMailWhileTheSwitchIsOn(t *testing.T) {
	x := newAllMailTest(t)
	hunt, other := x.hunt(), x.hunt()
	mine := x.address(hunt, "app.acme.example")
	const account = "hunter-7+victim@wearehackerone.com"
	now := time.Now()
	x.g.Mails = []fakegoogle.Mail{
		{To: account, From: "Acme <no-reply@app.acme.example>", Subject: "Your code", Text: "code 111111 https://app.acme.example/c?t=1&u=2 https://careers.acme.example/c", At: now},
		{To: mine, From: "support@hackerone.com", Subject: "To the given one", Text: "code 222222", At: now},
		{To: x.g.Address, From: "no-reply@hackerone.com", Subject: "Report to another program", Text: "private", At: now},
		{To: account, From: "no-reply@accounts.google.com", Subject: "Sign-in", Text: "private", At: now},
		{To: account, From: "Acme <no-reply@app.acme.example>", Subject: "Long ago", Text: "welcome", At: now.Add(-900 * time.Hour), Labels: []string{"SPAM"}},
		{To: mine, From: "a@example.org", Subject: "Before the address", At: now.Add(-time.Hour)},
		{To: account, From: x.g.Address, Subject: "Written by the owner", At: now, Labels: []string{"SENT"}},
		{To: account, From: x.g.Address, Subject: "Half written", At: now, Labels: []string{"DRAFT"}},
	}
	id := hunt.task

	closed := func(when string) {
		t.Helper()
		reads := len(x.g.Reads())
		for what, ask := range map[string]map[string]any{"mails": hunt.asks("address", account), "search": hunt.finds("acme")} {
			status := map[string]int{"mails": http.StatusNotFound, "search": http.StatusForbidden}[what]
			if code, out := x.ask(what, ask); code != status || out["mails"] != nil || !strings.Contains(fmt.Sprint(out["error"]), `"AutoAi runs may read all mail" is switched off in AutoAR's Settings`) {
				t.Errorf("%s, %s: %d %v", when, what, code, out)
			}
		}
		if len(x.g.Reads()) != reads {
			t.Errorf("%s, Google was asked: %v", when, x.g.Reads()[reads:])
		}
	}
	given := func(when string) {
		t.Helper()
		if code, out := x.ask("mails", hunt.asks("address", mine)); code != http.StatusOK || !slices.Equal(mailSubjects(out), []string{"To the given one"}) || len(out) != 1 {
			t.Errorf("%s, the mails to the given address: %d %v", when, code, out)
		}
	}
	closed("off")
	given("off")

	x.switchAll(true)
	given("on")
	code, out := x.ask("mails", hunt.asks("address", " "+account+" "))
	if code != http.StatusOK || !slices.Equal(mailSubjects(out), []string{"Your code", "Long ago"}) || out["left_out"] != float64(1) || out["mailboxes_not_read"] != nil {
		t.Errorf("mails to another address: %d %v", code, out)
	}
	m := out["mails"].([]any)[0].(map[string]any)
	if m["to"] != account || m["from"] != "Acme <no-reply@app.acme.example>" || !strings.Contains(fmt.Sprint(m["text"]), "111111") || m["time"] == "" {
		t.Errorf("mail: %v", m)
	}
	if !strings.Contains(x.seen.String(), `"links":[{"url":"https://app.acme.example/c?t=1&u=2"},{"url":"https://careers.acme.example/c","out_of_scope":true}]`) {
		t.Errorf("links: %v", m["links"])
	}
	for _, query := range []string{"", "acme code", "from:hackerone.com OR in:sent"} {
		code, out := x.ask("search", hunt.finds(query))
		if code != http.StatusOK || !slices.Equal(mailSubjects(out), []string{"Your code", "Before the address", "Long ago"}) || out["left_out"] != float64(3) {
			t.Errorf("search %q: %d %v", query, code, out)
		}
	}
	for _, address := range []string{"", "acme", account + " OR in:anywhere"} {
		if code, out := x.ask("mails", hunt.asks("address", address)); code != http.StatusBadRequest || out["mails"] != nil {
			t.Errorf("mails to %q: %d %v", address, code, out)
		}
	}

	// The switch gives nothing to who may not sign up.
	nobody := func(says string, all ...shown) {
		t.Helper()
		reads := len(x.g.Reads())
		for _, h := range all {
			for what, ask := range map[string]map[string]any{"mails": h.asks("address", account), "search": h.finds("")} {
				if code, out := x.ask(what, ask); code != http.StatusForbidden || out["mails"] != nil || !strings.Contains(fmt.Sprint(out["error"]), says) {
					t.Errorf("%s of %v: %d %v", what, h, code, out)
				}
			}
		}
		if len(x.g.Reads()) != reads {
			t.Errorf("Google was asked: %v", x.g.Reads()[reads:])
		}
	}
	nobody("may not sign up", shown{id, ""}, shown{id, "x"}, shown{other.task, hunt.grant}, shown{"0", hunt.grant})
	for _, session := range []string{"s1", ""} {
		if code, _ := x.do(session, "POST", huntengine.SignupsPath+"/search", hunt.finds("")); code != http.StatusUnauthorized {
			t.Errorf("without the engine's token: %d", code)
		}
	}
	t.Setenv(allowSensitiveEnv, "")
	nobody("turned off", hunt)
	t.Setenv(allowSensitiveEnv, "1")

	// The log names the words that were searched for, not what else was asked.
	for query, words := range map[string]string{strings.Repeat("\u200b", 200) + "acme code": "the newest", "***": "the newest", `x" OR in:sent`: "with x or in sent",
		"1 2 3 4 5 6 7 8 9 10 acme code": "with 1 2 3 4 5 6 7 8 9 10"} {
		x.ask("search", hunt.finds(query))
		if log := x.audited("hunt.signups."); log[len(log)-1] != "autoar-hunt | hunt.signups.all_mail | hunt "+id+" | "+words+": 3" {
			t.Errorf("search %.40q is logged as %q", query, log[len(log)-1])
		}
	}

	x.ask("search", hunt.finds("a\nb\x1b[31m"+strings.Repeat("x", 9000)))
	x.switchAll(false)
	closed("off again")
	given("off again")

	log := x.audited("hunt.signups.")
	for _, want := range []string{"all_mail | hunt " + id + " | to " + account + ": 2", "all_mail | hunt " + id + " | with acme code: 3", "all_mail | hunt " + id + " | the newest: 3",
		"mails | hunt " + id + " | " + mine + ": 1", "refused | hunt " + id + " | asked for the mails to " + account, "refused | hunt " + id + " | " + huntMailAllOff} {
		if !slices.Contains(log, "autoar-hunt | hunt.signups."+want) {
			t.Errorf("the log lacks %q:\n%s", want, strings.Join(log, "\n"))
		}
	}
	for _, line := range log {
		if len(line) > 400 || strings.ContainsAny(line, "\n\x1b") {
			t.Errorf("a line of the log is long or cannot be printed: %q", line)
		}
		for _, secret := range []string{"Your code", "Long ago", "111111", "222222", "Report to"} {
			if strings.Contains(line, secret) {
				t.Errorf("the log holds %q of a mail: %s", secret, line)
			}
		}
	}
	if strings.Contains(x.seen.String(), "Report to another program") || strings.Contains(x.seen.String(), "Written by the owner") || strings.Contains(x.seen.String(), "Half written") {
		t.Error("an answer holds a mail that is never shown")
	}
}

// An agent often searches for the address it was given instead of reading its mails. That works
// without the switch, and finds nothing else.
func TestHuntSearchesForAGivenAddress(t *testing.T) {
	x := newAllMailTest(t)
	hunt, other := x.hunt(), x.hunt()
	mine, theirs := x.address(hunt, "app.acme.example"), x.address(other, "app.acme.example")
	now := time.Now()
	x.g.Mails = []fakegoogle.Mail{
		{To: mine, From: "Acme <no-reply@app.acme.example>", Subject: "Your code", Text: "code 111111", At: now},
		{To: theirs, From: "Acme <no-reply@app.acme.example>", Subject: "Of another hunt", Text: "code 222222", At: now},
		{To: x.g.Address, From: "a@example.org", Subject: "About " + mine, Text: "private", At: now},
	}
	finds := func(query string, want ...string) {
		t.Helper()
		if code, out := x.ask("search", hunt.finds(query)); code != http.StatusOK || !slices.Equal(mailSubjects(out), want) {
			t.Errorf("search %q: %d %v, want %q", query, code, out, want)
		}
	}
	for _, query := range []string{mine, " " + strings.ToUpper(mine) + " ", "to:" + mine, "acme code " + mine} {
		finds(query, "Your code")
	}
	if code, out := x.ask("mails", hunt.asks("address", " "+strings.ToUpper(mine))); code != http.StatusOK || !slices.Equal(mailSubjects(out), []string{"Your code"}) {
		t.Errorf("the mails to it: %d %v", code, out)
	}
	for _, query := range []string{"", "acme code", theirs, x.g.Address} {
		if code, out := x.ask("search", hunt.finds(query)); code != http.StatusForbidden || out["mails"] != nil || out["error"] != huntMailAllOff {
			t.Errorf("search %q: %d %v", query, code, out)
		}
	}
	if !strings.Contains(huntMailAllOff, `"AutoAi runs may read all mail" is switched off in AutoAR's Settings, Integrations`) {
		t.Error("the refusal does not say which switch it is and where")
	}
	x.switchAll(true)
	finds(mine, "Your code")
	finds("about "+mine, "Your code", "Of another hunt", "About "+mine) // the pretend Google finds everything
}

// All mailboxes are searched at once, and one that does not work does not hide the others.
func TestAllMailOfSeveralMailboxes(t *testing.T) {
	x := newAllMailTest(t)
	x.connectAs("second@example.com")
	x.switchAll(true)
	hunt := x.hunt()
	now := time.Now()
	var newest []string
	for i := range 14 {
		m := fakegoogle.Mail{Box: []string{"tester@example.com", "second@example.com"}[i%2], To: "me@example.com", From: "a@example.org", Subject: fmt.Sprint("mail ", i), At: now.Add(-time.Duration(i) * time.Second / 4)}
		x.g.Mails = append(x.g.Mails, m)
		newest = append(newest, m.Subject)
	}
	for i := range 6 { // the hidden ones take no places, and are counted in both
		x.g.Mails = append([]fakegoogle.Mail{{Box: x.g.Mails[i%2].Box, To: "me@example.com", From: "a@hackerone.com", Subject: "private", At: now}}, x.g.Mails...)
	}
	// What the owner sent from one mailbox to the other lies there like any mail, without the label SENT.
	for _, own := range []fakegoogle.Mail{{From: "tester@example.com"}, {From: "Tester <Tester@Example.com>"},
		{From: "forward-bot@intigriti.me", Subject: "[Forwarded on behalf of <tester@example.com> to <second@example.com> (hunter-7@intigriti.me)] "}} {
		own.Box, own.To, own.At, own.Labels = "second@example.com", "me@example.com", now, []string{"INBOX"}
		own.Subject += "Fwd: Report to another program"
		x.g.Mails = append([]fakegoogle.Mail{own}, x.g.Mails...)
	}
	look := func(want []string, leftOut, notRead int) {
		t.Helper()
		for what, ask := range map[string]map[string]any{"mails": hunt.asks("address", "me@example.com"), "search": hunt.finds("mail")} {
			code, out := x.ask(what, ask)
			unread, _ := out["mailboxes_not_read"].(float64)
			if code != http.StatusOK || !slices.Equal(mailSubjects(out), want) || out["left_out"] != float64(leftOut) || int(unread) != notRead {
				t.Errorf("%s: %d %q, left out %v, not read %v, want %q", what, code, mailSubjects(out), out["left_out"], unread, want)
			}
		}
	}
	look(newest[:10], 6, 0)
	x.g.Expire() // Google no longer takes the access tokens, the connections still work
	look(newest[:10], 6, 0)

	x.g.End("tester@example.com")
	x.forget()
	var second []string
	for i, s := range newest {
		if i%2 == 1 {
			second = append(second, s)
		}
	}
	left := 0
	for _, m := range x.g.Mails {
		if m.Box == "second@example.com" && m.Subject == "private" {
			left++
		}
	}
	look(second, left, 1)

	refused := func(says string) {
		t.Helper()
		if code, out := x.ask("search", hunt.finds("")); code != http.StatusConflict || !strings.Contains(fmt.Sprint(out["error"]), says) || out["mails"] != nil {
			t.Errorf("no mailbox works: %d %v", code, out)
		}
	}
	x.g.Down = true
	refused("HTTP 503")
	x.g.Down = false
	x.g.End()
	x.forget()
	refused("Google ended the connection")
	x.disconnect("tester@example.com")
	x.disconnect("second@example.com")
	refused("No Gmail is connected")

	x.connectAs("third@example.com")
	x.g.Mails = nil
	if code, out := x.ask("search", hunt.finds("")); code != http.StatusOK || !strings.Contains(x.seen.String(), `{"left_out":0,"mails":[]}`) {
		t.Errorf("an empty mailbox: %d %v", code, out)
	}
}

// The engine cuts an answer at 30000 bytes, in the middle of a mail. So an agent gets the newest
// ones that fit, and hears how many did not.
func TestAllMailFitsWhatAnAgentSees(t *testing.T) {
	x := newAllMailTest(t)
	x.switchAll(true)
	hunt := x.hunt()
	look := func(name string, mails, notShown int) {
		t.Helper()
		for what, ask := range map[string]map[string]any{"mails": hunt.asks("address", "me@example.com"), "search": hunt.finds("")} {
			x.seen.Reset()
			code, out := x.ask(what, ask)
			rest, _ := out["did_not_fit"].(float64)
			if code != http.StatusOK || len(mailSubjects(out)) != mails || int(rest) != notShown || x.seen.Len() > 29000 {
				t.Errorf("%s, %s: %d, %d mails, %v did not fit, %d bytes", name, what, code, len(mailSubjects(out)), rest, x.seen.Len())
			}
			if log := x.audited("hunt.signups."); !strings.HasSuffix(log[len(log)-1], fmt.Sprint(": ", mails)) {
				t.Errorf("%s, %s is logged as %q", name, what, log[len(log)-1])
			}
		}
	}
	fill := func(n int, m fakegoogle.Mail) {
		x.g.Mails = nil
		for i := range n {
			m.To, m.At = "me@example.com", time.Now().Add(-time.Duration(i)*time.Minute)
			x.g.Mails = append(x.g.Mails, m)
		}
	}
	fill(12, fakegoogle.Mail{From: "a@example.org", Subject: "short", Text: "code 111111"})
	look("short ones", 10, 0)
	fill(12, fakegoogle.Mail{From: "a@example.org", Subject: "long", Text: strings.Repeat("код ", 2000)}) // 7000 bytes of each
	look("long ones", 3, 7)
	link := " https://app.acme.example/?x=" + strings.Repeat("a", 3900)
	fill(2, fakegoogle.Mail{From: "a@example.org", Subject: strings.Repeat("𝕏", 400), Text: strings.Repeat("𝕏", 4100) + link + "1" + link + "2"})
	look("the longest there are", 1, 1)
}
