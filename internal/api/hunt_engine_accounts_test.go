package api

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"log"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

// huntSavedRow is an account an agent saved, as the engine sends it.
func huntSavedRow(task int, domain, login, password, note string, at time.Time) map[string]any {
	return map[string]any{"task_id": task, "domain": domain, "username": login, "password": password, "note": note, "again": false, "at": at.UnixMicro()}
}

func testAccounts(t *testing.T) map[string]*db.TargetTestAccount {
	t.Helper()
	list, _, err := db.ListTargetTestAccounts(db.TestAccountFilter{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]*db.TargetTestAccount{}
	for _, a := range list {
		out[a.Login+"@"+a.Host] = a
	}
	return out
}

// The accounts the agents of a hunt registered are kept in AutoAR, with their program, the
// role as far as the agent named it, and the hunt.
func TestHuntAccountsReachTestAccounts(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	e.pending = nil
	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	if err := db.SaveHuntEngineTask(db.HuntEngineTask{TaskID: 7, Platform: "h1", Handle: "acme", StartedBy: "me"}); err != nil {
		t.Fatal(err)
	}
	pass := "Fixture-" + strings.Repeat("p", 6) // built at runtime: no real credential
	made := time.Now().Add(-2 * time.Hour)
	at := func(minutes int) time.Time { return made.Add(time.Duration(minutes) * time.Minute) }
	e.accounts = []map[string]any{
		huntSavedRow(7, "https://shop.example/signup", "one", pass+"1", "attacker account, holds order 17", at(0)),
		huntSavedRow(7, "shop.example, api.shop.example", "two", pass+"2", "The victim.", at(1)),
		huntSavedRow(7, "sso.elsewhere.test", "three", pass+"3", "attacker of the test, sees the victim's cart", at(2)),
		huntSavedRow(9, "https://beta.example/", "four", pass+"4", "", at(3)), // a hunt AutoAR does not know
		huntSavedRow(7, "", "five", pass+"5", "", at(4)),                      // no place at all
		huntSavedRow(7, "https://six:"+pass+"6@shop.example/in?code="+pass+"6#"+pass, "six", pass+"6", "", at(4).Add(time.Second)),
	}
	huntUpdates(t)
	have := testAccounts(t)
	for key, want := range map[string]db.TargetTestAccount{
		"one@shop.example":         {Secret: pass + "1", Role: "attacker", Platform: "h1", Program: "acme", LoginURL: "https://shop.example/signup", Session: "hunt 7", Created: at(0).Unix()},
		"two@shop.example":         {Secret: pass + "2", Role: "victim", Platform: "h1", Program: "acme", Session: "hunt 7", Created: at(1).Unix()},
		"three@sso.elsewhere.test": {Secret: pass + "3", Role: "user", Platform: "h1", Program: "acme", Session: "hunt 7", Created: at(2).Unix()},
		"four@beta.example":        {Secret: pass + "4", Role: "user", Platform: "other", Program: "beta", Session: "hunt 9", Created: at(3).Unix()},
		"six@shop.example":         {Secret: pass + "6", Role: "user", Platform: "h1", Program: "acme", LoginURL: "https://shop.example/in", Session: "hunt 7", Created: at(4).Unix() + 1},
	} {
		a := have[key]
		if a == nil {
			t.Errorf("%s is missing", key)
			continue
		}
		if a.Secret != want.Secret || a.Role != want.Role || a.Platform != want.Platform || a.Program != want.Program || a.LoginURL != want.LoginURL ||
			a.Session != want.Session || a.Source != "autoar-hunt" || a.Created != want.Created {
			t.Errorf("%s = %+v", key, a)
		}
	}
	if len(have) != 5 {
		t.Errorf("%d accounts, want 5", len(have))
	}

	// One that a person deletes stays deleted, one whose password a person changed keeps
	// it, and the hunt can be gone by then.
	if err := db.DeleteTargetTestAccount(have["two@shop.example"].ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.SaveTargetTestAccount(db.TargetTestAccount{Host: "shop.example", Login: "one", Secret: pass + "mine", Source: "ui", Agent: "ann"}); err != nil {
		t.Fatal(err)
	}
	e.accounts = append(e.accounts, huntSavedRow(7, "shop.example", "one", pass+"1b", "", at(5)))
	huntUpdates(t)
	have = testAccounts(t)
	if a := have["one@shop.example"]; len(have) != 4 || a.Secret != pass+"mine" || a.Session != "hunt 7" {
		t.Errorf("after the person's changes: %d accounts, %+v", len(have), a)
	}

	events, err := db.ListAuditEvents(50, "autoar-hunt", "")
	if err != nil || len(events) != 5 {
		t.Fatalf("%d audit events, want 5 (%v)", len(events), err)
	}
	said := logged.String()
	for _, ev := range events {
		if ev.Action != "test_account.add" || !strings.HasPrefix(ev.Detail, "hunt ") {
			t.Errorf("audit: %+v", ev)
		}
		said += ev.Target + ev.Detail
	}
	if strings.Contains(said, pass) {
		t.Error("the log or the audit holds a password")
	}
	if !strings.Contains(logged.String(), "test account of task 7") {
		t.Error("the log does not name the account that was left out")
	}

	// Another hunt changes a password. The first one saves the old one again, with a new note.
	old := huntSavedRow(7, "sso.elsewhere.test", "three", pass+"3", "sees order 17", at(7))
	old["again"] = true
	e.accounts = append(e.accounts, huntSavedRow(9, "sso.elsewhere.test", "three", pass+"3b", "", at(6)), old)
	huntUpdates(t)
	if a := testAccounts(t)["three@sso.elsewhere.test"]; a.Secret != pass+"3b" || a.Session != "hunt 7" || !strings.HasSuffix(a.Note, "sees order 17") {
		t.Errorf("after two hunts: %+v", a)
	}
}

// An agent can save a wrong password. The one it replaces stays, and only the admin can read
// it. An account of another program than the hunt's is left as it is.
func TestHuntAccountKeepsThePasswordItReplaces(t *testing.T) {
	env := newMemberPagesEnv(t)
	r := huntAccountsRouter()
	e := newFakeEngine(t)
	e.pending = nil
	if res, err := importPrograms([]importProgramInput{{Name: "Acme Shop", Handle: "acme", Platform: "HackerOne", Scope: []importScopeInput{{Asset: "shop.example"}}}}, "test"); err != nil || res[0].Error != "" {
		t.Fatal(res, err)
	}
	if err := db.SaveHuntEngineTask(db.HuntEngineTask{TaskID: 7, Platform: "h1", Handle: "acme", StartedBy: "me"}); err != nil {
		t.Fatal(err)
	}
	owners, wrong := "Fixture-"+strings.Repeat("o", 6), "Fixture-"+strings.Repeat("w", 6)
	for _, c := range []struct{ login, program, secret, now, former string }{
		{"by-handle", "acme", owners, wrong, "[" + owners + "]"},
		{"by-name", "acme shop", owners + "2", wrong, "[" + owners + "2]"},
		{"short", "", "ab1", wrong, "[ab1]"},
		{"other", "beta", owners + "3", owners + "3", "<nil>"},
	} {
		if _, _, err := db.SaveTargetTestAccount(db.TargetTestAccount{Host: "shop.example", Login: c.login, Secret: c.secret, Program: c.program, Note: "sign in with " + c.secret, Source: "ui", Agent: "adm"}); err != nil {
			t.Fatal(err)
		}
		e.accounts = append(e.accounts, huntSavedRow(7, "https://shop.example/login", strings.ToUpper(c.login), wrong, "", time.Now().Add(time.Minute)))
		huntUpdates(t)
		a := testAccounts(t)[c.login+"@shop.example"]
		var full map[string]any
		w := req(t, r, "GET", "/api/test-accounts/"+jsonID(a.ID)+"/reveal", env.admin, nil)
		decodeJSON(t, w.Body.Bytes(), &full)
		if full["secret"] != c.now || fmt.Sprint(full["former_secrets"]) != c.former {
			t.Errorf("%s: the admin gets %s", c.login, w.Body.String())
		}
		if a.Program != c.program && c.program != "" || a.Source != "ui" {
			t.Errorf("%s: %+v", c.login, a)
		}
	}
	if w := req(t, r, "GET", "/api/test-accounts", env.member, nil); strings.Contains(w.Body.String(), "Fixture-") || strings.Contains(w.Body.String(), "ab1") || strings.Contains(w.Body.String(), "former") {
		t.Errorf("a member gets %s", w.Body.String())
	}
	mask, err := huntAccountMask()
	if err != nil {
		t.Fatal(err)
	}
	if got := mask.Replace(owners + " " + owners + "2 " + wrong); got != "(hidden) (hidden) (hidden)" {
		t.Errorf("a finding that quotes them: %q", got)
	}
	var full map[string]any
	if mcpToolJSON(t, "test_accounts", map[string]any{"action": "reveal", "id": float64(testAccounts(t)["by-handle@shop.example"].ID)}, &full); fmt.Sprint(full["former_secrets"]) != "["+owners+"]" {
		t.Errorf("over MCP: %v", full)
	}
	if rows, err := db.ListAuditEvents(50, "autoar-hunt", ""); err != nil || len(rows) != 3 || strings.Contains(fmt.Sprint(rows), "Fixture-") {
		t.Errorf("audit: %+v %v", rows, err)
	}
}

// A database that is busy or away must not lose an account: the next round brings it.
func TestHuntAccountSurvivesADatabaseError(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	e.pending = nil
	testAccounts(t) // creates the table
	raw, err := sql.Open("sqlite", os.Getenv("DB_HOST"))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`ALTER TABLE target_test_accounts RENAME TO away`); err != nil {
		t.Fatal(err)
	}
	e.accounts = []map[string]any{huntSavedRow(7, "shop.example", "one", "fixture-pass-1", "", time.Now().Add(-time.Minute))}
	cl, _ := huntengine.NewClient()
	if err := syncHuntUpdates(context.Background(), cl); err == nil || strings.Contains(err.Error(), "fixture-pass") {
		t.Errorf("err = %v, want one without the password", err)
	}
	if _, err := raw.Exec(`ALTER TABLE away RENAME TO target_test_accounts`); err != nil {
		t.Fatal(err)
	}
	huntUpdates(t)
	if have := testAccounts(t); len(have) != 1 {
		t.Errorf("%d accounts, want 1", len(have))
	}
}

func TestHuntAccountRole(t *testing.T) {
	for words, want := range map[string]string{
		"victim+1@example.com made at /signup": "victim", "Attacker account": "attacker", "attacker victim": "",
		"attackers page": "", "": "", "the attacker, again the attacker": "attacker",
	} {
		if got := huntAccountRole(words); got != want {
			t.Errorf("%q: %q, want %q", words, got, want)
		}
	}
}

// Every hunt adds accounts, so their passwords are hidden in findings however many there are.
func TestHuntAccountMaskKnowsAllAccounts(t *testing.T) {
	huntTestDB(t)
	for i := range 1001 {
		if _, _, err := db.SaveTargetTestAccount(db.TargetTestAccount{Host: "shop.example", Login: fmt.Sprintf("u%04d", i), Secret: fmt.Sprintf("fixture-%04d", i)}); err != nil {
			t.Fatal(err)
		}
	}
	mask, err := huntAccountMask()
	if err != nil {
		t.Fatal(err)
	}
	if got := mask.Replace("fixture-0000 fixture-0999 fixture-1000"); got != "(hidden) (hidden) (hidden)" {
		t.Errorf("%q", got)
	}
}

// On the page of a hunt the admin sees the saved accounts of its program that the hunt does
// not have yet, and gives it one without typing the password.
func TestSavedAccountForAHuntThatRuns(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	pass := "Fixture-" + strings.Repeat("r", 6)
	now := time.Now().Unix()
	e.tasks = []map[string]any{{"id": "7", "status": "running", "created_unix": now}, {"id": "8", "status": "running", "created_unix": now}, {"id": "9", "status": "running", "created_unix": now + 3600}}
	for _, id := range []int64{7, 9} { // 9: a hunt without a program that got the number of an older one
		if err := db.SaveHuntEngineTask(db.HuntEngineTask{TaskID: id, Platform: "h1", Handle: "acme", StartedBy: "me"}); err != nil {
			t.Fatal(err)
		}
	}
	save := func(host, login, secret, program string) int64 {
		t.Helper()
		id, _, err := db.SaveTargetTestAccount(db.TargetTestAccount{Host: host, Login: login, Secret: secret, Program: program, Role: "victim",
			LoginURL: "https://" + host + "/login", Note: "owner of org 42"})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	one, other := save("shop.example", "one", pass, "acme"), save("beta.example", "two", pass, "beta")
	bare, outside := save("api.acme.example", "bare", "", "acme"), save("sso.elsewhere.test", "far", pass, "acme")
	save("app.acme.example", "Typed", pass, "acme")
	fresh := save("app.acme.example", "fresh", pass, "acme")
	e.posts["7/credentials"] = []map[string]any{{"domain": "app.acme.example, www.acme.example", "username": "TYPED", "password": pass},
		{"domain": "app.acme.example", "username": "fresh", "password": ""}}

	const at = "/api/hunt/engine/tasks/7/test-accounts"
	listed := func(path string) (logins []string) {
		t.Helper()
		code, out, raw := huntReq(t, "admin", "GET", path, nil)
		rows, isList := out["accounts"].([]any)
		if code != 200 || !isList || strings.Contains(raw, pass) {
			t.Fatalf("GET %s = %d %s", path, code, raw)
		}
		for _, r := range rows {
			logins = append(logins, r.(map[string]any)["login"].(string))
		}
		slices.Sort(logins)
		return logins
	}
	if got := listed(at); !slices.Equal(got, []string{"far", "fresh", "one"}) { // and not one without a password
		t.Errorf("listed = %v", got)
	}
	give := func(role, path string, id int64) (int, string) {
		code, _, raw := huntReq(t, role, "POST", path, map[string]any{"id": id})
		if strings.Contains(raw, pass) {
			t.Errorf("the answer holds the password: %s", raw)
		}
		return code, raw
	}
	for _, method := range []string{"GET", "POST"} {
		if code, _, _ := huntReq(t, "member", method, at, map[string]any{"id": one}); code != 403 {
			t.Errorf("a member's %s = %d", method, code)
		}
	}
	for id, want := range map[int64]string{other: "two on beta.example belongs to another program", bare: "bare on api.acme.example has no password",
		outside: "far is for sso.elsewhere.test, which is not in the scope", 999: "does not exist", 0: "does not exist"} {
		if code, raw := give("admin", at, id); code != 400 || !strings.Contains(raw, want) {
			t.Errorf("account %d: %d %s, want %q", id, code, raw, want)
		}
	}
	// Without a program there is nothing to choose from, and no scope to check against.
	for _, hunt := range []string{"8", "9"} {
		path := "/api/hunt/engine/tasks/" + hunt + "/test-accounts"
		if got := listed(path); len(got) != 0 {
			t.Errorf("hunt %s without a program: %v", hunt, got)
		}
		if code, raw := give("admin", path, one); code != 409 {
			t.Errorf("hunt %s without a program: %d %s", hunt, code, raw)
		}
	}
	for _, bad := range []string{"0", "x", "7%2Fconstraints"} {
		if code, _, _ := huntReq(t, "admin", "GET", "/api/hunt/engine/tasks/"+bad+"/test-accounts", nil); code != 400 && code != 404 {
			t.Errorf("hunt %q = %d", bad, code)
		}
	}
	if len(e.roles) != 0 {
		t.Fatalf("the engine got something: %v", e.roles)
	}

	// The engine refuses, and repeats what it was sent.
	e.fail["POST /api/tasks/7/credentials"] = 400
	if code, raw := give("admin", at, one); code != 502 || !strings.Contains(raw, "The account was not added") {
		t.Errorf("refused by the engine: %d %s", code, raw)
	}
	delete(e.fail, "POST /api/tasks/7/credentials")
	audited := func() (rows []db.AuditEvent) {
		t.Helper()
		all, err := db.ListAuditEvents(50, "", "hunt.engine.test_account")
		if err != nil {
			t.Fatal(err)
		}
		return all
	}
	if rows := audited(); len(rows) != 0 {
		t.Errorf("audited before anything was given: %+v", rows)
	}

	if code, raw := give("admin", at, one); code != 201 {
		t.Fatalf("add = %d %s", code, raw)
	}
	sent := e.posts["7/credentials"]
	got := sent[len(sent)-1]
	if got["domain"] != "shop.example" || got["username"] != "one" || got["password"] != pass ||
		got["note"] != "Test account, role victim, sign in at https://shop.example/login. owner of org 42" || !slices.Equal(e.roles, []string{"credentials:admin"}) {
		t.Errorf("the engine got %v as %v", got, e.roles)
	}
	if rows := audited(); len(rows) != 1 || rows[0].Actor != "u-admin" || rows[0].Target != "shop.example/victim/one" || rows[0].Detail != "hunt 7" {
		t.Errorf("audit = %+v", rows)
	}
	if code, _ := give("admin", at, fresh); code != 201 {
		t.Errorf("one the hunt has without a password: %d", code)
	}
	if got := listed(at); !slices.Equal(got, []string{"far"}) {
		t.Errorf("after two were added = %v", got)
	}

	e.fail["GET /api/tasks/7/credentials"] = 500
	if code, out, _ := huntReq(t, "admin", "GET", at, nil); code != 502 || out["error"] == "" {
		t.Errorf("a list the engine cannot give: %d %v", code, out)
	}
	t.Setenv(huntengine.URLEnv, "")
	if code, _, _ := huntReq(t, "admin", "GET", at, nil); code != 503 {
		t.Errorf("without an engine: %d", code)
	}
}
