package api

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/db/dbtest"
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
	var logged bytes.Buffer
	was := log.Writer()
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(was) })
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

// An agent can save a wrong password. The one it replaces stays, and can be read by the
// account's number. An account of another program than the hunt's is left as it is.
func TestHuntAccountKeepsThePasswordItReplaces(t *testing.T) {
	env := newMemberPagesEnv(t)
	r := huntAccountsRouter()
	e := newFakeEngine(t)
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
	if w := req(t, r, "GET", "/api/test-accounts", env.member, nil); w.Code != 200 || strings.Contains(w.Body.String(), "former") || strings.Contains(w.Body.String(), `"secret"`) {
		t.Errorf("the list: %d %s", w.Code, w.Body.String())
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
	testAccounts(t) // creates the table
	raw := dbtest.SQL(t)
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
	// Of another program, but for a host of this one: it is offered too, and says so.
	namesake, _, err := db.SaveTargetTestAccount(db.TargetTestAccount{Host: "app.acme.example", Login: "namesake", Secret: pass, Program: "acme", Platform: "ywh"})
	if err != nil {
		t.Fatal(err)
	}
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
			row := r.(map[string]any)
			logins = append(logins, row["login"].(string))
			if row["fits"] != (row["login"] != "far") {
				t.Errorf("whether it can be given: %v", row)
			}
		}
		slices.Sort(logins)
		return logins
	}
	if got := listed(at); !slices.Equal(got, []string{"far", "fresh", "namesake", "one"}) { // and not one without a password
		t.Errorf("listed = %v", got)
	}
	give := func(role, path string, id int64) (int, string) {
		code, _, raw := huntReq(t, role, "POST", path, map[string]any{"id": id})
		if strings.Contains(raw, pass) {
			t.Errorf("the answer holds the password: %s", raw)
		}
		return code, raw
	}
	if code, _, raw := huntReq(t, "member", "GET", at, nil); code != 200 || strings.Contains(raw, pass) {
		t.Errorf("a member's list: %d %s", code, raw)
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
	if code, raw := give("admin", at, namesake); code != 201 {
		t.Errorf("one saved under another name for its host: %d %s", code, raw)
	}
	if got := listed(at); !slices.Equal(got, []string{"far"}) {
		t.Errorf("after three were added = %v", got)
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

// What a program hands out itself is offered beside the saved accounts, and given to a hunt by
// its number. Its password is on no page and hidden wherever a finding repeats it.
func TestIssuedCredentialsForAHunt(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	pass := "Fixture-" + strings.Repeat("i", 6)
	set := func(platform, slug, pool, login, secret string, more ...func(*db.ProgramCredential)) int64 {
		t.Helper()
		pc := db.ProgramCredential{Platform: platform, ProgramSlug: slug, ProgramTitle: "Acme Shop", AccountID: 3, AccountLabel: "hunter-a", PoolID: pool + login, PoolName: pool,
			Status: db.CredStatusClaimed, Login: login, Secret: secret}
		for _, f := range more {
			f(&pc)
		}
		id, err := db.UpsertProgramCredential(pc)
		if err != nil {
			t.Fatal(err)
		}
		return -id
	}
	text := set("h1", "Acme", "shop.example", "", "Username: buyer@example.com\nPassword: "+pass+"1\nHave fun!")
	set("h1", "acme", "api.acme.example", "", "Ask us for "+pass+"2 by mail") // names no password
	set("h1", "acme", "app.acme.example", "", "user: a password: "+pass+"7\nuser: b password: "+pass+"8")
	set("h1", "acme", "shop.example", "old", pass+"3", func(pc *db.ProgramCredential) { pc.RevokedAt = 1 })
	set("h1", "acme", "shop.example", "none", "", func(pc *db.ProgramCredential) { pc.Status = db.CredStatusAvailable })
	elsewhere := set("ywh", "acme", "Buyers", "far", pass+"4")
	far := set("h1", "acme", "sso.elsewhere.test", "out", pass+"5")
	// Another program of the company hands one out for a host of this one, and others for others.
	sister := set("h1", "acme-shops", "app.acme.example", "sister", pass+"9")
	set("h1", "acme-shops", "careers.acme.example", "closed", pass+"0")
	set("h1", "acme-shops", "apps.apple.com", "store", pass+"0")
	set("h1", "acme-shops", "shops.example", "theirs", pass+"0")

	rows := func(path string) (out []map[string]any) {
		t.Helper()
		code, body, raw := huntReq(t, "admin", "GET", path, nil)
		if code != 200 || strings.Contains(raw, "Fixture-") {
			t.Fatalf("GET %s = %d %s", path, code, raw)
		}
		for _, r := range body["accounts"].([]any) {
			out = append(out, r.(map[string]any))
		}
		return out
	}
	const form = "/api/hunt/engine/test-accounts?program=acme"
	if got := rows(form); len(got) != 0 {
		t.Errorf("without the platform: %v", got)
	}
	got := rows(form + "&platform=h1")
	// Whether Acme stands before acme depends on the language of the database.
	slices.SortFunc(got, func(a, b map[string]any) int { return strings.Compare(a["login"].(string), b["login"].(string)) })
	if len(got) != 3 || got[2]["login"] != "sister" || got[0]["login"] != "buyer@example.com" || got[0]["id"] != float64(text) || got[0]["host"] != "shop.example" || got[0]["note"] != "The program hands it out. Claimed by hunter-a" {
		t.Errorf("listed: %v", got)
	}
	if code, _, raw := huntReq(t, "member", "GET", form+"&platform=h1", nil); code != 200 || !strings.Contains(raw, "sister") || strings.Contains(raw, "Fixture-") {
		t.Errorf("a member gets %d %s", code, raw)
	}

	// With a new hunt.
	start := func(role string, id int64) (int, string) {
		code, _, raw := huntReq(t, role, "POST", "/api/hunt/engine/tasks", map[string]any{"platform": "h1", "handle": "acme", "test_account_ids": []int64{id}})
		return code, raw
	}
	for id, want := range map[int64]string{elsewhere: "does not exist", far: "not in the scope", -999: "does not exist"} {
		if code, raw := start("admin", id); code != 400 || !strings.Contains(raw, want) {
			t.Errorf("set %d: %d %s, want %q", id, code, raw, want)
		}
	}
	if code, raw := start("member", text); code != 201 {
		t.Fatalf("start: %d %s", code, raw)
	}
	made := e.created[len(e.created)-1]
	if got := fmt.Sprint(made["credentials"]); got != "[map[domain:shop.example note:Test account, role user. The program hands it out. Claimed by hunter-a password:"+pass+"1 username:buyer@example.com]]" {
		t.Errorf("the hunt got %s", got)
	}

	if code, raw := start("admin", sister); code != 201 || !strings.Contains(fmt.Sprint(e.created[len(e.created)-1]["credentials"]), "username:sister") {
		t.Errorf("the one for the host: %d %s", code, raw)
	}

	// And with one that runs, which has the first already.
	set("h1", "acme", "shop.example", "second", pass+"6")
	now := time.Now().Unix()
	e.tasks = []map[string]any{{"id": "7", "status": "running", "created_unix": now}}
	if err := db.SaveHuntEngineTask(db.HuntEngineTask{TaskID: 7, Platform: "h1", Handle: "acme", StartedBy: "me"}); err != nil {
		t.Fatal(err)
	}
	e.posts["7/credentials"] = []map[string]any{{"domain": "shop.example", "username": "buyer@example.com", "password": "x"}}
	const at = "/api/hunt/engine/tasks/7/test-accounts"
	left := rows(at)
	i := slices.IndexFunc(left, func(r map[string]any) bool { return r["login"] == "second" })
	if len(left) != 3 || i < 0 {
		t.Fatalf("left for the hunt: %v", left)
	}
	if code, _, raw := huntReq(t, "admin", "POST", at, map[string]any{"id": left[i]["id"]}); code != 201 || strings.Contains(raw, "Fixture-") {
		t.Errorf("given: %d %s", code, raw)
	}

	mask, err := huntAccountMask()
	if err != nil {
		t.Fatal(err)
	}
	if got := mask.Replace(pass + "1 " + pass + "3 " + pass + "6 " + pass + "7 " + pass + "8"); got != "(hidden) (hidden) (hidden) (hidden) (hidden)" {
		t.Errorf("a finding that quotes them: %q", got)
	}
}

// A set that is given as one text is used only when that names one password.
func TestIssuedAccount(t *testing.T) {
	word := "Fixture-" + strings.Repeat("t", 6)
	for text, want := range map[string]string{
		"user: a@example.com, password: " + word:             "a@example.com " + word,
		"Email = a@example.com\nPassword = " + word:          "a@example.com " + word,
		`{"login":"a1","password":"` + word + `"}`:           "a1 " + word,
		"password: " + word:                                  " " + word,
		"user: a password: " + word + " / password: other-1": " ",
		"See the program page for the account.":              " ",
		word:                                                 " " + word,
	} {
		if a := issuedAccount(db.ProgramCredential{ID: 4, Platform: "h1", PoolName: "app.example.com", Secret: text}); a.Login+" "+a.Secret != want || a.ID != -4 || a.Host != "app.example.com" {
			t.Errorf("%q = %q %q on %s", text, a.Login, a.Secret, a.Host)
		}
	}
	a := issuedAccount(db.ProgramCredential{ID: 5, Platform: "ywh", ProgramSlug: "acme-shop", ProgramTitle: "Acme Shop", PoolName: "Buyers", Login: "a", Secret: word})
	if a.Host != "Acme Shop" || a.Note != "The program hands it out: Buyers" {
		t.Errorf("%+v", a)
	}
	// The name of a set is a site only when it looks like one.
	for pool, want := range map[string]string{
		"https://app.example.com/login": "https://app.example.com/login: The program hands it out",
		"Sets for researchers":          "Acme Shop: The program hands it out: Sets for researchers",
		"Test app - example.com":        "Acme Shop: The program hands it out: Test app - example.com",
		"entered by hand":               "Acme Shop: The program hands it out",
	} {
		a := issuedAccount(db.ProgramCredential{ID: 6, Platform: "h1", ProgramSlug: "acme", ProgramTitle: "Acme Shop", PoolName: pool, Login: "a", Secret: word})
		if got := a.Host + ": " + a.Note; got != want {
			t.Errorf("%q is %q, want %q", pool, got, want)
		}
	}
}

// A sign-in of a program that was typed in without the name of a site is for the program.
func TestHuntTakesASignInEnteredByHand(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	for title, note := range map[string]string{"Acme": "", "acme.test": "CRM staging"} {
		id, _, err := upsertManualCredential(manualCredentialInput{Platform: "h1", ProgramSlug: "acme", ProgramTitle: title, PoolName: note, Login: "tester@example.com", Secret: "Fixture-" + strings.Repeat("h", 6)})
		if err != nil {
			t.Fatal(err)
		}
		code, _, raw := huntReq(t, "admin", "POST", "/api/hunt/engine/tasks", map[string]any{"platform": "h1", "handle": "acme", "test_account_ids": []int64{-id}})
		if title == "acme.test" { // reads like a site, and is neither in scope nor the program's name
			if code != 400 {
				t.Errorf("for %s: %d %s", title, code, raw)
			}
			continue
		}
		if got := fmt.Sprint(e.created[len(e.created)-1]["credentials"]); code != 201 || !strings.Contains(got, "domain:Acme note:Test account, role user. The program hands it out password:") {
			t.Errorf("%d %s, the hunt got %s", code, raw, got)
		}
	}
}

// The agents of a hunt know which accounts AutoAR has and the hunt was not given.
func TestHuntIsToldOfMoreAccounts(t *testing.T) {
	x := newRecordsTest(t)
	e := newFakeEngine(t)
	pass := "Fixture-" + strings.Repeat("m", 6)
	ids := map[string]int64{}
	for _, a := range []db.TargetTestAccount{
		{Host: "shop.example", Login: "one", Secret: pass, Program: "acme", Role: "attacker"}, {Host: "shop.example", Login: "two", Secret: pass + "2", Program: "acme", Platform: "hackerone", Role: "victim", Note: "owner of org 42"},
		{Host: "app.acme.example", Login: "namesake", Secret: pass, Program: "acme", Platform: "ywh"},
		{Host: "sso.elsewhere.test", Login: "far", Secret: pass, Program: "acme"}, {Host: "app.acme.example", Login: "bare", Program: "acme"}, {Host: "beta.example", Login: "beta", Secret: pass, Program: "beta"},
	} {
		id, _, err := db.SaveTargetTestAccount(a)
		if err != nil {
			t.Fatal(err)
		}
		ids[a.Login] = id
	}
	// The login of a set that the program hands out is no member's to see.
	if _, err := db.UpsertProgramCredential(db.ProgramCredential{Platform: "h1", ProgramSlug: "acme", AccountID: 3, PoolID: "1", PoolName: "app.acme.example", Status: db.CredStatusClaimed, Login: "handed@example.com", Secret: pass}); err != nil {
		t.Fatal(err)
	}
	for _, blind := range []bool{true, false} {
		code, _, raw := huntReq(t, "admin", "POST", "/api/hunt/engine/tasks", map[string]any{"platform": "h1", "handle": "acme", "blind": blind, "test_account_ids": []int64{ids["one"]}})
		if code != 201 {
			t.Fatalf("start: %d %s", code, raw)
		}
		about := fmt.Sprint(e.created[len(e.created)-1]["description"])
		if strings.Contains(about, "They are: two on shop.example; (handed out by the program) on app.acme.example; namesake on app.acme.example") == blind || strings.Contains(about, "handed@") || strings.Contains(about, "one on shop.example") || strings.Contains(about, "far on") || strings.Contains(about, "beta on") || strings.Contains(about, pass) || strings.Contains(about, "org 42") {
			t.Errorf("the text of the hunt: %s", about)
		}
	}
	hunt := x.hunt()
	e.tasks = []map[string]any{{"id": fmt.Sprint(hunt), "status": "running", "created_unix": time.Now().Unix()}}
	e.posts[fmt.Sprint(hunt)+"/credentials"] = []map[string]any{{"domain": "shop.example", "username": "one", "password": pass}}
	out, raw := x.look(hunt, "accounts", nil)
	if fmt.Sprint(out["accounts"]) != "[map[host:shop.example login:two role:victim] map[host:app.acme.example login:(handed out by the program) role:user] map[host:app.acme.example login:namesake role:user]]" || strings.Contains(raw, "Fixture-") {
		t.Errorf("looked up: %s", raw)
	}
	if out, raw := x.look(hunt, "accounts", map[string]any{"text": "attacker"}); out["total"] != 0.0 {
		t.Errorf("by word: %s", raw)
	}
}
