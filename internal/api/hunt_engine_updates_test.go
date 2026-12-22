package api

import (
	"context"
	"database/sql"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

func huntUpdates(t *testing.T) {
	t.Helper()
	cl, err := huntengine.NewClient()
	if err != nil {
		t.Fatal(err)
	}
	if err := syncHuntUpdates(context.Background(), cl); err != nil {
		t.Fatal(err)
	}
}

func huntCells(t *testing.T) map[string]*db.HuntCoverage {
	t.Helper()
	list, _, err := db.ListHuntCoverage(db.HuntCoverageFilter{Limit: 500})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]*db.HuntCoverage{}
	for _, c := range list {
		out[c.Host+c.Area+" "+c.Class] = c
	}
	return out
}

func TestHuntCoverageSync(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	e.pending = []map[string]any{}
	huntTestAccount(t, "shop.example", "acme") // password "s3cret-pass"
	if err := db.SaveHuntEngineTask(db.HuntEngineTask{TaskID: 7, Platform: "h1", Handle: "acme", StartedBy: "me"}); err != nil {
		t.Fatal(err)
	}
	row := func(id int, surface, class, outcome, evidence, reason string, hosts ...string) map[string]any {
		return map[string]any{"id": id, "task_id": 7, "surface": surface, "risk_area": class, "actor": "unspecified",
			"outcome": outcome, "evidence": evidence, "reason": reason, "hosts": hosts}
	}
	secret := mustAccountSecret(t)
	e.coverage = []map[string]any{
		row(1, "GET https://shop.example/api/orders/17?full=1", "IDOR", "reported", "traffic 4", ""),
		row(2, "https://shop.example/api/orders/18", "idor", "no_issue_found", "fact 3", ""), // must not hide the bug
		row(3, "POST /api/login", "SQL Injection", "no_issue_found", "fact 5", "signed in with "+secret, "app.acme.example"),
		row(4, "/api/search", "xss", "no_issue_found", "", ""),             // no evidence, and no host
		row(5, "app.acme.example/search", "xss", "no_issue_found", "", ""), // no evidence
		row(6, "https://app.acme.example/pay", "race", "not_applicable", "", "no payments"),
		row(7, "https://app.acme.example/up", "file-upload", "needs_follow_up", "", "blocked by a WAF"),
		row(8, "https://elsewhere.test/x", "xss", "ruled_out", "fact 9", ""),
	}
	huntUpdates(t)
	cells := huntCells(t)
	for key, want := range map[string]string{
		"shop.example/api/orders/{id} idor": db.CoverageFinding,
		"app.acme.example/api/login sqli":   db.CoverageClean,
		"app.acme.example/search xss":       db.CoveragePartial,
		"app.acme.example/pay race":         db.CoverageSkipped,
		"app.acme.example/up file-upload":   db.CoveragePartial,
		"elsewhere.test/x xss":              db.CoverageClean,
	} {
		c := cells[key]
		if c == nil || c.Result != want {
			t.Errorf("%s: got %+v, want %s", key, c, want)
			continue
		}
		if c.Session != "hunt 7" || c.Source != "autoar-hunt" {
			t.Errorf("%s does not name its hunt: %+v", key, c)
		}
		if inProgram := c.Program == "acme"; inProgram != (c.Host != "elsewhere.test") {
			t.Errorf("%s: program %q", key, c.Program)
		}
	}
	if len(cells) != 6 {
		t.Errorf("%d cells, want 6: %v", len(cells), cells)
	}
	if c := cells["app.acme.example/api/login sqli"]; c != nil && strings.Contains(c.Detail, secret) {
		t.Error("the password of a test account is in the coverage")
	}
	// The next round starts after the last row, and nothing is counted twice.
	huntUpdates(t)
	if e.coverageAfter != 8 || huntCells(t)["app.acme.example/search xss"].Runs != 1 {
		t.Errorf("asked again from %d", e.coverageAfter)
	}
}

func TestHuntLeakedSecretsReachFoundSecrets(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	e.pending = nil
	if err := db.SaveHuntEngineTask(db.HuntEngineTask{TaskID: 7, Platform: "h1", Handle: "acme", StartedBy: "me"}); err != nil {
		t.Fatal(err)
	}
	e.secrets = []map[string]any{
		{"id": 1, "task_id": 7, "kind": "api_key", "name": "Key in app.js", "location": "https://shop.example/app.js", "secret": "leaked-value-1234"},
		{"id": 2, "task_id": 7, "kind": "token", "name": "", "location": "x", "secret": "no name, cannot be stored"},
	}
	huntUpdates(t)
	list, _, err := db.ListFoundSecrets(db.FoundSecretFilter{Limit: 10})
	if err != nil || len(list) != 1 {
		t.Fatalf("%v %v", list, err)
	}
	if s := list[0]; s.Host != "shop.example" || s.Program != "acme" || s.Session != "hunt 7" || s.Source != "autoar-hunt" || s.Status != db.SecretUnverified {
		t.Errorf("%+v", s)
	}
	huntUpdates(t)
	if v, _ := db.GetSetting(huntSecretsCursorKey); v != "2" {
		t.Errorf("cursor %q", v)
	}
}

// A database that is busy or away must not lose a leaked key: the next round
// brings it again.
func TestHuntLeakedSecretSurvivesADatabaseError(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	e.pending = nil
	if _, _, err := db.ListFoundSecrets(db.FoundSecretFilter{Limit: 1}); err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite", os.Getenv("DB_HOST"))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`ALTER TABLE found_secrets RENAME TO away`); err != nil {
		t.Fatal(err)
	}
	e.secrets = []map[string]any{{"id": 1, "task_id": 7, "kind": "api_key", "name": "Key in app.js", "location": "https://shop.example/app.js", "secret": "leaked-value-1234"}}
	cl, _ := huntengine.NewClient()
	err = syncHuntUpdates(context.Background(), cl)
	if err == nil {
		t.Error("the failure is not reported")
	} else if strings.Contains(err.Error(), "leaked-value") {
		t.Errorf("the error holds the value: %v", err)
	}
	if _, err := raw.Exec(`ALTER TABLE away RENAME TO found_secrets`); err != nil {
		t.Fatal(err)
	}
	huntUpdates(t)
	if list, _, err := db.ListFoundSecrets(db.FoundSecretFilter{Limit: 10}); err != nil || len(list) != 1 {
		t.Fatalf("%v %v", list, err)
	}
}

// Postgres takes no text with a NUL byte. Such a value is left out, and what
// comes after it still arrives.
func TestHuntLeakedSecretWithNULIsLeftOut(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	e.pending = nil
	e.secrets = []map[string]any{huntKey(1, "abc\x00defghi", "not_tried"), huntKey(2, "leaked-value-1234", "not_tried")}
	huntUpdates(t)
	list, _, err := db.ListFoundSecrets(db.FoundSecretFilter{Limit: 10})
	if err != nil || len(list) != 1 || list[0].Secret != "leaked-value-1234" {
		t.Fatalf("%d rows, %v", len(list), err)
	}
	if v, _ := db.GetSetting(huntSecretsCursorKey); v != "2" {
		t.Errorf("cursor %q", v)
	}
}

// A key or a test that cannot be stored must not keep a waiting hunt quiet.
func TestHuntWaitingIsAnnouncedWhenARowFails(t *testing.T) {
	for table, fill := range map[string]func(*fakeEngine){
		"found_secrets": func(e *fakeEngine) { e.secrets = []map[string]any{huntKey(1, "leaked-value-1234", "not_tried")} },
		"hunt_coverage": func(e *fakeEngine) {
			e.coverage = []map[string]any{{"id": 1, "task_id": 7, "surface": "https://shop.example/a", "risk_area": "xss", "outcome": "no_issue_found", "evidence": "fact 1"}}
		},
	} {
		t.Run(table, func(t *testing.T) {
			huntTestDB(t)
			e := newFakeEngine(t)
			e.pending = nil
			fill(e)
			e.questions = []map[string]any{{"id": "7-1", "task_id": 7, "task": "Hunt Acme", "intent_id": 9, "question": "Enter the SMS code"}}
			huntCells(t) // creates the tables
			if _, _, err := db.ListFoundSecrets(db.FoundSecretFilter{Limit: 1}); err != nil {
				t.Fatal(err)
			}
			raw, err := sql.Open("sqlite", os.Getenv("DB_HOST"))
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			if _, err := raw.Exec(`ALTER TABLE ` + table + ` RENAME TO away`); err != nil {
				t.Fatal(err)
			}
			cl, err := huntengine.NewClient()
			if err != nil {
				t.Fatal(err)
			}
			if err := syncHuntUpdates(context.Background(), cl); err == nil {
				t.Error("the failure is not reported")
			}
			if list, _, err := db.ListNotifications(10); err != nil || len(list) != 1 || !strings.Contains(list[0].Body, "Enter the SMS code") {
				t.Errorf("notices: %+v %v", list, err)
			}
		})
	}
}

func TestHuntFindingFillsCoverage(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	e.findings = []map[string]any{huntTestFinding(1)}
	huntSync(t)
	find := func() *db.HuntCoverage {
		for _, c := range huntCells(t) {
			return c
		}
		return nil
	}
	c := find()
	if c == nil || c.Result != db.CoverageFinding || c.Area == "" || strings.Contains(c.Area, "?") {
		t.Fatalf("a finding is not in the coverage: %+v", c)
	}
	e.findings[0]["status"] = "false_positive"
	huntSync(t)
	if c = find(); c.Result != db.CoverageClean {
		t.Fatalf("still %s after the finding was dismissed", c.Result)
	}
}

func TestHuntWaitingIsAnnouncedOnce(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	var sent []string
	old := huntNotifyChannel
	huntNotifyChannel = func(m string) { sent = append(sent, m) }
	t.Cleanup(func() { huntNotifyChannel = old })
	e.questions = []map[string]any{{"id": "7-1", "task_id": 7, "task": "Hunt Acme", "intent_id": 9, "question": "Enter the SMS code"}}
	huntUpdates(t)
	huntUpdates(t)
	if len(sent) != 2 || !strings.Contains(sent[0], "Hunt Acme: Enter the SMS code") || !strings.Contains(sent[1], "2 new, 2 open") {
		t.Fatalf("%q", sent)
	}
	list, _, err := db.ListNotifications(10)
	if err != nil || len(list) != 2 {
		t.Fatalf("%v %v", list, err)
	}
	for _, n := range list {
		if !strings.HasPrefix(n.Link, "/hunts/") {
			t.Errorf("link %s", n.Link)
		}
	}
	if !slices.ContainsFunc(list, func(n db.Notification) bool {
		return n.Link == "/hunts/function/tasks/detail/?id=7&tab=sessions&session=intent:9"
	}) {
		t.Errorf("no link to the session with the question: %+v", list)
	}
	e.questions = []map[string]any{{"id": "7-2", "task_id": 7, "task": "Hunt Acme", "question": "Solve the CAPTCHA"}}
	huntUpdates(t)
	if len(sent) != 3 || !strings.Contains(sent[2], "CAPTCHA") {
		t.Fatalf("a new question is not announced: %q", sent)
	}
	// Without a worker it is the hunt that waits, and its planner reads the answer.
	if list, _, _ = db.ListNotifications(1); len(list) != 1 || !strings.HasSuffix(list[0].Link, "?id=7&tab=sessions&session=main:0") {
		t.Errorf("link of a hunt that waits: %+v", list)
	}
}

func mustAccountSecret(t *testing.T) string {
	t.Helper()
	list, _, err := db.ListTargetTestAccounts(db.TestAccountFilter{Limit: 1})
	if err != nil || len(list) != 1 || len(list[0].Secret) < 6 {
		t.Fatalf("%v %v", list, err)
	}
	return list[0].Secret
}

// Two workers report one key under two names, the second one knows what it opens.
func TestHuntLeakedSecretIsOneRow(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	e.pending = nil
	key := func(id int, kind, location, reach, opened string) map[string]any {
		return map[string]any{"id": id, "task_id": 7, "kind": kind, "name": "Key " + kind, "location": location, "secret": "leaked-value-1234", "reach": reach, "opened": opened}
	}
	only := func() *db.FoundSecret {
		t.Helper()
		list, _, err := db.ListFoundSecrets(db.FoundSecretFilter{Limit: 10})
		if err != nil || len(list) != 1 {
			t.Fatalf("%d rows, %v", len(list), err)
		}
		return list[0]
	}
	e.secrets = []map[string]any{key(1, "api_key", "https://shop.example/app.js", "not_tried", "")}
	huntUpdates(t)
	if s := only(); s.Status != db.SecretUnverified || s.Access != huntReachUnknown {
		t.Errorf("%+v", s)
	}
	e.secrets = append(e.secrets, key(2, "token", "https://shop.example/config.json", "opens", "GET /v1/orders returned the orders of the shop"))
	huntUpdates(t)
	if s := only(); s.Status != db.SecretValid || !strings.Contains(s.Access, "orders of the shop") || s.Kind != "api_key" {
		t.Errorf("%+v", s)
	}
	// Later news does not take back what was shown.
	e.secrets = append(e.secrets, key(3, "other", "https://shop.example/app.js", "not_tried", ""))
	huntUpdates(t)
	if s := only(); s.Status != db.SecretValid || !strings.Contains(s.Access, "orders of the shop") {
		t.Errorf("%+v", s)
	}
}

// A cell says what was really sent, and the next hunt is not told to leave alone
// what was only read.
func TestHuntCoverageCarriesMethods(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	e.pending = []map[string]any{}
	if err := db.SaveHuntEngineTask(db.HuntEngineTask{TaskID: 7, Platform: "h1", Handle: "acme", StartedBy: "me"}); err != nil {
		t.Fatal(err)
	}
	id := 0
	row := func(surface, class, outcome, methods, missing string, accounts int) {
		id++
		e.coverage = append(e.coverage, map[string]any{"id": id, "task_id": 7, "surface": surface, "risk_area": class, "outcome": outcome,
			"evidence": "fact 1", "reason": "", "methods": methods, "missing": missing, "accounts": accounts})
	}
	row("https://shop.example/api/orders/{id}", "idor", "no_issue_found", "GET", "", 2)
	row("https://shop.example/api/tickets/{id}", "idor", "no_issue_found", "GET", "", 2)
	row("https://shop.example/api/tickets/9", "idor", "needs_follow_up", "GET", "GET PUT", 2) // the script was read later
	row("https://shop.example/api/notes/{id}", "idor", "no_issue_found", "GET PATCH", "", 2)
	row("https://shop.example/api/notes/{id}", "idor", "needs_follow_up", "GET", "PATCH", 1) // covers less
	row("https://shop.example/api/search", "xss", "no_issue_found", "GET", "POST", 0)
	row("shop.example /api/orgs/{org}/log", "bac", "no_issue_found", "GET POST", "", 2)
	huntUpdates(t)
	cells := huntCells(t)
	for key, want := range map[string][2]string{
		"shop.example/api/orders/{id} idor":               {db.CoverageClean, "Sent: GET, by 2 accounts."},
		"shop.example/api/tickets/{id} idor":              {db.CoveragePartial, "Sent: GET, by 2 accounts. Never sent: PUT."},
		"shop.example/api/notes/{id} idor":                {db.CoverageClean, "Sent: GET, PATCH, by 2 accounts."},
		"shop.example/api/search xss":                     {db.CoverageClean, "Sent: GET."},
		"shop.example/api/orgs/{id}/log " + huntWideClass: {db.CoverageClean, "Sent: GET, POST, by 2 accounts."},
	} {
		if c := cells[key]; c == nil || c.Result != want[0] || !strings.Contains(c.Detail, want[1]) {
			t.Errorf("%s: %+v, want %v", key, c, want)
		}
	}
	if len(cells) != 5 {
		t.Errorf("%d cells: %v", len(cells), cells)
	}
	p, err := loadHuntProgram("h1", "acme")
	if err != nil || p == nil {
		t.Fatal(p, err)
	}
	text := p.known(nil).brief("acme", false)
	clean, open, _ := strings.Cut(text, "Started before and not finished")
	for _, s := range []string{"idor on shop.example /api/orders/{id} (only GET sent)", "idor on shop.example /api/tickets/{id} (never sent: PUT)"} {
		if !strings.Contains(open, s) || strings.Contains(clean, s) {
			t.Errorf("not listed as open: %q in %s", s, text)
		}
	}
	for _, s := range []string{"/api/notes/{id}", "/api/search", "/api/orgs/{id}/log"} {
		if !strings.Contains(clean, s) || strings.Contains(open, s) {
			t.Errorf("not listed as clean: %q in %s", s, text)
		}
	}
	// Another hunt that does not know the PUT must not close the cell; one that sent it does.
	row("https://shop.example/api/tickets/{id}", "idor", "no_issue_found", "GET", "", 3)
	huntUpdates(t)
	if c := huntCells(t)["shop.example/api/tickets/{id} idor"]; c.Result != db.CoveragePartial || c.Missing != "PUT" {
		t.Errorf("closed by reads: %+v", c)
	}
	row("https://shop.example/api/tickets/{id}", "idor", "no_issue_found", "PUT", "", 2)
	huntUpdates(t)
	if c := huntCells(t)["shop.example/api/tickets/{id} idor"]; c.Result != db.CoverageClean || c.Missing != "" || c.Methods != "GET PUT" {
		t.Errorf("not closed by the write: %+v", c)
	}
}

// A key was refused at first and opens something later, in this hunt or the next
// one: the row must say so. What a person wrote about it stays.
func TestHuntRefusedSecretOpensLater(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	e.pending = nil
	key := func(id, task int, secret, reach, opened string) map[string]any {
		return map[string]any{"id": id, "task_id": task, "kind": "api_key", "name": "Key", "location": "https://shop.example/app.js", "secret": secret, "reach": reach, "opened": opened}
	}
	row := func(secret string) *db.FoundSecret {
		t.Helper()
		s, err := db.FoundSecretOnHost("shop.example", secret)
		if err != nil || s == nil {
			t.Fatal(s, err)
		}
		return s
	}
	e.secrets = []map[string]any{key(1, 7, "leaked-value-1234", "refused", ""), key(2, 7, "leaked-value-5678", "refused", "")}
	huntUpdates(t)
	checked, status := "Checked by hand: revoked.", db.SecretInvalid
	if err := db.UpdateFoundSecret(row("leaked-value-5678").ID, db.FoundSecretEdit{Status: &status, Access: &checked}); err != nil {
		t.Fatal(err)
	}
	e.secrets = append(e.secrets, key(3, 8, "leaked-value-1234", "opens", "GET /v1/orders returned the orders of the shop"),
		key(4, 8, "leaked-value-5678", "opens", "GET /v1/orders returned the orders of the shop"))
	huntUpdates(t)
	if s := row("leaked-value-1234"); s.Status != db.SecretValid || !strings.Contains(s.Access, "orders of the shop") {
		t.Errorf("a key that opens something is still %s: %s", s.Status, s.Access)
	}
	if s := row("leaked-value-5678"); s.Status != db.SecretInvalid || s.Access != checked {
		t.Errorf("a person's words are gone: %+v", s)
	}
}

// Two workers report the same route. One finding is proven, the other one is no
// bug: the route still has one.
func TestHuntRejectedFindingLeavesTheOtherOnesCoverage(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	huntCatchNotifications(t)
	real, wrong := huntTestFinding(1, "assets", huntAt("api/orders/7"), "traffic_count", 0), huntTestFinding(2, "assets", huntAt("api/orders/8"), "traffic_count", 0)
	huntVerify(real)
	e.findings = []map[string]any{real}
	huntSync(t)
	huntReject(wrong, "Not reported: the account's own order")
	e.findings = append(e.findings, wrong)
	huntSync(t)
	cells := huntCells(t)
	if len(cells) != 1 {
		t.Fatalf("%d cells", len(cells))
	}
	for _, c := range cells {
		if c.Result != db.CoverageFinding {
			t.Errorf("%s %s is %s: %s", c.Area, c.Class, c.Result, c.Detail)
		}
	}
	// With the last one gone it is clean.
	real["status"] = "false_positive"
	huntSync(t)
	for _, c := range huntCells(t) {
		if c.Result != db.CoverageClean {
			t.Errorf("%s %s is %s: %s", c.Area, c.Class, c.Result, c.Detail)
		}
	}
}

// huntKeyRound runs one round in which the engine sends these leaked values, and
// returns what the owner was told: the app's notices and the channel's messages.
func huntKeyRound(t *testing.T, e *fakeEngine, sent *[]string, secrets ...map[string]any) (app []db.Notification, channel []string) {
	t.Helper()
	before, _, err := db.ListNotifications(200)
	if err != nil {
		t.Fatal(err)
	}
	*sent = nil
	e.mu.Lock()
	e.secrets = secrets
	e.mu.Unlock()
	huntUpdates(t)
	after, _, err := db.ListNotifications(200)
	if err != nil {
		t.Fatal(err)
	}
	return after[:len(after)-len(before)], *sent
}

func huntKey(id int, secret, reach string) map[string]any {
	k := map[string]any{"id": id, "task_id": 7, "kind": "api_key", "name": "Key in main.js", "location": "https://shop.example/main.js",
		"secret": secret, "reach": reach}
	if reach == "opens" {
		k["opened"] = "Reads the orders of the shop"
	}
	return k
}

// A key that opens something is told once, in the app and on the channel, without
// its value: when it is found, or when a later hunt gets in with it.
func TestHuntKeyThatOpensSomethingIsToldOnce(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	e.pending = nil
	sent := huntCatchNotifications(t)
	t.Setenv("AUTOAR_PUBLIC_URL", "https://autoar.example")
	if err := db.SaveHuntEngineTask(db.HuntEngineTask{TaskID: 7, Platform: "h1", Handle: "acme", StartedBy: "me"}); err != nil {
		t.Fatal(err)
	}
	const key = "leaked-value-1234"

	if app, ch := huntKeyRound(t, e, sent, huntKey(1, key, ""), huntKey(2, "leaked-value-5678", "refused")); len(app)+len(ch) != 0 {
		t.Fatalf("told about keys that open nothing: %+v %q", app, ch)
	}
	app, ch := huntKeyRound(t, e, sent, huntKey(3, key, "opens"))
	if len(app) != 1 || len(ch) != 1 {
		t.Fatalf("a key opens something: %d notices, %d messages, want 1 and 1", len(app), len(ch))
	}
	const link = "/hunts/function/tasks/detail/?id=7"
	if n := app[0]; n.Kind != "leaked_key" || n.Link != link || !strings.Contains(n.Body, "shop.example") || !strings.Contains(n.Body, "Reads the orders of the shop") {
		t.Errorf("notice = %+v", n)
	}
	if !strings.Contains(ch[0], "https://autoar.example"+link) {
		t.Errorf("message = %q", ch[0])
	}
	if strings.Contains(app[0].Title+app[0].Body+ch[0], key) {
		t.Errorf("the message holds the value: %+v %q", app[0], ch[0])
	}

	// The same rows again, as after a new engine database, and the key on another host.
	again := huntKey(5, key, "opens")
	again["location"] = "https://www.acme.example/main.js"
	if app, ch := huntKeyRound(t, e, sent, huntKey(3, key, "opens"), huntKey(4, key, "opens"), again); len(app)+len(ch) != 0 {
		t.Errorf("told again: %+v %q", app, ch)
	}

	// Several at once are one message. Those of one hunt lead to it.
	many := make([]map[string]any, 0, 8)
	for i := range 8 {
		k := huntKey(10+i, "another-value-"+strconv.Itoa(i), "opens")
		k["name"] = "Key " + strconv.Itoa(i)
		many = append(many, k)
	}
	app, ch = huntKeyRound(t, e, sent, many...)
	if len(app) != 1 || len(ch) != 1 || !strings.Contains(app[0].Title, "8 keys") || app[0].Link != link || !strings.Contains(app[0].Body, "3 more") {
		t.Errorf("8 keys at once: %+v %q", app, ch)
	}
	other := huntKey(21, "a-third-value-1", "opens")
	other["task_id"] = 8
	if app, _ = huntKeyRound(t, e, sent, huntKey(20, "a-third-value-0", "opens"), other); len(app) != 1 || app[0].Link != "/hunts" {
		t.Errorf("keys of two hunts: %+v", app)
	}
}

// Rows from before this version are never announced, whatever the engine sends.
func TestHuntKeysFromBeforeAreNotTold(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	e.pending = nil
	sent := huntCatchNotifications(t)
	var rows []map[string]any
	for i, st := range []string{db.SecretValid, db.SecretValid, db.SecretReported, db.SecretRevoked} {
		value := "leaked-value-000" + strconv.Itoa(i)
		if _, _, err := db.AddFoundSecret(db.FoundSecret{Kind: "api_key", Name: "Old key", Host: "shop.example", Secret: value, Status: st,
			Access: "Reads the orders", Source: huntCoverageSource, Session: "hunt 7"}); err != nil {
			t.Fatal(err)
		}
		rows = append(rows, huntKey(i+1, value, "opens"))
	}
	if app, ch := huntKeyRound(t, e, sent, rows...); len(app)+len(ch) != 0 {
		t.Errorf("told about old rows: %+v %q", app, ch)
	}
}

// Somebody marked a key as refused that the hunt had not tried. A later hunt gets
// in with it: the row says so. A person's own words about it stay.
func TestHuntKeyMarkedRefusedOpensLater(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	e.pending = nil
	sent := huntCatchNotifications(t)
	huntKeyRound(t, e, sent, huntKey(1, "leaked-value-1234", ""))
	row, err := db.FoundSecretOnHost("shop.example", "leaked-value-1234")
	if err != nil || row == nil {
		t.Fatal(row, err)
	}
	refused := db.SecretInvalid
	if err := db.UpdateFoundSecret(row.ID, db.FoundSecretEdit{Status: &refused}); err != nil {
		t.Fatal(err)
	}
	app, ch := huntKeyRound(t, e, sent, huntKey(2, "leaked-value-1234", "opens"))
	if row, _ = db.GetFoundSecret(row.ID); row.Status != db.SecretValid || row.Access != "Reads the orders of the shop" {
		t.Errorf("status %q, access %q", row.Status, row.Access)
	}
	if len(app) != 1 || len(ch) != 1 {
		t.Errorf("%d notices, %d messages, want 1 and 1", len(app), len(ch))
	}
}

// What was stored before the database failed is told all the same: the next round
// finds the key as known.
func TestHuntKeyIsToldWhenTheRoundFails(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	e.pending = nil
	sent := huntCatchNotifications(t)
	e.mu.Lock()
	e.secrets = []map[string]any{huntKey(1, "leaked-value-1234", "opens")}
	e.fail["/api/intercept/pending"] = 500
	e.mu.Unlock()
	cl, err := huntengine.NewClient()
	if err != nil {
		t.Fatal(err)
	}
	if err := syncHuntUpdates(context.Background(), cl); err == nil {
		t.Fatal("the round was meant to fail")
	}
	if len(*sent) != 1 {
		t.Errorf("messages = %q, want one", *sent)
	}
}
