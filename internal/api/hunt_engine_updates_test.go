package api

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/db/dbtest"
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
		row(9, "https://app.acme.example/pdf", "ssrf", "no_issue_found", "looked at it", ""),
		row(10, "https://app.acme.example/csv", "ssrf", "reported", "a finding", ""),
	}
	e.coverage[8]["unproven"], e.coverage[9]["unproven"] = true, true // a hunt in coverage mode: no record shows them
	huntUpdates(t)
	cells := huntCells(t)
	for key, want := range map[string]string{
		"shop.example/api/orders/{id} idor": db.CoverageFinding,
		"app.acme.example/api/login sqli":   db.CoverageClean,
		"app.acme.example/search xss":       db.CoveragePartial,
		"app.acme.example/pay race":         db.CoverageSkipped,
		"app.acme.example/up file-upload":   db.CoveragePartial,
		"elsewhere.test/x xss":              db.CoverageClean,
		"app.acme.example/pdf ssrf":         db.CoveragePartial,
		"app.acme.example/csv ssrf":         db.CoveragePartial,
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
	if len(cells) != 8 {
		t.Errorf("%d cells, want 8: %v", len(cells), cells)
	}
	if c := cells["app.acme.example/api/login sqli"]; c != nil && strings.Contains(c.Detail, secret) {
		t.Error("the password of a test account is in the coverage")
	}
	// The next round starts after the last row, and nothing is counted twice.
	huntUpdates(t)
	if e.coverageAfter != 10 || huntCells(t)["app.acme.example/search xss"].Runs != 1 {
		t.Errorf("asked again from %d", e.coverageAfter)
	}
}

// An account and the texts that quote its password can come in one round.
func TestHuntUpdatesHideThePasswordOfANewAccount(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	sent := huntCatchNotifications(t)
	pass := "horse-battery-" + strings.Repeat("9", 2) // built at runtime: no real credential
	e.accounts = []map[string]any{huntSavedRow(7, "app.acme.example", "victim@example.com", pass, "", time.Now())}
	e.coverage = []map[string]any{{"id": 1, "task_id": 7, "surface": "https://app.acme.example/login", "risk_area": "sqli", "outcome": "no_issue_found",
		"actor": "victim@example.com / " + pass, "evidence": "signed in with " + pass, "reason": ""}}
	e.questions = []map[string]any{{"id": "7-1", "task_id": 7, "task": "Hunt Acme", "question": "Does " + pass + " still work?"}}
	huntUpdates(t)
	if c := huntCells(t)["app.acme.example/login sqli"]; c == nil || c.Detail != "Evidence: signed in with (hidden)\nTested as: victim@example.com / (hidden)" {
		t.Errorf("coverage: %+v", c)
	}
	if len(*sent) != 1 || !strings.Contains((*sent)[0], `Does \(hidden\) still work?`) {
		t.Errorf("told: %q", *sent)
	}
}

// huntSecret is a credential an agent wrote on an asset, as the engine sends it.
func huntSecret(task int, location, value string) map[string]any {
	return map[string]any{"task_id": task, "kind": "api_key", "location": location, "login": "", "secret": value}
}

// What an agent wrote on an asset is one row per value and host, told once, in one
// message, without its value.
func TestHuntLeakedSecretsReachFoundSecrets(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	sent := huntCatchNotifications(t)
	t.Setenv("AUTOAR_PUBLIC_URL", "https://autoar.example")
	if err := db.SaveHuntEngineTask(db.HuntEngineTask{TaskID: 7, Platform: "h1", Handle: "acme", StartedBy: "me"}); err != nil {
		t.Fatal(err)
	}
	rows := func() []*db.FoundSecret {
		t.Helper()
		list, _, err := db.ListFoundSecrets(db.FoundSecretFilter{Limit: 100})
		if err != nil {
			t.Fatal(err)
		}
		return list
	}
	const key, link = "leaked-value-1234", "/hunts/function/tasks/detail/?id=7"
	e.secrets = []map[string]any{huntSecret(7, "https://shop.example/app.js", key), huntSecret(7, "https://shop.example/config.json", key), huntSecret(7, "x", " ")}
	huntUpdates(t)
	if v, _ := db.GetSetting(huntSecretsCursorKey); v != "3" {
		t.Errorf("cursor %q", v)
	}
	if list := rows(); len(list) != 1 || list[0].Host != "shop.example" || list[0].Kind != "api_key" || list[0].Program != "acme" || list[0].Session != "hunt 7" ||
		list[0].Source != "autoar-hunt" || list[0].Status != db.SecretUnverified {
		t.Fatalf("rows = %+v", list)
	}
	app, _, err := db.ListNotifications(10)
	if err != nil || len(app) != 1 || len(*sent) != 1 {
		t.Fatalf("%d notices, %d messages, want 1 and 1 (%v)", len(app), len(*sent), err)
	}
	if n := app[0]; n.Kind != "leaked_key" || n.Link != link || n.Body != "api_key on shop.example" || !strings.Contains((*sent)[0], link) {
		t.Errorf("notice = %+v, message = %q", n, (*sent)[0])
	}
	if strings.Contains(app[0].Title+app[0].Body+(*sent)[0], key) {
		t.Error("the message holds the value")
	}

	// The asset was seen again: nothing new.
	huntUpdates(t)
	if len(rows()) != 1 || len(*sent) != 1 {
		t.Errorf("again: %d rows, %d messages", len(rows()), len(*sent))
	}

	// Several at once are one message. Those of several hunts lead to the list.
	e.secrets = nil
	for i := range 8 {
		e.secrets = append(e.secrets, huntSecret(7+i/7, "https://shop.example/app.js", "another-value-"+strconv.Itoa(i)))
	}
	huntUpdates(t)
	if app, _, _ = db.ListNotifications(1); len(*sent) != 2 || !strings.Contains(app[0].Title, "8 leaked secrets") || !strings.Contains(app[0].Body, "and 3 more") || app[0].Link != "/hunts" {
		t.Errorf("8 at once: %+v %q", app, *sent)
	}
}

// A database that is busy or away must not lose a leaked key: the next round
// brings it again.
func TestHuntLeakedSecretSurvivesADatabaseError(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	if _, _, err := db.ListFoundSecrets(db.FoundSecretFilter{Limit: 1}); err != nil {
		t.Fatal(err)
	}
	raw := dbtest.SQL(t)
	if _, err := raw.Exec(`ALTER TABLE found_secrets RENAME TO away`); err != nil {
		t.Fatal(err)
	}
	e.secrets = []map[string]any{huntSecret(7, "https://shop.example/app.js", "leaked-value-1234")}
	cl, _ := huntengine.NewClient()
	err := syncHuntUpdates(context.Background(), cl)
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

// A key or a test that cannot be stored must not keep a waiting hunt quiet.
func TestHuntWaitingIsAnnouncedWhenARowFails(t *testing.T) {
	for table, fill := range map[string]func(*fakeEngine){
		"found_secrets": func(e *fakeEngine) {
			e.secrets = []map[string]any{huntSecret(7, "https://shop.example/app.js", "leaked-value-1234")}
		},
		"hunt_coverage": func(e *fakeEngine) {
			e.coverage = []map[string]any{{"id": 1, "task_id": 7, "surface": "https://shop.example/a", "risk_area": "xss", "outcome": "no_issue_found", "evidence": "fact 1"}}
		},
	} {
		t.Run(table, func(t *testing.T) {
			huntTestDB(t)
			e := newFakeEngine(t)
			fill(e)
			e.questions = []map[string]any{{"id": "7-1", "task_id": 7, "task": "Hunt Acme", "intent_id": 9, "question": "Enter the SMS code"}}
			huntCells(t) // creates the tables
			if _, _, err := db.ListFoundSecrets(db.FoundSecretFilter{Limit: 1}); err != nil {
				t.Fatal(err)
			}
			raw := dbtest.SQL(t)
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

func mustAccountSecret(t *testing.T) string {
	t.Helper()
	list, _, err := db.ListTargetTestAccounts(db.TestAccountFilter{Limit: 1})
	if err != nil || len(list) != 1 || len(list[0].Secret) < 6 {
		t.Fatalf("%v %v", list, err)
	}
	return list[0].Secret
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
	huntReject(wrong, "the account's own order")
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

// What was stored before the round failed is told all the same: the next round finds
// it as known.
func TestHuntLeakedSecretIsToldWhenTheRoundFails(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	sent := huntCatchNotifications(t)
	e.secrets = []map[string]any{huntSecret(7, "https://shop.example/app.js", "leaked-value-1234")}
	e.brokenPage = 2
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

// "Clean" is what was tested. A worker that names a host and no path has not tested the host,
// a check that was blocked or cut has tested nothing yet, and neither has one that only met a
// block page.
func TestHuntCoverageIsCleanOnlyWhenTested(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	if err := db.SaveHuntEngineTask(db.HuntEngineTask{TaskID: 7, Platform: "h1", Handle: "acme", StartedBy: "me"}); err != nil {
		t.Fatal(err)
	}
	row := func(surface, class, check string, hosts ...string) {
		e.coverage = append(e.coverage, map[string]any{"id": len(e.coverage) + 1, "task_id": 7, "surface": surface, "risk_area": class,
			"outcome": "no_issue_found", "evidence": "fact 5", "check": check, "hosts": hosts})
	}
	row("app.acme.example price quotes (hotel, train, car)", "business-logic", "")
	row("https://app.acme.example/", "xss", "")
	row("GET https://app.acme.example/api/quotes/7 as a viewer", "idor", "")
	row("https://app.acme.example/api/token", "ssrf", "blocked")
	row("https://app.acme.example/api/import", "ssrf", "incomplete")
	row("app.acme.example with /opt/wordlists/api.txt", "route-discovery", "")
	row("GraphQL createAlertRule", "idor", "", "app.acme.example")
	row("https://edge.acme.example/api/quotes", "idor", "")
	row("https://few.acme.example/api/quotes", "idor", "")
	row("https://roles.acme.example/api/quotes", "idor", "")
	row("https://signin.acme.example/api/quotes", "idor", "")
	row("https://bot.acme.example/api/quotes", "idor", "")
	sent := func(host string, n, status, length int) {
		for range n {
			e.recorded = append(e.recorded, map[string]any{"id": "1-1", "method": "GET", "url": "https://" + host + "/x", "status": status, "resp_len": length})
		}
	}
	sent("edge.acme.example", 40, 403, 919)
	sent("few.acme.example", 5, 403, 919)
	sent("roles.acme.example", 250, 403, 40) // newest: a role that may read nothing here
	sent("roles.acme.example", 1, 200, 40)
	sent("signin.acme.example", 250, 403, 40) // and an application that asked for a session first
	sent("signin.acme.example", 1, 401, 30)
	for n := range 30 { // the number of the request stands in the page, and a longer name answers
		sent("bot.acme.example", 1, 403, 900+n%4)
		sent("api.bot.acme.example", 1, 200, 40)
	}
	huntUpdates(t)
	cells := huntCells(t)
	for key, want := range map[string]string{
		"app.acme.exampleprice quotes (hotel, train, car) business-logic": db.CoveragePartial,
		"app.acme.example xss":                                        db.CoveragePartial,
		"app.acme.example/api/quotes/{id} idor":                       db.CoverageClean,
		"app.acme.example/api/token ssrf":                             db.CoverageBlocked,
		"app.acme.example/api/import ssrf":                            db.CoveragePartial,
		"app.acme.examplewith /opt/wordlists/api.txt route-discovery": db.CoveragePartial,
		"app.acme.exampleGraphQL createAlertRule idor":                db.CoverageClean,
		"edge.acme.example/api/quotes idor":                           db.CoverageBlocked,
		"few.acme.example/api/quotes idor":                            db.CoverageClean,
		"roles.acme.example/api/quotes idor":                          db.CoverageClean,
		"signin.acme.example/api/quotes idor":                         db.CoverageClean,
		"bot.acme.example/api/quotes idor":                            db.CoverageBlocked,
	} {
		if c := cells[key]; c == nil || c.Result != want {
			t.Errorf("%s: got %+v, want %s", key, c, want)
		}
	}
	if c := cells["edge.acme.example/api/quotes idor"]; c != nil && (c.Reason != "waf" || !strings.Contains(c.Detail, "same refusal (403)")) {
		t.Errorf("the block page: %+v", c)
	}
	if len(cells) != 12 {
		t.Errorf("%d cells: %v", len(cells), cells)
	}
}
