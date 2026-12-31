package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// quickTest prepares a database with the program Gamma, whose platform is not HackerOne, and
// lets no test reach a host or a model. The answers are what a test says.
func quickTest(t *testing.T) (look map[string]quickAnswer, say *string) {
	t.Helper()
	huntTestDB(t)
	return quickStubs(t)
}

func quickStubs(t *testing.T) (look map[string]quickAnswer, say *string) {
	t.Helper()
	quickTasks = quickTaskSet{ids: map[int64]bool{}, others: map[int64]bool{}}
	res, err := importPrograms([]importProgramInput{{Name: "Gamma", Handle: "gamma", Platform: "YesWeHack", URL: "https://yeswehack.com/programs/gamma",
		Scope: []importScopeInput{{Asset: "app.gamma.example", Type: "URL"}, {Asset: "*.gamma.example", Type: "WILDCARD"}}}}, "test")
	if err != nil || len(res) != 1 || res[0].Error != "" {
		t.Fatalf("import: %+v %v", res, err)
	}
	look, say = map[string]quickAnswer{}, new(string)
	oldLook, oldAsk, oldReady, oldTell := quickLook, quickAsk, quickReady, huntNotifyChannel
	t.Cleanup(func() { quickLook, quickAsk, quickReady, huntNotifyChannel = oldLook, oldAsk, oldReady, oldTell })
	quickLook = func(_ context.Context, target string) quickAnswer { return look[target] }
	quickAsk = func(context.Context, string, string) (string, error) {
		if *say == "" {
			return "", errors.New("no model")
		}
		return *say, nil
	}
	quickReady = func() string { return "" }
	huntNotifyChannel = func(string, utils.DiscordCard) {}
	return look, say
}

func quickSays(verdict string) string {
	return `Here: {"verdict":"` + verdict + `","reason":"The  facts say so."}`
}

// What AutoAR does with an address that a platform reports as new.
func TestQuickScopeCheck(t *testing.T) {
	look, say := quickTest(t)
	noticed := time.Now().AddDate(0, 0, 30)
	look["app.gamma.example"] = quickAnswer{answers: true, status: 200, title: "Shop"}
	hunt := func(target, platform, handle string) *db.QuickHunt {
		return &db.QuickHunt{ID: 1, Target: target, Kind: db.QuickScope, State: db.QuickChecking, Platform: platform, Handle: handle, Program: "Gamma", CreatedAt: noticed.Unix()}
	}
	check := func(h *db.QuickHunt, after time.Duration, state, reason string) {
		t.Helper()
		quickCheck(context.Background(), h, noticed.Add(after))
		if h.State != state || !strings.Contains(h.Reason, reason) {
			t.Errorf("%s: %s, %q, facts %+v", h.Target, h.State, h.Reason, h.Facts)
		}
	}
	// HackerOne counts as true.
	check(hunt("shop.example", "h1", "acme"), 0, db.QuickQueued, "HackerOne added it")

	*say = quickSays("new")
	h := hunt("app.gamma.example", "ywh", "gamma")
	check(h, time.Minute, db.QuickChecking, "read once more")
	if h.NextTry != noticed.Add(quickAgain).Unix() {
		t.Errorf("next look at %d", h.NextTry)
	}
	check(h, quickAgain, db.QuickQueued, "The facts say so.")

	*say = quickSays("unsure")
	check(hunt("app.gamma.example", "ywh", "gamma"), time.Hour, db.QuickWaiting, "The facts say so.")
	*say = quickSays("not_new")
	check(hunt("app.gamma.example", "ywh", "gamma"), time.Hour, db.QuickSkipped, "The facts say so.")
	*say = `{"verdict":"perhaps"}`
	check(hunt("app.gamma.example", "ywh", "gamma"), time.Hour, db.QuickWaiting, "gave no answer")

	// The AI's yes is not enough when something speaks against it.
	*say = quickSays("new")
	if err := db.NoteProgramAssets("bc|other", []string{"app.gamma.example"}, noticed.AddDate(0, -2, 0)); err != nil {
		t.Fatal(err)
	}
	check(hunt("app.gamma.example", "ywh", "gamma"), time.Hour, db.QuickWaiting, "Another program")

	// The program had it before, written another way.
	quickNoteScope(ProgramSummary{Platform: "ywh", Handle: "Gamma"}, []db.ScopeAsset{{Asset: "https://www.app.gamma.example/", Type: "web-application"}}, noticed.AddDate(0, -3, 0))
	check(hunt("app.gamma.example", "ywh", "gamma"), time.Hour, db.QuickSkipped, "Not new: YesWeHack has had this address")

	// A wildcard covered a host that AutoAR has known for long.
	if err := db.NoteProgramAssets("ywh|gamma", []string{"*.gamma.example"}, noticed.AddDate(0, -3, 0)); err != nil {
		t.Fatal(err)
	}
	look["pay.gamma.example"] = quickAnswer{answers: true, status: 200}
	check(hunt("pay.gamma.example", "ywh", "gamma"), time.Hour, db.QuickWaiting, "through *.gamma.example")
	if err := db.InsertSubdomain("gamma.example", "pay.gamma.example", true, "", "", 0, 0); err != nil {
		t.Fatal(err)
	}
	check(hunt("pay.gamma.example", "ywh", "gamma"), time.Hour, db.QuickSkipped, "in scope before through *.gamma.example")

	// Not in the scope that AutoAR reads, and nobody there.
	h = hunt("other.example", "ywh", "gamma")
	check(h, time.Hour, db.QuickChecking, "does not list it")
	check(h, 49*time.Hour, db.QuickSkipped, "Left alone after two days")
	h = hunt("quiet.gamma.example", "ywh", "gamma")
	check(h, time.Hour, db.QuickChecking, "Nothing answers there yet")
	check(h, 49*time.Hour, db.QuickSkipped, "Nothing answers there over HTTP")
	check(hunt("app.nobody.example", "ywh", "nobody"), time.Hour, db.QuickSkipped, "Import the program first")
}

// A program that AutoAR reads through HackAdvisor: a person starts its first hunt, which
// stores the program with the scope of that day.
func TestQuickRelayedProgram(t *testing.T) {
	look, say := quickTest(t)
	e := newFakeEngine(t)
	*say = quickSays("new")
	noticed := time.Now()
	look["new.delta.example"] = quickAnswer{answers: true, status: 200}
	scope, ok := ProgramSummary{Assets: []string{"https://new.delta.example/", "old.delta.example"}}, true
	was := quickRelayedScope
	quickRelayedScope = func(string) (ProgramSummary, bool) { return scope, ok }
	t.Cleanup(func() { quickRelayedScope = was })
	quickNotice(&db.QuickHunt{Target: "new.delta.example", Kind: db.QuickScope, State: db.QuickChecking, Platform: "ha", Handle: "4711", Program: "Delta (BI.ZONE)", ProgramURL: "https://example.com/delta"})
	h, err := db.QuickHuntOn("new.delta.example")
	if err != nil {
		t.Fatal(err)
	}
	quickCheck(context.Background(), h, noticed.Add(time.Hour))
	if h.State != db.QuickWaiting || !strings.Contains(h.Reason, "not its rules") {
		t.Fatalf("%s, %q", h.State, h.Reason)
	}
	quickSave(h, db.QuickChecking)
	if _, herr := decideQuickHunt(h.ID, true, "tester", huntengine.RoleMember); herr != nil {
		t.Fatal(herr.Message)
	}
	if err := quickRound(context.Background(), noticed); err != nil || len(e.created) != 1 {
		h, _ := db.GetQuickHunt(h.ID)
		t.Fatalf("%d hunts, %v, %+v", len(e.created), err, h)
	}
	// Its rules count as read from now on; an address that is gone from the list is left alone.
	next := &db.QuickHunt{Target: "old.delta.example", Kind: db.QuickScope, State: db.QuickChecking, Platform: "ha", Handle: "4711", CreatedAt: noticed.Unix()}
	look["old.delta.example"] = quickAnswer{answers: true, status: 200}
	if quickCheck(context.Background(), next, noticed.Add(time.Hour)); next.State != db.QuickQueued {
		t.Errorf("the next one: %s, %q", next.State, next.Reason)
	}
	scope.Assets, next.State = scope.Assets[:1], db.QuickChecking
	if quickCheck(context.Background(), next, noticed.Add(time.Hour)); next.State != db.QuickChecking || !strings.Contains(next.Reason, "does not list it") {
		t.Errorf("gone again: %s, %q", next.State, next.Reason)
	}
	ok = false
	if quickCheck(context.Background(), next, noticed.Add(49*time.Hour)); next.State != db.QuickSkipped {
		t.Errorf("no answer for two days: %s, %q", next.State, next.Reason)
	}
}

// Whether a host that AutoAR did not know came up lately.
func TestQuickSubdomainCheck(t *testing.T) {
	look, say := quickTest(t)
	*say = quickSays("new")
	now := time.Now()
	var sibling quickAnswer
	quickLook = func(_ context.Context, target string) quickAnswer {
		if a, ok := look[target]; ok {
			return a
		}
		return sibling
	}
	if err := db.InsertSubdomain("gamma.example", "new.gamma.example", true, "", "", 0, 0); err != nil {
		t.Fatal(err)
	}
	check := func(state, reason string) {
		t.Helper()
		h := &db.QuickHunt{ID: 2, Target: "new.gamma.example", Kind: db.QuickSubdomain, State: db.QuickChecking, Platform: "ywh", Handle: "gamma", CreatedAt: now.Unix()}
		quickCheck(context.Background(), h, now)
		if h.State != state || !strings.Contains(h.Reason, reason) {
			t.Errorf("%s, %q, facts %+v", h.State, h.Reason, h.Facts)
		}
	}
	look["new.gamma.example"] = quickAnswer{answers: true, status: 200, title: "Shop", size: 5000, certFrom: now.AddDate(0, 0, -3), certOwn: true}
	check(db.QuickQueued, "The facts say so.")
	sibling = quickAnswer{answers: true, status: 200, title: "Shop", size: 5012}
	check(db.QuickSkipped, "any name under gamma.example")
	sibling = quickAnswer{answers: true, status: 404, title: "Not found", size: 200}
	check(db.QuickQueued, "The facts say so.")
	look["new.gamma.example"] = quickAnswer{answers: true, status: 200, certFrom: now.AddDate(0, -4, 0), certOwn: true}
	check(db.QuickSkipped, "its own certificate is from")
}

// The scopes that AutoAR had stored before count as well.
func TestQuickRemembersStoredScopes(t *testing.T) {
	quickTest(t)
	quickRememberScopes() // the programs of the test are of today
	if h, err := db.ProgramAssetHistory("app.gamma.example"); err != nil || len(h) != 0 {
		t.Fatalf("the last day was taken: %+v %v", h, err)
	}
	if v, err := db.GetSetting("quick_hunts_history"); err != nil || v != "1" {
		t.Errorf("not marked as done: %q %v", v, err)
	}
}

func TestQuickLook(t *testing.T) {
	long := strings.Repeat("x", 300)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "tiny")
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprintf(w, "<html><title lang=en>\n Shop &amp; more \n %s</title>", long)
	}))
	defer srv.Close()
	oldURL, oldClient := retestValidateURL, quickClient
	retestValidateURL, quickClient = func(string) error { return nil }, func() *http.Client { return srv.Client() }
	t.Cleanup(func() { retestValidateURL, quickClient = oldURL, oldClient })
	a := quickLook(context.Background(), strings.TrimPrefix(srv.URL, "http://"))
	if !a.answers || a.status != 403 || a.server != "tiny" || !strings.HasPrefix(a.title, "Shop & more xxx") || len([]rune(a.title)) > 121 || a.certOwn {
		t.Errorf("%+v", a)
	}
	if got := a.says(); got != "HTTP 403, server tiny" {
		t.Errorf("says %q", got)
	}
}

// Only what a platform has just added is noticed, and only where it is wanted.
func TestQuickNoticesNewScope(t *testing.T) {
	quickTest(t)
	apDigestMu.Lock()
	apDigests, apDigestsReady = nil, false
	apDigestMu.Unlock()
	holdAutopilotPlanner(t)
	p := ProgramSummary{Platform: "ywh", Handle: "gamma", Name: "Gamma", Assets: []string{"app.gamma.example"}, AssetTypes: []string{"web-application"}}
	noted := func() string {
		t.Helper()
		list, err := db.QuickHuntsDue(db.QuickChecking, time.Now(), 100)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, h := range list {
			out = append(out, h.Target)
		}
		return strings.Join(out, " ")
	}
	add := func(asset, typ string) {
		p.Assets, p.AssetTypes = append(p.Assets, asset), append(p.AssetTypes, typ)
		scopeAutopilotObserve(p, true, true)
	}
	scopeAutopilotObserve(p, false, true)
	add("off.gamma.example", "web-application") // the switch is off
	if got := noted(); got != "" {
		t.Fatalf("noticed while switched off: %s", got)
	}
	if code, _, raw := huntReq(t, "admin", "PUT", "/api/hunt/engine/quick/settings", map[string]any{"scope": true}); code != 200 {
		t.Fatal(raw)
	}
	add("https://new.gamma.example/", "web-application")
	add("com.gamma.app", "mobile-application-android")
	add("*.gamma.test", "wildcard")
	if got := noted(); got != "new.gamma.example *.gamma.test" {
		t.Fatalf("noticed: %q", got)
	}
	if code, _, raw := huntReq(t, "admin", "PUT", "/api/hunt/engine/quick/settings", map[string]any{"skip": []string{"YWH Gamma"}}); code != 200 {
		t.Fatal(raw)
	}
	add("never.gamma.example", "web-application")
	if got := noted(); strings.Contains(got, "never") {
		t.Errorf("a program on the list was noticed: %s", got)
	}
	// Every address keeps the day it was first seen, those from before the switch too.
	for _, a := range []string{"app.gamma.example", "off.gamma.example", "never.gamma.example", "*.gamma.test"} {
		if h, err := db.ProgramAssetHistory(a); err != nil || len(h) != 1 || h[0].ProgramKey != "ywh|gamma" {
			t.Errorf("history of %s: %+v %v", a, h, err)
		}
	}
}

func TestQuickNoticesNewHosts(t *testing.T) {
	quickTest(t)
	now := time.Now()
	for _, name := range []string{"new.gamma.example", "gone.nobody.example"} {
		_, domain, _ := strings.Cut(name, ".")
		if err := db.InsertSubdomain(domain, name, true, "", "", 0, 0); err != nil {
			t.Fatal(err)
		}
	}
	seen := quickHosts{}
	if err := seen.notice(quickSettings{Since: now.Add(-time.Hour).Unix()}, now); err != nil {
		t.Fatal(err)
	}
	// The domains are as new as the names: that was the first look at them.
	if n, err := db.CountQuickHunts(); err != nil || n[db.QuickChecking] != 0 {
		t.Fatalf("noticed %v %v", n, err)
	}
}

// Quick hunts start one after the other, as many at once as wanted, and end with their hunt.
func TestQuickRound(t *testing.T) {
	quickTest(t)
	e := newFakeEngine(t)
	now := time.Now()
	mustCreateUser(t, "adm", "adm-pass-12", "admin")
	add := func(target, by string) *db.QuickHunt {
		t.Helper()
		h := &db.QuickHunt{Target: target, Kind: db.QuickSubdomain, State: db.QuickQueued, Platform: "ywh", Handle: "gamma", DecidedBy: by, DecideRole: huntengine.RoleAdmin}
		if ok, err := db.AddQuickHunt(h); err != nil || !ok {
			t.Fatal(ok, err)
		}
		return h
	}
	auto, asked, bad := add("app.gamma.example", ""), add("pay.gamma.example", "adm"), add("other.example", "adm")
	state := func(h *db.QuickHunt) *db.QuickHunt {
		t.Helper()
		got, err := db.GetQuickHunt(h.ID)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	round := func(hunts int) {
		t.Helper()
		if err := quickRound(context.Background(), now); err != nil {
			t.Fatal(err)
		}
		if len(e.created) != hunts {
			t.Fatalf("%d hunts, want %d", len(e.created), hunts)
		}
	}
	round(1) // the one a person asked for comes first
	if got := e.created[0]; got["name"] != "Quick run: pay.gamma.example" || got["started_by"] != "adm" || got["started_by_role"] != huntengine.RoleAdmin ||
		fmt.Sprint(got["timeout_seconds"]) != "0" && got["timeout_seconds"] != nil || !strings.Contains(fmt.Sprint(got["goal"]), "pay.gamma.example") {
		t.Errorf("the hunt: %v", got)
	}
	// It goes on after a bug, and has only its own address to cover.
	if got := e.created[0]; got["task_mode"] != "coverage" || got["coverage_profile"] != "web_api" || got["auto_open_hosts"] != nil || got["no_accounts"] != nil || got["turbo"] != false {
		t.Errorf("the mode of the hunt: %v", got)
	}
	var scope []string
	for _, g := range huntSent(e.created[0], "scope") {
		scope = append(scope, fmt.Sprint(g["kind"], " ", g["value"], " ", g["use"]))
	}
	if want := []string{"exact_host pay.gamma.example <nil>", "subdomain gamma.example reach"}; !slices.Equal(scope, want) {
		t.Errorf("the scope of the hunt: %q, want %q", scope, want)
	}
	run := state(asked)
	if run.State != db.QuickRunning || run.TaskID == 0 || fmt.Sprint(run.TaskID) != e.tasks[0]["id"] {
		t.Fatalf("running: %+v", run)
	}
	task := fmt.Sprint(run.TaskID)
	if p, m := quickHuntModel(task); p != quickProvider || m != quickModel {
		t.Errorf("model %s %s", p, m)
	}
	if p, _ := quickHuntModel("987654"); p != "" {
		t.Errorf("another hunt got %s", p)
	}
	if huntStartedByAdmin(task) {
		t.Error("a quick hunt may use the admin's own plan")
	}
	round(1)
	e.tasks[0]["findings"] = map[string]any{"high": 1, "low": 2}
	e.tasks[0]["planning"] = map[string]any{"state": "waiting"} // plans on when its workers are done
	round(1)
	e.tasks[0]["planning"] = map[string]any{"state": "needs_attention"} // leaves its place: the next one is out of scope, so the one after it starts
	round(2)
	if got := state(bad); got.State != db.QuickFailed || got.Reason == "" {
		t.Errorf("out of scope: %+v", got)
	}
	if got := state(asked); got.Findings.High != 1 || got.Findings.Low != 2 || got.State != db.QuickRunning {
		t.Errorf("waits for a person: %+v", got)
	}
	e.tasks[0]["planning"], e.tasks[0]["paused"] = nil, true // so does one that is paused
	next := add("new.gamma.example", "")
	e.tasks[1]["paused"] = true
	round(3)
	if got := state(next); got.State != db.QuickRunning {
		t.Errorf("after two that are paused: %+v", got)
	}
	e.tasks[1]["paused"] = false
	e.tasks[0]["paused"], e.tasks[0]["status"] = false, "done"
	round(3)
	if got := state(asked); got.State != db.QuickDone || got.EndedAt == 0 {
		t.Errorf("done: %+v", got)
	}
	if got := e.created[1]; got["started_by"] != "admin" || got["started_by_role"] != huntengine.RoleMember {
		t.Errorf("started by itself as %v %v", got["started_by"], got["started_by_role"])
	}
	e.tasks[1]["status"] = "failed"
	round(3)
	if got := state(auto); got.State != db.QuickFailed || !strings.Contains(got.Reason, "Open it") {
		t.Errorf("failed: %+v", got)
	}
}

// AutoAR was stopped between asking the engine for a hunt and noting its number.
func TestQuickRoundAfterARestart(t *testing.T) {
	quickTest(t)
	e := newFakeEngine(t)
	now := time.Now()
	started := now.Add(-time.Hour)
	add := func(target string) *db.QuickHunt {
		h := &db.QuickHunt{Target: target, Kind: db.QuickScope, State: db.QuickQueued, Platform: "ywh", Handle: "gamma"}
		if ok, err := db.AddQuickHunt(h); err != nil || !ok {
			t.Fatal(ok, err)
		}
		h.State, h.StartedAt = db.QuickRunning, started.Unix()
		quickSave(h, db.QuickQueued)
		return h
	}
	there, older, lost := add("app.gamma.example"), add("old.gamma.example"), add("pay.gamma.example")
	e.tasks = append(e.tasks, map[string]any{"id": "77", "name": quickName(there.Target), "status": "running", "created_unix": started.Unix() + 5},
		map[string]any{"id": "78", "name": "Quick hunt: old.gamma.example", "status": "running", "created_unix": started.Unix() + 5}) // as 7.32 named it
	quickReady = func() string { return "No key." }
	if err := quickRound(context.Background(), now); err != nil {
		t.Fatal(err)
	}
	if h, _ := db.GetQuickHunt(there.ID); h.TaskID != 77 || h.State != db.QuickRunning || !quickTasks.has("77") {
		t.Errorf("found again: %+v", h)
	}
	if h, _ := db.GetQuickHunt(older.ID); h.TaskID != 78 {
		t.Errorf("found under its old name: %+v", h)
	}
	if h, _ := db.GetQuickHunt(lost.ID); h.State != db.QuickQueued || h.StartedAt != 0 {
		t.Errorf("never started: %+v", h)
	}
}

// The engine's agents ask for a model before AutoAR has the number of their hunt.
func TestQuickTaskIsKnownInTime(t *testing.T) {
	quickTest(t)
	done, got := quickTasks.start(), make(chan bool)
	go func() { got <- quickTasks.has("12") }()
	select {
	case <-got:
		t.Fatal("it did not wait for the start")
	case <-time.After(50 * time.Millisecond):
	}
	done(12)
	if !<-got {
		t.Error("the quick hunt was taken for another one")
	}
	if quickTasks.has("13") || quickTasks.has("") || quickTasks.has("x") {
		t.Error("another hunt was taken for a quick one")
	}
}

func TestQuickHuntRoutes(t *testing.T) {
	_, say := quickTest(t)
	newFakeEngine(t)
	quickReady = func() string { return "Save the key." }
	const base = "/api/hunt/engine/quick"
	code, out, raw := huntReq(t, "member", "GET", base, nil)
	if set, _ := out["settings"].(map[string]any); code != 200 || set["subdomains"] != false || set["at_once"] != 1.0 || out["ready"] != "Save the key." ||
		!strings.Contains(raw, `"items":[]`) || !strings.Contains(raw, `"skip":[]`) || !strings.Contains(raw, `"waiting":0`) || strings.Contains(raw, "role") {
		t.Fatalf("empty: %d %s", code, raw)
	}
	for in, want := range map[string]string{`{"at_once":9}`: "between 1 and 4", `{"skip":["acme"]}`: `"acme" is not a program`, `{"at_once":"x"}`: "The settings are"} {
		if code, out, _ := huntReq(t, "admin", "PUT", base+"/settings", json.RawMessage(in)); code != 400 || !strings.Contains(fmt.Sprint(out["error"]), want) {
			t.Errorf("%s: %d %v", in, code, out)
		}
	}
	if code, out, raw := huntReq(t, "member", "PUT", base+"/settings", map[string]any{"subdomains": true, "at_once": 2, "skip": []string{"HackerOne  Acme", "h1 acme"}}); code != 200 ||
		out["subdomains"] != true || out["scope"] != false || out["by"] != "u-member" || fmt.Sprint(out["skip"]) != "[h1 acme]" {
		t.Errorf("settings: %d %s", code, raw)
	}
	if s := loadQuickSettings(); s.Role != huntengine.RoleMember || s.Since == 0 || !s.skips("hackerone", "ACME") {
		t.Errorf("stored: %+v", s)
	}
	for in, want := range map[string]string{
		`{"platform":"ywh","handle":"gamma"}`:                                   "Name the address",
		`{"platform":"ywh","handle":"gamma","target":"other.example"}`:          "other.example",
		`{"platform":"ywh","handle":"gamma","target":"https://github.com/a/b"}`: "cannot be hunted",
		`{"handle":"gamma","target":7}`:                                         "Send platform",
	} {
		if code, out, _ := huntReq(t, "member", "POST", base, json.RawMessage(in)); code < 400 || code > 499 || !strings.Contains(fmt.Sprint(out["error"]), want) {
			t.Errorf("%s: %d %v", in, code, out)
		}
	}
	add := map[string]any{"platform": "ywh", "handle": "gamma", "target": "https://app.gamma.example/"}
	code, out, raw = huntReq(t, "member", "POST", base, add)
	if code != 200 || out["id"] == nil || !strings.Contains(raw, "app.gamma.example is in the queue, but none can start yet. Save the key.") {
		t.Fatalf("add: %d %s", code, raw)
	}
	id := fmt.Sprint(out["id"])
	if code, _, raw := huntReq(t, "member", "POST", base, add); code != 409 || !strings.Contains(raw, "already that is queued") {
		t.Errorf("twice: %d %s", code, raw)
	}
	decide := func(id string, in any, code int, want string) {
		t.Helper()
		if got, _, raw := huntReq(t, "member", "POST", base+"/"+id+"/decide", in); got != code || !strings.Contains(raw, want) {
			t.Errorf("%v: %d %s", in, got, raw)
		}
	}
	yes, no := map[string]any{"hunt": true}, map[string]any{"hunt": false}
	decide(id, map[string]any{}, 400, "hunt: true")
	decide("999", yes, 404, "no quick run 999")
	decide(id, yes, 409, "in the queue already")
	decide(id, no, 200, "Skipped app.gamma.example.")
	decide(id, no, 409, "it is skipped")
	decide(id, yes, 200, "is in the queue")

	// One that waits for a person: in the bell, in the status, and in its own list only.
	*say = quickSays("unsure")
	h := &db.QuickHunt{Target: "pay.gamma.example", Kind: db.QuickSubdomain, State: db.QuickChecking, Platform: "ywh", Handle: "gamma", Program: "Gamma"}
	if _, err := db.AddQuickHunt(h); err != nil {
		t.Fatal(err)
	}
	quickLook = func(_ context.Context, target string) quickAnswer {
		return quickAnswer{answers: target == "pay.gamma.example", status: 200}
	}
	quickCheckRound(context.Background(), time.Now())
	if bell, _, err := db.ListNotifications(5); err != nil || len(bell) != 1 || bell[0].Link != quickPage || !strings.Contains(bell[0].Body, "pay.gamma.example (Gamma): The facts say so.") {
		t.Errorf("bell: %+v %v", bell, err)
	}
	if _, out, raw := huntReq(t, "member", "GET", "/api/hunt/engine/status", nil); out["quick_waiting"] != 1.0 {
		t.Errorf("status: %s", raw)
	}
	if _, out, raw := huntReq(t, "member", "GET", base+"?state=waiting", nil); out["total"] != 1.0 || !strings.Contains(raw, `"facts":[{"label"`) {
		t.Errorf("waiting: %s", raw)
	}
	if _, out, raw := huntReq(t, "member", "GET", base+"?q=gamma", nil); out["total"] != 1.0 || strings.Contains(raw, "pay.gamma.example") {
		t.Errorf("the rest: %s", raw)
	}
	if code, _, raw := huntReq(t, "member", "GET", base+"?state=what", nil); code != 400 || !strings.Contains(raw, "state is one of") {
		t.Errorf("state: %d %s", code, raw)
	}
}

func TestQuickHuntsOverMCP(t *testing.T) {
	r, admin := mcpTestSetup(t)
	_, member := mcpMemberIssue(t, "team")
	huntTestPrograms(t)
	quickStubs(t)
	newFakeEngine(t)
	call := huntMCPCaller(t, r)
	do := func(tok string, args map[string]any, want string) {
		t.Helper()
		if text, _ := call(tok, "hunt_runs", args); !strings.Contains(text, want) {
			t.Fatalf("%v: %s, want %q", args, text, want)
		}
	}
	do(admin, map[string]any{"action": "quick_settings", "new_subdomains": true, "at_once": 3, "never_on": []string{"h1 acme"}}, "done")
	if s := loadQuickSettings(); !s.Subdomains || s.Scope || s.AtOnce != 3 || !s.skips("h1", "acme") || s.Role != huntengine.RoleAdmin {
		t.Errorf("settings: %+v", s)
	}
	do(member, map[string]any{"action": "quick_start", "platform": "ywh", "handle": "gamma"}, "needs value")
	do(member, map[string]any{"action": "quick_start", "platform": "ywh", "handle": "gamma", "value": "app.gamma.example"}, "is in the queue")
	h, err := db.QuickHuntOn("app.gamma.example")
	if err != nil || h.DecidedBy != "mcp-member:team" || h.DecideRole != huntengine.RoleMember {
		t.Fatalf("%+v %v", h, err)
	}
	do(member, map[string]any{"action": "quick_decide", "item": h.ID, "enabled": false}, "Skipped")
	do(admin, map[string]any{"action": "quick_list", "state": "skipped"}, "app.gamma.example")
	do(admin, map[string]any{"action": "quick_list", "page": 2, "limit": 1}, "at_once")
}
