package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

func saveHuntSchedule(t *testing.T, actor string, admin bool, at, repeat, hunt string) *db.ScanSchedule {
	t.Helper()
	s := &db.ScanSchedule{}
	if err := saveSchedule(s, scheduleEdit{Endpoint: scheduleKindHunt, Payload: json.RawMessage(hunt), At: &at, Repeat: &repeat}, actor, admin); err != nil {
		t.Fatal(err)
	}
	return s
}

func scheduleNowOf(t *testing.T, id int64) scheduleView {
	t.Helper()
	s, err := db.GetScanSchedule(id)
	if err != nil || s == nil {
		t.Fatalf("schedule %d: %v", id, err)
	}
	return viewSchedule(s)
}

// A hunt starts at its time as the New hunt form would start it, and never next to the last
// one of the same schedule.
func TestScheduledHuntRuns(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	clock := scheduleClockAt(t, "2026-12-25T00:00:00Z")
	mustCreateUser(t, "adm", "adm-pass-12", "admin")
	s := saveHuntSchedule(t, "adm", true, "2026-12-26 03:00", "weekly", `{"platform":"h1","handle":"ACME","name":"Weekly  Acme","targets":["shop.example"],"goal":"Find an IDOR","timeout_seconds":5400,"blind":true,"made_up":1}`)
	if v := scheduleNowOf(t, s.ID); v.ScanType != "hunt" || v.Target != "Acme · shop.example" || v.Name != "Weekly Acme" || v.When != "every Saturday at 03:00" || strings.Contains(string(v.Body), "made_up") {
		t.Fatalf("shown as %+v, %s", v, v.Body)
	}
	at := func(when string, hunts int) scheduleView {
		t.Helper()
		clock(when)
		runDueSchedules()
		if len(e.created) != hunts {
			t.Fatalf("%s: %d hunts, want %d", when, len(e.created), hunts)
		}
		return scheduleNowOf(t, s.ID)
	}
	at("2026-12-26T02:59:00Z", 0)
	v := at("2026-12-26T03:00:10Z", 1)
	if got := e.created[0]; got["name"] != "Weekly Acme" || got["started_by"] != "adm" || got["started_by_role"] != huntengine.RoleAdmin || got["timeout_seconds"] != 5400.0 || !strings.Contains(fmt.Sprint(got["goal"]), "shop.example") {
		t.Errorf("the hunt: %v", got)
	}
	if len(v.LastScans) != 1 || v.LastScans[0] != e.tasks[0]["id"] || v.LastFailed || v.Runs != 1 {
		t.Errorf("after the first run: %+v", v.ScanSchedule)
	}
	// It runs, then it is paused: the next ones are left out.
	if v = at("2027-01-02T03:00:10Z", 1); !strings.HasPrefix(v.LastNote, "Left out 2 Jan 2027 03:00") || v.State != "on" {
		t.Errorf("next to a running one: %+v", v.ScanSchedule)
	}
	e.tasks[0]["paused"] = true
	at("2027-01-09T03:00:10Z", 1)
	// It ended, the admin is one no more.
	e.tasks[0]["paused"], e.tasks[0]["status"] = false, "timeout"
	u, err := db.GetUserByUsername("adm")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateUserRole(u.ID, "member"); err != nil {
		t.Fatal(err)
	}
	at("2027-01-16T03:00:10Z", 2)
	if got := e.created[1]["started_by_role"]; got != huntengine.RoleMember {
		t.Errorf("it starts as %v", got)
	}
	// A program that is paused by then.
	e.tasks[1]["status"] = "done"
	if err := db.SetSetting(programWatchPauseKeyV2, `{"programs":{"h1|acme":{"s":"paused"}}}`); err != nil {
		t.Fatal(err)
	}
	programPauseStatesInvalidate()
	if v = at("2027-01-23T03:00:10Z", 2); !v.LastFailed || !strings.Contains(v.LastNote, "paused right now") || v.State != "on" || len(v.LastScans) != 1 {
		t.Errorf("a paused program: %+v", v.ScanSchedule)
	}
	bell, _, err := db.ListNotifications(10)
	if err != nil || len(bell) != 1 || bell[0].Title != "Scheduled hunt did not start: Weekly Acme" {
		t.Errorf("bell: %+v %v", bell, err)
	}
}

// After an update the engine takes a while: a hunt that is due waits for it, but not all day.
func TestScheduledHuntWaitsForTheEngine(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	clock := scheduleClockAt(t, "2026-12-25T00:00:00Z")
	first := saveHuntSchedule(t, "alice", false, "2026-12-25 03:00", "once", `{"platform":"h1","handle":"acme"}`)
	second := saveHuntSchedule(t, "alice", false, "2026-12-25 05:00", "once", `{"platform":"h1","handle":"acme"}`)
	e.fail["/api/tasks"] = http.StatusServiceUnavailable
	clock("2026-12-25T03:00:10Z")
	runDueSchedules()
	if v := scheduleNowOf(t, first.ID); v.State != "on" || v.LastNote != "" {
		t.Fatalf("it did not wait: %+v", v.ScanSchedule)
	}
	delete(e.fail, "/api/tasks")
	clock("2026-12-25T03:10:00Z")
	runDueSchedules()
	if v := scheduleNowOf(t, first.ID); len(e.created) != 1 || v.State != "ended" || v.LastFailed {
		t.Fatalf("%d hunts, %+v", len(e.created), v.ScanSchedule)
	}
	e.fail["/api/tasks"] = http.StatusServiceUnavailable
	clock("2026-12-25T06:00:10Z")
	runDueSchedules()
	if v := scheduleNowOf(t, second.ID); len(e.created) != 1 || v.State != "ended" || !v.LastFailed {
		t.Fatalf("%d hunts, %+v", len(e.created), v.ScanSchedule)
	}
}

// What the New hunt form would refuse is refused when the schedule is saved, and so is what a
// schedule cannot keep.
func TestHuntScheduleRefusals(t *testing.T) {
	huntTestDB(t)
	newFakeEngine(t)
	scheduleClockAt(t, "2026-12-25T00:00:00Z")
	pass := "Fixture-" + strings.Repeat("s", 6)
	at := "03:00"
	for hunt, want := range map[string]string{
		`{}`:                                 "Choose a program",
		`{"platform":"h1","handle":"other"}`: "other",
		`{"platform":"h1","handle":"acme","targets":["shop.other.example"]}`:                                                       "shop.other.example",
		`{"platform":"h1","handle":"acme","test_account_ids":[99]}`:                                                                "Test account 99",
		`{"platform":"h1","handle":"acme","credentials":[{"domain":"shop.example","username":"buyer","password":"` + pass + `"}]}`: "keeps no passwords",
		`{"platform":"h1","handle":"acme","workers":99}`:                                                                           "Workers",
		`{"platform":"h1","handle":"acme","signups":true}`:                                                                         "sign",
		`{"targets":"x"}`: "not valid",
	} {
		err := saveSchedule(&db.ScanSchedule{}, scheduleEdit{Endpoint: scheduleKindHunt, Payload: json.RawMessage(hunt), At: &at}, "adm", true)
		if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), pass) {
			t.Errorf("%s: %v, want %q", strings.ReplaceAll(hunt, pass, "…"), err, want)
		}
	}
	yes := true
	if err := saveSchedule(&db.ScanSchedule{}, scheduleEdit{Endpoint: scheduleKindHunt, Payload: json.RawMessage(`{"platform":"h1","handle":"acme"}`), At: &at, Private: &yes}, "adm", true); err == nil || !strings.Contains(err.Error(), "private") {
		t.Errorf("a private one: %v", err)
	}
	t.Setenv(huntengine.URLEnv, "")
	if err := saveSchedule(&db.ScanSchedule{}, scheduleEdit{Endpoint: scheduleKindHunt, Payload: json.RawMessage(`{"platform":"h1","handle":"acme"}`), At: &at}, "adm", true); err == nil || !strings.Contains(err.Error(), "not set up") {
		t.Errorf("without an engine: %v", err)
	}
	if list, _ := db.ListScanSchedules(); len(list) != 0 {
		t.Errorf("%d schedules were kept", len(list))
	}
}

// The hunts' pages see only the schedules of hunts, and whoever runs one now runs it as themself.
func TestHuntScheduleRoutes(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	scheduleClockAt(t, "2026-12-25T00:00:00Z")
	fakeScheduledPorts(t)
	at := "03:00"
	ports := &db.ScanSchedule{}
	if err := saveSchedule(ports, scheduleEdit{Endpoint: routePorts, Payload: json.RawMessage(`{}`), At: &at}, "adm", true); err != nil {
		t.Fatal(err)
	}
	const path = "/api/hunt/engine/schedules"
	in := map[string]any{"at": "2026-12-26T03:00", "timezone": "Africa/Cairo", "repeat": "weekly", "payload": map[string]any{"platform": "h1", "handle": "acme", "name": "Acme"}}
	code, out, raw := huntReq(t, "admin", "POST", path, in)
	if code != http.StatusOK || out["kind"] != "hunt" || out["scan_type"] != "hunt" || out["next_run_at"] != float64(mustTime(t, "2026-12-26T01:00:00Z").Unix()) {
		t.Fatalf("%d %s", code, raw)
	}
	mine := fmt.Sprintf("%s/%v", path, out["id"])
	if _, out, raw := huntReq(t, "member", "GET", path, nil); len(out["schedules"].([]any)) != 1 || !strings.Contains(raw, `"program":"Acme"`) {
		t.Errorf("list: %s", raw)
	}
	for _, r := range [][2]string{{"PATCH", ""}, {"POST", "/run"}, {"DELETE", ""}} {
		if code, _, raw := huntReq(t, "admin", r[0], fmt.Sprintf("%s/%d%s", path, ports.ID, r[1]), map[string]any{}); code != http.StatusNotFound {
			t.Errorf("%s of a scan: %d %s", r[0], code, raw)
		}
	}
	if code, _, raw := huntReq(t, "admin", "PATCH", mine, map[string]any{"payload": map[string]any{"platform": "h1", "handle": "nobody"}}); code < 400 || !strings.Contains(raw, "nobody") {
		t.Errorf("an unknown program: %d %s", code, raw)
	}
	if code, _, raw := huntReq(t, "member", "POST", mine+"/run", nil); code != http.StatusOK || !strings.Contains(raw, "Started AutoAi run ") || len(e.created) != 1 || e.created[0]["started_by_role"] != huntengine.RoleMember || e.created[0]["started_by"] != "u-member" {
		t.Errorf("a member runs the admin's: %d %s %v", code, raw, e.created)
	}
	if v := scheduleNowOf(t, int64(out["id"].(float64))); v.RunRole != huntengine.RoleAdmin || v.State != "on" || v.Runs != 1 {
		t.Errorf("it is still the admin's: %+v", v.ScanSchedule)
	}
	if code, _, raw := huntReq(t, "member", "DELETE", mine, nil); code != http.StatusOK {
		t.Errorf("delete: %d %s", code, raw)
	}
	// The Scans page starts one the same way.
	r := gin.New()
	r.POST("/api/scan-schedules", func(c *gin.Context) { c.Set("auth_sub", "bob"); c.Set("auth_role", "member") }, apiCreateScanSchedule)
	w := httptest.NewRecorder()
	in["endpoint"] = "hunt"
	b, _ := json.Marshal(in)
	r.ServeHTTP(w, httptest.NewRequest("POST", "/api/scan-schedules", strings.NewReader(string(b))))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"created_by":"bob"`) {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}

// Agents schedule hunts with hunt_runs. The tool schedules shows them and can stop them.
func TestHuntSchedulesOverMCP(t *testing.T) {
	r, admin := mcpTestSetup(t)
	_, member := mcpMemberIssue(t, "team")
	huntTestPrograms(t)
	e := newFakeEngine(t)
	clock := scheduleClockAt(t, "2026-12-25T00:00:00Z")
	call := huntMCPCaller(t, r)
	do := func(tok, tool string, args map[string]any, want string) {
		t.Helper()
		if text, isErr := call(tok, tool, args); isErr || !strings.Contains(text, want) {
			t.Fatalf("%v: %s, want %q", args, text, want)
		}
	}
	refused := func(tok, tool string, args map[string]any, want string) {
		t.Helper()
		if text, isErr := call(tok, tool, args); !isErr || !strings.Contains(text, want) {
			t.Fatalf("%v was not refused with %q: %s", args, want, text)
		}
	}
	hunt := map[string]any{"platform": "h1", "handle": "acme", "goal": "Find an IDOR", "workers": "3", "timeout_minutes": 90}
	refused(member, "hunt_runs", map[string]any{"action": "schedule", "hunt": hunt}, "needs at")
	refused(member, "hunt_runs", map[string]any{"action": "schedule", "at": "03:00", "hunt": map[string]any{"platform": "h1", "handle": "acme", "nonsense": 1}}, `does not have "nonsense"`)
	do(member, "hunt_runs", map[string]any{"action": "schedule", "hunt": hunt, "at": "2026-12-26 03:00", "timezone": "Africa/Cairo", "repeat": "weekly"}, "schedule: done")
	list, _ := db.ListScanSchedules()
	if len(list) != 1 || list[0].RunAs != "mcp-member:team" || list[0].RunRole != huntengine.RoleMember {
		t.Fatalf("%+v", list)
	}
	id := list[0].ID
	do(member, "hunt_runs", map[string]any{"action": "schedules"}, "every Saturday at 03:00")
	do(admin, "schedules", map[string]any{"action": "list"}, `"type": "hunt"`)

	// An edit keeps what it does not name, of the time and of the form.
	do(member, "hunt_runs", map[string]any{"action": "schedule_edit", "item": id, "hunt": map[string]any{"goal": "Find an XSS"}}, "done")
	s, _ := db.GetScanSchedule(id)
	in, _ := readHuntSchedule(s.Body)
	if in.Goal != "Find an XSS" || in.Workers != 3 || in.TimeoutMinutes != 90 || s.Repeat != "weekly" || s.Timezone != "Africa/Cairo" || s.StartsAt != "2026-12-26T03:00" {
		t.Errorf("after the edit: %+v, %+v", s, in)
	}
	do(member, "hunt_runs", map[string]any{"action": "schedule_edit", "item": id, "enabled": false}, "done")
	if s, _ = db.GetScanSchedule(id); s.Enabled {
		t.Error("it is not paused")
	}
	for _, args := range []map[string]any{{"action": "resume"}, {"action": "run"}, {"action": "update", "at": "04:00"}} {
		args["id"] = float64(id)
		refused(admin, "schedules", args, "hunt_runs")
	}
	do(admin, "hunt_runs", map[string]any{"action": "schedule_edit", "item": id, "enabled": true}, "done")
	do(admin, "hunt_runs", map[string]any{"action": "schedule_run", "item": id}, "Started AutoAi run")
	if len(e.created) != 1 || e.created[0]["started_by"] != "mcp-admin" || e.created[0]["started_by_role"] != huntengine.RoleAdmin {
		t.Errorf("run now: %v", e.created)
	}
	e.tasks[0]["status"] = "done"
	clock("2026-12-26T01:00:10Z")
	runDueSchedules()
	if len(e.created) != 2 || e.created[1]["started_by"] != "mcp-admin" {
		t.Errorf("at its time: %v", e.created)
	}
	// The assistant inside AutoAR only reads hunts.
	if text, isErr := mcpToolText(t, mcpCallTool("hunt_runs", map[string]any{"action": "schedule_run", "item": float64(id)})); !isErr || !strings.Contains(text, "only reads AutoAi runs") {
		t.Errorf("the assistant: %s", text)
	}
	if text, isErr := mcpToolText(t, mcpCallTool("schedules", map[string]any{"action": "run", "id": float64(id)})); !isErr || !strings.Contains(text, "hunt_runs") {
		t.Errorf("the assistant: %s", text)
	}
	refused(member, "hunt_runs", map[string]any{"action": "schedule_delete", "item": id}, "needs confirm")
	do(member, "schedules", map[string]any{"action": "delete", "id": id, "confirm": fmt.Sprint(id)}, "The hunts it started stay")
}
