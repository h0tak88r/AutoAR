package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/scanner/nuclei"
)

func mustTime(t *testing.T, s string) time.Time {
	t.Helper()
	at, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatal(err)
	}
	return at
}

// scheduleClockAt sets the time the scheduler sees; the returned func moves it.
func scheduleClockAt(t *testing.T, s string) func(string) {
	t.Helper()
	was := scheduleNow
	t.Cleanup(func() { scheduleNow = was })
	set := func(s string) {
		at := mustTime(t, s)
		scheduleNow = func() time.Time { return at }
	}
	set(s)
	return set
}

// fakeScheduledPorts stands in for the port scan: it only writes the scan down.
func fakeScheduledPorts(t *testing.T) *[]string {
	t.Helper()
	bodies := &[]string{}
	was := scheduleRoutes[routePorts]
	t.Cleanup(func() { scheduleRoutes[routePorts] = was })
	scheduleRoutes[routePorts] = func(c *gin.Context) {
		raw, _ := c.GetRawData()
		*bodies = append(*bodies, currentUsername(c)+" "+string(raw))
		id := fmt.Sprintf("scan-ports-%d", len(*bodies))
		if err := db.CreateScan(&db.ScanRecord{ScanID: id, ScanType: "ports", Target: "example.com", Status: "running", StartedAt: time.Now()}); err != nil {
			t.Error(err)
		}
		c.JSON(http.StatusOK, gin.H{"scan_id": id})
	}
	return bodies
}

func TestScheduleNext(t *testing.T) {
	for _, c := range []struct{ starts, zone, repeat, after, want string }{
		{"2026-12-26T03:00", "UTC", "once", "2026-12-25T00:00:00Z", "2026-12-26T03:00:00Z"},
		{"2026-12-26T03:00", "UTC", "once", "2026-12-26T03:00:00Z", ""},
		{"2026-12-26T03:00", "Africa/Cairo", "daily", "2026-12-25T00:00:00Z", "2026-12-26T01:00:00Z"},
		{"2026-12-26T03:00", "Africa/Cairo", "daily", "2026-12-28T01:00:00Z", "2026-12-29T01:00:00Z"},
		{"2026-12-26T03:00", "UTC", "weekly", "2027-01-10T00:00:00Z", "2027-01-16T03:00:00Z"},
		{"2027-01-31T03:00", "UTC", "monthly", "2027-02-01T00:00:00Z", "2027-02-28T03:00:00Z"},
		{"2027-01-31T03:00", "UTC", "monthly", "2027-02-28T03:00:00Z", "2027-03-31T03:00:00Z"},
		{"2027-01-31T03:00", "UTC", "monthly", "2029-06-30T03:00:00Z", "2029-07-31T03:00:00Z"},
		// The clocks change in between: it stays 03:00 there.
		{"2027-03-27T03:00", "Europe/Berlin", "daily", "2027-03-27T12:00:00Z", "2027-03-28T01:00:00Z"},
		{"2026-10-01T03:00", "Europe/Berlin", "daily", "2026-10-25T02:00:00Z", "2026-10-26T02:00:00Z"},
	} {
		got, err := scheduleNext(&db.ScanSchedule{StartsAt: c.starts, Timezone: c.zone, Repeat: c.repeat}, mustTime(t, c.after))
		want := int64(0)
		if c.want != "" {
			want = mustTime(t, c.want).Unix()
		}
		if err != nil || got != want {
			t.Errorf("%s %s %s after %s = %s (%v), want %s", c.starts, c.zone, c.repeat, c.after, time.Unix(got, 0).UTC().Format(time.RFC3339), err, c.want)
		}
	}
}

func TestRepeatNext(t *testing.T) {
	for _, c := range []struct{ first, repeat, after, want string }{
		{"2026-12-28T09:00:00Z", "biweekly", "2026-12-28T09:00:00Z", "2027-01-11T09:00:00Z"},
		{"2026-12-28T09:00:00Z", "biweekly", "2027-02-01T00:00:00Z", "2027-02-08T09:00:00Z"},
		{"2026-11-30T09:00:00Z", "quarterly", "2026-12-01T00:00:00Z", "2027-02-28T09:00:00Z"},
		{"2026-11-30T09:00:00Z", "quarterly", "2027-02-28T09:00:00Z", "2027-05-30T09:00:00Z"},
		{"2028-02-29T09:00:00Z", "yearly", "2028-02-29T09:00:00Z", "2029-02-28T09:00:00Z"},
		{"2028-02-29T09:00:00Z", "yearly", "2031-12-31T00:00:00Z", "2032-02-29T09:00:00Z"},
	} {
		if got := repeatNext(mustTime(t, c.first), c.repeat, mustTime(t, c.after)); !got.Equal(mustTime(t, c.want)) {
			t.Errorf("%s from %s after %s = %s, want %s", c.repeat, c.first, c.after, got, c.want)
		}
	}
}

func TestScheduleStart(t *testing.T) {
	now := mustTime(t, "2026-12-25T02:30:00Z") // 04:30 in Cairo
	for at, want := range map[string]string{"05:00": "2026-12-25T05:00", "03:00": "2026-12-26T03:00", "2027-01-02 03:15": "2027-01-02T03:15"} {
		if got, tz, err := scheduleStart(at, "Africa/Cairo", now); err != nil || got != want || tz != "Africa/Cairo" {
			t.Errorf("%s = %s %s %v, want %s", at, got, tz, err, want)
		}
	}
	for _, bad := range [][2]string{{"tomorrow", "UTC"}, {"03:00", "Mars/Base"}, {"03:00", "Local"}, {"", "UTC"}} {
		if _, _, err := scheduleStart(bad[0], bad[1], now); err == nil {
			t.Errorf("%v was accepted", bad)
		}
	}
}

// A due schedule starts once, in the name of who saved it and with its title;
// it is left out while its last scan runs, and a missed run starts once.
func TestDueScheduleRuns(t *testing.T) {
	withTestDB(t)
	bodies := fakeScheduledPorts(t)
	clock := scheduleClockAt(t, "2026-12-25T00:00:00Z")
	str := func(s string) *string { return &s }
	s := &db.ScanSchedule{}
	if err := saveSchedule(s, scheduleEdit{Name: str("Nightly ports"), Endpoint: routePorts, Payload: json.RawMessage(`{"root":"example.com"}`), At: str("03:00"), Repeat: str("daily")}, "alice", false); err != nil {
		t.Fatal(err)
	}

	clock("2026-12-25T02:59:00Z")
	if runDueSchedules(); len(*bodies) != 0 {
		t.Fatalf("started early: %v", *bodies)
	}
	clock("2026-12-25T03:00:10Z")
	runDueSchedules()
	runDueSchedules()
	if len(*bodies) != 1 || !strings.HasPrefix((*bodies)[0], "alice ") || !strings.Contains((*bodies)[0], `"root":"example.com"`) {
		t.Fatalf("want one start as alice: %v", *bodies)
	}
	rec, err := db.GetScan("scan-ports-1")
	if err != nil || rec.Name != "Nightly ports" || rec.Description != "Scheduled: every day at 03:00" {
		t.Fatalf("scan title: %+v %v", rec, err)
	}

	clock("2026-12-26T03:00:10Z")
	runDueSchedules()
	got, _ := db.GetScanSchedule(s.ID)
	if len(*bodies) != 1 || !strings.Contains(got.LastNote, "still going") || got.Runs != 1 {
		t.Fatalf("a run beside the last one: %v %+v", *bodies, got)
	}

	if err := db.UpdateScanStatus("scan-ports-1", "completed"); err != nil {
		t.Fatal(err)
	}
	clock("2026-12-30T10:00:00Z") // AutoAR was down for days
	runDueSchedules()
	runDueSchedules()
	got, _ = db.GetScanSchedule(s.ID)
	if len(*bodies) != 2 || got.NextRunAt != mustTime(t, "2026-12-31T03:00:00Z").Unix() || got.LastNote != "" {
		t.Fatalf("missed runs: %v %+v", *bodies, got)
	}
}

func TestScheduleFailureIsShown(t *testing.T) {
	withTestDB(t)
	clock := scheduleClockAt(t, "2026-12-25T00:00:00Z")
	was := scheduleRoutes[routePorts]
	t.Cleanup(func() { scheduleRoutes[routePorts] = was })
	scheduleRoutes[routePorts] = func(c *gin.Context) { c.JSON(http.StatusConflict, gin.H{"error": "no live hosts"}) }
	at := "03:00"
	s := &db.ScanSchedule{}
	if err := saveSchedule(s, scheduleEdit{Endpoint: routePorts, Payload: json.RawMessage(`{}`), At: &at}, "alice", false); err != nil {
		t.Fatal(err)
	}
	clock("2026-12-25T03:00:10Z")
	runDueSchedules()
	v, _ := visibleSchedule(s.ID, true)
	if !v.LastFailed || v.LastNote != "no live hosts" || viewSchedule(v).State != "ended" {
		t.Fatalf("failure: %+v", v)
	}
	list, _, err := db.ListNotifications(10)
	if err != nil || len(list) != 1 || !strings.Contains(list[0].Title, "did not start") {
		t.Fatalf("bell: %+v %v", list, err)
	}
}

func TestScheduleRefusesWhatCannotStart(t *testing.T) {
	withTestDB(t)
	scheduleClockAt(t, "2026-12-25T00:00:00Z")
	for name, c := range map[string][3]string{
		"unknown scan":    {"/scan/nothing", `{"domain":"example.com"}`, "03:00"},
		"other endpoint":  {"/api/users", `{}`, "03:00"},
		"no target":       {"/scan/subdomains", `{}`, "03:00"},
		"bad target":      {"/scan/subdomains", `{"domain":"example.com; id"}`, "03:00"},
		"a key":           {"/scan/subdomains", `{"domain":"example.com","api_key":"x"}`, "03:00"},
		"no template":     {routeTemplate, `{"template":"cves/none.yaml"}`, "03:00"},
		"broken template": {routeTemplate, `{"template":"id: x\ninfo: ["}`, "03:00"},
		"not JSON":        {routePorts, `[1]`, "03:00"},
		"past":            {routePorts, `{}`, "2026-12-24 03:00"},
		"bad CVE":         {"cves", `{"cves":["CVE-1"]}`, "03:00"},
		"too many a run":  {"cves", `{"per_run":26}`, "03:00"},
	} {
		if err := saveSchedule(&db.ScanSchedule{}, scheduleEdit{Endpoint: c[0], Payload: json.RawMessage(c[1]), At: &c[2]}, "alice", false); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if list, _ := db.ListScanSchedules(); len(list) != 0 {
		t.Fatalf("refused schedules were stored: %d", len(list))
	}
}

// fakeCVESweeps records which CVEs a schedule starts; the ones in none have no template.
func fakeCVESweeps(t *testing.T, none map[string]error) *[]string {
	t.Helper()
	started := &[]string{}
	launch, tpl := scheduleCVELaunch, scheduleCVETemplate
	t.Cleanup(func() { scheduleCVELaunch, scheduleCVETemplate = launch, tpl })
	scheduleCVETemplate = func(cve string, _ map[string]string) (string, error) {
		return "id: " + cve + "\ninfo:\n  name: " + cve + " Example\n", none[cve]
	}
	scheduleCVELaunch = func(raw, name, actor string, targeted bool, webhook string) (string, string, error) {
		cve := strings.Fields(raw)[1]
		if cve == "CVE-2026-9199" {
			return "", "", fmt.Errorf("%w: no such field", nuclei.ErrTemplateRefused)
		}
		*started = append(*started, cve)
		id := "scan-" + cve
		return id, "", db.CreateScan(&db.ScanRecord{ScanID: id, ScanType: "nuclei", Target: "global-subdomains", Status: "completed", StartedAt: scheduleNow()})
	}
	return started
}

func radarCVE(t *testing.T, id, published, template string) {
	t.Helper()
	at := mustTime(t, published+"T00:00:00Z").Unix()
	if err := db.UpsertCVE(db.CVERecord{CVEID: id, CVSSScore: 9.8, AttackVector: "Network", PublishedAt: published, FirstSeenAt: at, TemplateStatus: template}); err != nil {
		t.Fatal(err)
	}
}

// "5 CVEs a day once they are 30 days old", here 2 a day.
func TestScheduleRadarCVEs(t *testing.T) {
	withTestDB(t)
	clock := scheduleClockAt(t, "2026-12-25T00:00:00Z")
	started := fakeCVESweeps(t, nil)
	radarCVE(t, "CVE-2026-9001", "2026-11-01", "merged")
	radarCVE(t, "CVE-2026-9002", "2026-11-10", "merged")
	radarCVE(t, "CVE-2026-9003", "2026-11-20", "merged")
	radarCVE(t, "CVE-2026-9004", "2026-11-27", "merged") // 30 days old on 27 December
	radarCVE(t, "CVE-2026-9005", "2026-11-05", "pr")     // nobody read that template
	radarCVE(t, "CVE-2026-9006", "2026-11-06", "merged")
	if _, err := db.RemoveCVEs([]string{"CVE-2026-9006"}, "", "alice"); err != nil {
		t.Fatal(err)
	}
	at, repeat := "03:00", "daily"
	s := &db.ScanSchedule{}
	if err := saveSchedule(s, scheduleEdit{Endpoint: "cves", Payload: json.RawMessage(`{"min_age_days":30,"per_run":2}`), At: &at, Repeat: &repeat}, "alice", false); err != nil {
		t.Fatal(err)
	}
	for _, day := range []struct{ now, want string }{
		{"2026-12-25T03:00:10Z", "CVE-2026-9003 CVE-2026-9002"},
		{"2026-12-26T03:00:10Z", "CVE-2026-9001"},
		{"2026-12-27T03:00:10Z", "CVE-2026-9004"},
		{"2026-12-28T03:00:10Z", ""},
	} {
		*started = nil
		clock(day.now)
		runDueSchedules()
		if got := strings.Join(*started, " "); got != day.want {
			v, _ := db.GetScanSchedule(s.ID)
			t.Fatalf("%s started %q, want %q (%s)", day.now, got, day.want, v.LastNote)
		}
	}
	rec, err := db.GetScan("scan-CVE-2026-9003")
	if err != nil || rec.Description != "Scheduled: every day at 03:00" {
		t.Fatalf("scan: %+v %v", rec, err)
	}
	if v, _ := db.GetScanSchedule(s.ID); v.NextRunAt == 0 || v.LastNote != "No new CVE to run" || len(v.LastScans) != 1 {
		t.Fatalf("schedule: %+v", v)
	}
}

// A list of CVEs ends by itself when each one ran or never can.
func TestScheduleListedCVEs(t *testing.T) {
	withTestDB(t)
	clock := scheduleClockAt(t, "2026-12-25T00:00:00Z")
	none := map[string]error{"CVE-2026-9102": errors.New("its template only reads the version"), "CVE-2026-9103": errNoCVETemplate}
	started := fakeCVESweeps(t, none)
	at, repeat := "03:00", "daily"
	s := &db.ScanSchedule{}
	if err := saveSchedule(s, scheduleEdit{Endpoint: "cves", Payload: json.RawMessage(`{"cves":["CVE-2026-9199","cve-2026-9101","CVE-2026-9102","CVE-2026-9103","CVE-2026-9101"]}`), At: &at, Repeat: &repeat}, "alice", false); err != nil {
		t.Fatal(err)
	}
	clock("2026-12-25T03:00:10Z")
	runDueSchedules()
	v, _ := db.GetScanSchedule(s.ID)
	if strings.Join(*started, " ") != "CVE-2026-9101" || v.NextRunAt == 0 ||
		!strings.Contains(v.LastNote, "CVE-2026-9102: its template only reads the version") || !strings.Contains(v.LastNote, "CVE-2026-9103: no official template yet") ||
		!strings.Contains(v.LastNote, "CVE-2026-9199: nuclei does not accept this template") {
		t.Fatalf("first day: %v %+v", *started, v)
	}
	delete(none, "CVE-2026-9103")
	clock("2026-12-26T03:00:10Z")
	runDueSchedules()
	v, _ = db.GetScanSchedule(s.ID)
	if strings.Join(*started, " ") != "CVE-2026-9101 CVE-2026-9103" || viewSchedule(v).State != "ended" {
		t.Fatalf("second day: %v %+v", *started, v)
	}
}

// A full disk is not the fault of the templates: no CVE is used up, and the next
// run takes the same ones.
func TestScheduleKeepsItsCVEsWhenTheCheckFails(t *testing.T) {
	for name, payload := range map[string]string{
		"all":    `{"per_run":1}`,
		"a list": `{"cves":["CVE-2026-9201","CVE-2026-9202"],"per_run":1}`,
	} {
		t.Run(name, func(t *testing.T) {
			withTestDB(t)
			clock := scheduleClockAt(t, "2026-12-25T00:00:00Z")
			started := fakeCVESweeps(t, nil)
			fake := scheduleCVELaunch
			scheduleCVELaunch = func(raw, name, actor string, targeted bool, webhook string) (string, string, error) {
				if err := checkTemplateLoads(goodAITemplate); err != nil {
					return "", "", err
				}
				return fake(raw, name, actor, targeted, webhook)
			}
			radarCVE(t, "CVE-2026-9201", "2026-11-02", "merged")
			radarCVE(t, "CVE-2026-9202", "2026-11-01", "merged")
			at, repeat := "03:00", "daily"
			s := &db.ScanSchedule{}
			if err := saveSchedule(s, scheduleEdit{Endpoint: "cves", Payload: json.RawMessage(payload), At: &at, Repeat: &repeat}, "alice", false); err != nil {
				t.Fatal(err)
			}
			tmp := os.TempDir()
			t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "gone"))
			clock("2026-12-25T03:00:10Z")
			runDueSchedules()
			v, _ := db.GetScanSchedule(s.ID)
			done, _ := db.ScanScheduleCVEsDone(s.ID)
			if len(*started)+len(done) != 0 || v.NextRunAt == 0 || !strings.Contains(v.LastNote, "could not be checked") {
				t.Fatalf("with a broken disk: started %v, done %v, %+v", *started, done, v)
			}
			t.Setenv("TMPDIR", tmp)
			clock("2026-12-26T03:00:10Z")
			runDueSchedules()
			if strings.Join(*started, " ") != "CVE-2026-9201" {
				v, _ := db.GetScanSchedule(s.ID)
				t.Fatalf("the night after: %v (%s)", *started, v.LastNote)
			}
		})
	}
}

// Members use schedules like admins do, but never see or make private ones.
func TestScheduleAccess(t *testing.T) {
	setupUsersTestDB(t)
	scheduleClockAt(t, "2026-12-25T00:00:00Z")
	bodies := fakeScheduledPorts(t)
	mustCreateUser(t, "adm", "adm-pass-12", "admin")
	mustCreateUser(t, "mbr", "mbr-pass-12", "member")
	admin, _ := issueLocalJWTWithRole("adm", "admin")
	member, _ := issueLocalJWTWithRole("mbr", "member")
	r := buildAuthEngine()
	g := r.Group("/api", supabaseJWTAuth())
	g.GET("/scan-schedules", apiListScanSchedules)
	g.POST("/scan-schedules", apiCreateScanSchedule)
	g.PATCH("/scan-schedules/:id", apiUpdateScanSchedule)
	g.POST("/scan-schedules/:id/run", apiRunScanScheduleNow)
	g.DELETE("/scan-schedules/:id", apiDeleteScanSchedule)

	add := func(tok string, private bool) (int, scheduleView) {
		w := req(t, r, http.MethodPost, "/api/scan-schedules", tok, map[string]any{"name": "Ports", "private": private, "endpoint": routePorts,
			"payload": map[string]any{"root": "example.com"}, "form": map[string]any{"type": "ports"}, "at": "2026-12-26T03:00", "timezone": "Africa/Cairo", "repeat": "weekly"})
		var v scheduleView
		_ = json.Unmarshal(w.Body.Bytes(), &v)
		return w.Code, v
	}
	if code, _ := add(member, true); code != http.StatusBadRequest {
		t.Fatalf("a member made a private schedule: %d", code)
	}
	code, open := add(member, false)
	if code != http.StatusOK || open.When != "every Saturday at 03:00" || open.ScanType != "ports" || open.Target != "example.com" || open.State != "on" || open.CreatedBy != "mbr" {
		t.Fatalf("member's schedule: %d %+v", code, open)
	}
	_, hidden := add(admin, true)
	ids := func(tok string) string {
		var out struct{ Schedules []scheduleView }
		_ = json.Unmarshal(req(t, r, http.MethodGet, "/api/scan-schedules", tok, nil).Body.Bytes(), &out)
		var l []string
		for _, v := range out.Schedules {
			l = append(l, fmt.Sprint(v.ID))
		}
		return strings.Join(l, " ")
	}
	if got := ids(member); got != fmt.Sprint(open.ID) {
		t.Fatalf("member sees %q", got)
	}
	if got := ids(admin); len(strings.Fields(got)) != 2 {
		t.Fatalf("admin sees %q", got)
	}
	path := fmt.Sprintf("/api/scan-schedules/%d", hidden.ID)
	for _, c := range [][2]string{{http.MethodPatch, path}, {http.MethodPost, path + "/run"}, {http.MethodDelete, path}} {
		if w := req(t, r, c[0], c[1], member, map[string]any{"enabled": false}); w.Code != http.StatusNotFound {
			t.Errorf("member %s %s = %d", c[0], c[1], w.Code)
		}
	}

	path = fmt.Sprintf("/api/scan-schedules/%d", open.ID)
	if w := req(t, r, http.MethodPatch, path, member, map[string]any{"enabled": false}); w.Code != 200 || !strings.Contains(w.Body.String(), `"state":"paused"`) {
		t.Fatalf("pause: %d %s", w.Code, w.Body)
	}
	if w := req(t, r, http.MethodPatch, path, admin, map[string]any{"enabled": true, "name": "Weekly ports"}); w.Code != 200 || !strings.Contains(w.Body.String(), `"state":"on"`) || !strings.Contains(w.Body.String(), "Weekly ports") {
		t.Fatalf("resume: %d %s", w.Code, w.Body)
	}
	if w := req(t, r, http.MethodPost, path+"/run", member, nil); w.Code != 200 || len(*bodies) != 1 || !strings.HasPrefix((*bodies)[0], "adm ") {
		t.Fatalf("run now: %d %s %v", w.Code, w.Body, *bodies)
	}
	if v, _ := db.GetScanSchedule(open.ID); v.NextRunAt != open.NextRunAt || v.Runs != 1 {
		t.Fatalf("run now moved the next run: %+v", v)
	}

	// The account that saved it last is closed: its scans stop.
	pauseSchedulesOf("adm")
	if v, _ := db.GetScanSchedule(open.ID); v.Enabled {
		t.Fatal("still on")
	}
	if w := req(t, r, http.MethodDelete, path, member, nil); w.Code != 200 || ids(member) != "" {
		t.Fatalf("delete: %d %q", w.Code, ids(member))
	}
}

func TestSchedulesOverMCP(t *testing.T) {
	r, adminTok := mcpTestSetup(t)
	scheduleClockAt(t, "2026-12-25T00:00:00Z")
	_, memberTok := mcpMemberIssue(t, "agent")
	call := func(tok string, args map[string]any) (string, bool) {
		_, out := mcpCall(t, r, tok, "tools/call", map[string]any{"name": "schedules", "arguments": args}, 1)
		return mcpRPCText(t, out)
	}
	ok := func(tok string, args map[string]any, want string) {
		t.Helper()
		if text, isErr := call(tok, args); isErr || !strings.Contains(text, want) {
			t.Fatalf("%v: %s, want %q", args, text, want)
		}
	}
	bad := func(tok string, args map[string]any, want string) {
		t.Helper()
		if text, isErr := call(tok, args); !isErr || !strings.Contains(text, want) {
			t.Fatalf("%v was not refused with %q: %s", args, want, text)
		}
	}
	ok(memberTok, map[string]any{"action": "add", "type": "cves", "min_age_days": 30, "per_run": 5, "at": "03:00", "repeat": "daily", "timezone": "Africa/Cairo"},
		"Added schedule 1: cves · new CVEs of the radar, from 30 days old, 5 a run, every day at 03:00 (Africa/Cairo). Next run 25 Dec 2026 03:00")
	ok(memberTok, map[string]any{"action": "add", "type": "subdomains", "target": "example.com", "at": "2026-12-27 01:00"}, "example.com, once, 27 Dec 2026 01:00 (UTC)")
	ok(adminTok, map[string]any{"action": "add", "type": "ports", "target": "example.org", "at": "01:00", "private": true, "name": "Quiet"}, "Added schedule 3")

	bad(memberTok, map[string]any{"action": "add", "type": "ports", "at": "01:00", "private": true}, "admin only")
	bad(memberTok, map[string]any{"action": "add", "type": "ports"}, "at is required")
	bad(memberTok, map[string]any{"action": "add", "at": "01:00"}, "type is required")
	bad(memberTok, map[string]any{"action": "add", "type": "nonsense", "target": "example.com", "at": "01:00"}, "")
	bad(memberTok, map[string]any{"action": "update", "id": 2, "target": "example.net"}, "give type")
	bad(memberTok, map[string]any{"action": "pause", "id": 3}, "not found")
	bad(memberTok, map[string]any{"action": "delete", "id": 3}, "not found")

	ok(memberTok, map[string]any{"action": "update", "id": 2, "repeat": "weekly", "name": "Weekly names"}, "every Sunday at 01:00")
	ok(memberTok, map[string]any{"action": "pause", "id": 2}, "Paused schedule 2")
	if text, _ := call(memberTok, map[string]any{"action": "list"}); strings.Contains(text, "Quiet") || !strings.Contains(text, "Weekly names") || !strings.Contains(text, `"state": "paused"`) {
		t.Fatalf("member's list: %s", text)
	}
	ok(adminTok, map[string]any{"action": "list"}, "Quiet")
	ok(memberTok, map[string]any{"action": "resume", "id": 2}, "Resumed schedule 2")
	bad(memberTok, map[string]any{"action": "delete", "id": 2}, "confirm")
	ok(memberTok, map[string]any{"action": "delete", "id": 2, "confirm": 2}, "Deleted schedule 2")
}

// Every scan the New scan window can start can be scheduled too.
func TestScheduleTakesEveryScanOfTheWindow(t *testing.T) {
	js, err := os.ReadFile("ui/pages/launch-wizard.js")
	if err != nil {
		t.Fatal(err)
	}
	src := string(js)
	n := 0
	for _, m := range regexp.MustCompile(`endpoint = '(/[a-z0-9/_-]*[a-z0-9_-])';`).FindAllStringSubmatch(src, -1) {
		if n++; scheduleHandler(m[1]) == nil {
			t.Errorf("%s cannot be scheduled", m[1])
		}
	}
	_, simple, _ := strings.Cut(src, "const simple = {")
	simple, _, _ = strings.Cut(simple, "};")
	for _, m := range regexp.MustCompile(`\['([a-z0-9-]+)', 'domain'\]`).FindAllStringSubmatch(simple, -1) {
		if n++; scheduleHandler("/scan/"+m[1]) == nil {
			t.Errorf("/scan/%s cannot be scheduled", m[1])
		}
	}
	if n < 25 {
		t.Fatalf("only %d scans found in the window: has its code changed?", n)
	}
	for scan, body := range map[string]string{
		"/scan/zerodays":      `{"domain":"example.com","cves":["CVE-2025-14847"]}`,
		"/scan/csp-gadget":    `{"all":true}`,
		"/scan/docker":        `{"domain":"","namespaces":"acme"}`,
		"/scan/s3":            `{"bucket":"acme-files"}`,
		"/scan/github":        `{"repo":"acme/shop"}`,
		"/scan/ffuf":          `{"target":"https://example.com/FUZZ","recursion":true}`,
		"/scan/subdomain_run": `{"subdomain":"api.example.com","skip_ffuf":true}`,
		"/scan/nuclei":        `{"domain":"example.com","mode":"cves"}`,
		routePipeline:         `{"collect_only":true}`,
		routePorts:            `{}`,
		routeDiscover:         `{"root":"example.com"}`,
	} {
		if err := checkScheduleScan(&db.ScanSchedule{Kind: scheduleKindRoute, Scan: scan, Body: json.RawMessage(body)}); err != nil {
			t.Errorf("%s %s: %v", scan, body, err)
		}
	}
}
