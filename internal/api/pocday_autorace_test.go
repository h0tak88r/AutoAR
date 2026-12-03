package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/aiagent"
	"github.com/h0tak88r/AutoAR/internal/brain"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/triage"
)

func resetAutoRace(t *testing.T) {
	t.Helper()
	pocdayAutoRaceMu.Lock()
	pocdayAutoRaceLast = time.Time{}
	pocdayAutoRaceMu.Unlock()
	t.Cleanup(func() {
		pocdayAutoRaceMu.Lock()
		pocdayAutoRaceLast = time.Time{}
		pocdayAutoRaceMu.Unlock()
	})
}

func trackPoC(t *testing.T, id, av string, cvss float64, pocAgo time.Duration) {
	t.Helper()
	if err := db.UpsertCVE(db.CVERecord{CVEID: id, Description: "test", CVSSScore: cvss, AttackVector: av, FirstSeenAt: time.Now().Unix()}); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkCVEPoC(id, cvss, "cve-daily-brief", "https://github.com/a/"+id, time.Now().Add(-pocAgo).Unix()); err != nil {
		t.Fatal(err)
	}
}

// The scheduled auto-race takes never-run PoC CVEs, newest PoC first, a batch
// per interval, only while the queue is idle — the daily-brief rows the radar
// never queued included.
func TestPocdayAutoRaceTick(t *testing.T) {
	f := setupPocday(t, nil, "", nil, 0)
	resetAutoRace(t)
	trackPoC(t, "CVE-2026-8001", "Network", 9.1, time.Hour)
	trackPoC(t, "CVE-2026-8002", "", 0, 2*time.Hour)
	trackPoC(t, "CVE-2026-8003", "Network", 8.0, 3*time.Hour)
	trackPoC(t, "CVE-2026-8004", "Network", 8.0, 4*time.Hour)
	trackPoC(t, "CVE-2026-8005", "Local", 9.8, time.Minute) // not reachable
	trackPoC(t, "CVE-2026-8006", "Network", 9.0, time.Minute)
	_ = db.SavePocdayRun(&db.PocdayRun{CVEID: "CVE-2026-8006", Status: pocdayNoTemplate}) // already tried

	now := time.Now().UTC()
	// A busy queue (fresh radar PoCs) goes first: nothing queued, and the
	// interval does not start.
	pocdayMu.Lock()
	pocdayQueue = append(pocdayQueue, pocdayJob{CVE: "CVE-2026-1"})
	pocdayMu.Unlock()
	if n := pocdayAutoRaceTick(now); n != 0 {
		t.Fatalf("queued %d while the PoC-day queue was busy", n)
	}
	pocdayMu.Lock()
	pocdayQueue = nil
	pocdayMu.Unlock()

	if n := pocdayAutoRaceTick(now); n != 3 {
		t.Fatalf("queued %d, want a batch of 3", n)
	}
	want := []string{"CVE-2026-8001:" + pocdayAutoRaceReason, "CVE-2026-8002:" + pocdayAutoRaceReason, "CVE-2026-8003:" + pocdayAutoRaceReason}
	if strings.Join(f.requeued, "|") != strings.Join(want, "|") {
		t.Fatalf("requeued: %v", f.requeued)
	}
	st := pocdayAutoRaceStatus()
	last := st["last"].(pocdayAutoRaceStats)
	if !st["enabled"].(bool) || last.Backlog != 1 || len(last.Queued) != 3 {
		t.Fatalf("stats: %+v", st)
	}
	if counts := st["poc_by_state"].(map[string]int); counts["never"] != 5 || counts["tried"] != 1 {
		t.Fatalf("counts: %v", counts)
	}
	// Once per interval.
	if n := pocdayAutoRaceTick(now.Add(10 * time.Minute)); n != 0 {
		t.Fatalf("second tick inside the interval queued %d", n)
	}
	if n := pocdayAutoRaceTick(now.Add(pocdayAutoRaceEvery + time.Minute)); n == 0 {
		t.Fatal("tick after the interval queued nothing")
	}
	// Switched off.
	resetAutoRace(t)
	_ = db.SetSetting("POCDAY_AUTORACE", "off")
	if n := pocdayAutoRaceTick(now.Add(2 * pocdayAutoRaceEvery)); n != 0 {
		t.Fatalf("queued %d with auto-race off", n)
	}
}

// When fewer than pocdayAIReserve AI template calls are left today, the
// backlog waits — the rest belongs to fresh PoCs.
func TestPocdayAutoRaceKeepsAIReserve(t *testing.T) {
	f := setupPocday(t, nil, "", nil, 0)
	resetAutoRace(t)
	t.Setenv(brain.ProviderEnv, "deepseek")
	t.Setenv("DEEPSEEK_API_KEY", "test-key")
	trackPoC(t, "CVE-2026-8101", "Network", 9.1, time.Hour)
	now := time.Now().UTC()
	_ = db.SetSetting("POCDAY_AI_DAILY_MAX", "20")
	_ = db.SetSetting(pocdayAIDailyKey, `{"day":"`+now.Format("2006-01-02")+`","calls":16}`)
	if n := pocdayAutoRaceTick(now); n != 0 || len(f.requeued) != 0 {
		t.Fatalf("raced into the AI reserve: %v", f.requeued)
	}
	if last := pocdayAutoRaceStatus()["last"].(pocdayAutoRaceStats); !strings.Contains(last.Paused, "16/20") || last.Backlog != 1 {
		t.Fatalf("paused stats: %+v", last)
	}
	resetAutoRace(t)
	_ = db.SetSetting(pocdayAIDailyKey, `{"day":"`+now.Format("2006-01-02")+`","calls":3}`)
	if n := pocdayAutoRaceTick(now); n != 1 {
		t.Fatalf("budget left, queued %d", n)
	}
}

// Backlog CVEs that never reach a host stay off Discord.
func TestPocdayAutoRaceIsQuietOnDeadEnds(t *testing.T) {
	f := setupPocday(t, nil, "PDCP: none; GitHub: none", nil, 0)
	trackPoC(t, "CVE-2026-8201", "Network", 9.1, time.Hour)
	pocdayProcess(pocdayJob{CVE: "CVE-2026-8201", Reason: pocdayAutoRaceReason})
	if run, _ := db.GetPocdayRun("CVE-2026-8201"); run == nil || run.Status != pocdayNoTemplate {
		t.Fatalf("run: %+v", run)
	}
	if len(f.notes) != 0 {
		t.Fatalf("auto-race dead end was announced: %v", f.notes)
	}
	// The same dead end from the radar is announced.
	trackPoC(t, "CVE-2026-8202", "Network", 9.1, time.Hour)
	pocdayProcess(pocdayJob{CVE: "CVE-2026-8202", Reason: "radar: github"})
	if len(f.notes) != 1 || !strings.Contains(f.notes[0], "no usable template yet") {
		t.Fatalf("radar dead end: %v", f.notes)
	}
}

func TestAPIListCVEsRunFilter(t *testing.T) {
	withTestSQLite(t)
	trackPoC(t, "CVE-2026-8301", "Network", 9.1, time.Hour)
	trackPoC(t, "CVE-2026-8302", "Network", 9.1, time.Hour)
	_ = db.SavePocdayRun(&db.PocdayRun{CVEID: "CVE-2026-8302", Status: pocdayDone, ScanID: "race-cve-2026-8302-1", Hits: 2})
	r := findingsRouter()
	r.GET("/api/cves", apiListCVEs)
	w, out := doJSON(r, http.MethodGet, "/api/cves?run=never", "")
	if w.Code != http.StatusOK || out["total"].(float64) != 1 {
		t.Fatalf("never: %d %s", w.Code, w.Body.String())
	}
	row := out["cves"].([]any)[0].(map[string]any)
	if row["cve_id"] != "CVE-2026-8301" || row["run_state"] != "never" {
		t.Fatalf("row: %v", row)
	}
	_, out = doJSON(r, http.MethodGet, "/api/cves?run=ran", "")
	if out["total"].(float64) != 1 || out["cves"].([]any)[0].(map[string]any)["run_state"] != "ran" {
		t.Fatalf("ran: %v", out)
	}
	_, out = doJSON(r, http.MethodGet, "/api/cves", "")
	if out["total"].(float64) != 2 {
		t.Fatalf("any: %v", out)
	}
	if w, _ := doJSON(r, http.MethodGet, "/api/cves?run=bogus", ""); w.Code != http.StatusBadRequest {
		t.Fatalf("bogus run filter: %d", w.Code)
	}
}

func TestPocdaySettingsToggles(t *testing.T) {
	withTestSQLite(t)
	resetAutoRace(t)
	r := findingsRouter()
	r.PUT("/api/pocday/settings", apiPocdaySettings)
	if w, out := doJSON(r, http.MethodPut, "/api/pocday/settings", `{"auto_race":false,"auto_validate":false}`); w.Code != http.StatusOK ||
		out["enabled"] != false || out["auto_validate"] != false {
		t.Fatalf("off: %d %v", w.Code, out)
	}
	if pocdayAutoRaceEnabled() || raceAutoValidateEnabled() {
		t.Fatal("switches still on")
	}
	pocdayAutoRaceMu.Lock()
	pocdayAutoRaceLast = time.Now()
	pocdayAutoRaceMu.Unlock()
	if w, out := doJSON(r, http.MethodPut, "/api/pocday/settings", `{"auto_race":true}`); w.Code != http.StatusOK || out["enabled"] != true {
		t.Fatalf("on: %d %v", w.Code, out)
	}
	pocdayAutoRaceMu.Lock()
	reset := pocdayAutoRaceLast.IsZero()
	pocdayAutoRaceMu.Unlock()
	if !reset {
		t.Fatal("switching auto-race on must not wait out the interval")
	}
	if w, _ := doJSON(r, http.MethodPut, "/api/pocday/settings", `{}`); w.Code != http.StatusBadRequest {
		t.Fatalf("empty body: %d", w.Code)
	}
}

// Race-pass findings are queued for the agent (highest severity first, at
// most raceValidateMaxPerScan, skipping validated/human-judged ones); a
// confirmed one gets a report saved on the finding and posted to the
// findings channel.
func TestRaceAutoValidateAndReport(t *testing.T) {
	withTestSQLite(t)
	t.Setenv(brain.ProviderEnv, "deepseek")
	t.Setenv("DEEPSEEK_API_KEY", "test-key")
	var mu sync.Mutex
	var briefs, notes []string
	var posted []*db.TriageRecord
	postErr := error(nil)
	oV, oN, oP := agentValidateFn, fvNotify, postFindingDiscord
	t.Cleanup(func() { agentValidateFn, fvNotify, postFindingDiscord = oV, oN, oP })
	agentValidateFn = func(session, brief string) (aiagent.Validation, []aiagent.LogEntry, error) {
		mu.Lock()
		briefs = append(briefs, brief)
		mu.Unlock()
		if strings.Contains(brief, "Critical RCE") {
			return aiagent.Validation{Verdict: "true_positive", Confidence: 90, Reportable: true, Severity: "critical",
				Summary: "Unauthenticated RCE confirmed with a benign id command.", Evidence: "uid=33(www-data)",
				Reproduction: "1. curl -sk 'https://zm1.acme.com/x?c=id'"}, []aiagent.LogEntry{{Step: 1}}, nil
		}
		return aiagent.Validation{Verdict: "false_positive", Confidence: 80, Summary: "Version is patched."}, nil, nil
	}
	fvNotify = func(m string) { mu.Lock(); notes = append(notes, m); mu.Unlock() }
	postFindingDiscord = func(_ context.Context, rec *db.TriageRecord, _ triage.Config) error {
		mu.Lock()
		defer mu.Unlock()
		posted = append(posted, rec)
		return postErr
	}

	scan := "race-cve-2026-8401-20261018040000"
	mk := func(title, host, sev, scanID string) *db.Finding {
		f := &db.Finding{Title: title, Host: host, Severity: sev, Status: "discovered", ScanID: scanID, CVE: "CVE-2026-8401",
			FKey: "fk-" + host + scanID, Module: "nuclei", TemplateID: "CVE-2026-8401", MatchedAt: "https://" + host + "/x"}
		if err := db.CreateFinding(f); err != nil {
			t.Fatal(err)
		}
		return f
	}
	crit := mk("Critical RCE", "zm1.acme.com", "critical", scan)
	for i, sev := range []string{"low", "low", "medium", "high", "high", "low"} {
		mk("hit", "h"+idStr(int64(i))+".acme.com", sev, scan)
	}
	done := mk("already validated", "v.acme.com", "critical", scan)
	_ = db.SaveFindingValidation(&db.FindingValidation{FindingID: done.ID, Status: "done", Verdict: "false_positive"})
	other := mk("other scan", "o.acme.com", "critical", "scan-123")

	if n := raceAutoValidate("scan-123"); n != 0 {
		t.Fatalf("non-race scan queued %d", n)
	}
	_ = db.SetSetting("POCDAY_AUTOVALIDATE", "off")
	if n := raceAutoValidate(scan); n != 0 {
		t.Fatalf("queued %d with auto-validate off", n)
	}
	_ = db.SetSetting("POCDAY_AUTOVALIDATE", "on")
	if n := raceAutoValidate(scan); n != raceValidateMaxPerScan {
		t.Fatalf("queued %d, want %d", n, raceValidateMaxPerScan)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		rows, _ := db.ListFindingValidations(50, "done")
		if len(rows) >= raceValidateMaxPerScan+1 { // + the pre-existing one
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("validations did not finish: %d", len(rows))
		}
		time.Sleep(20 * time.Millisecond)
	}
	if v, _ := db.GetFindingValidation(other.ID); v != nil {
		t.Fatal("finding of another scan validated")
	}
	if v, _ := db.GetFindingValidation(done.ID); v.Verdict != "false_positive" || v.SessionID != "" {
		t.Fatalf("existing validation redone: %+v", v)
	}
	mu.Lock()
	if !strings.Contains(briefs[0], "Critical RCE") {
		t.Fatalf("highest severity must go first: %v", briefs[0])
	}
	if len(posted) != 1 || posted[0].Verdict != "true_positive" || !strings.HasPrefix(posted[0].Title, "[agent] ") ||
		!strings.Contains(posted[0].ReportMD, "## Steps to Reproduce\n1. curl") || !strings.Contains(posted[0].ReportMD, "uid=33") {
		t.Fatalf("posted: %+v", posted)
	}
	if len(notes) != 0 {
		t.Fatalf("the monitor line is only a fallback: %v", notes)
	}
	mu.Unlock()
	if f, _ := db.GetFinding(crit.ID); !strings.Contains(f.ReportMD, "Validated by the AutoAR AI agent") {
		t.Fatalf("report not saved on the finding: %q", f.ReportMD)
	}

	// The findings channel is down: the monitor line still goes out.
	mu.Lock()
	postErr = errors.New("no findings webhook configured")
	mu.Unlock()
	again := mk("Critical RCE again", "zm2.acme.com", "critical", scan)
	enqueueFindingValidation(again.ID)
	deadline = time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		n := len(notes)
		mu.Unlock()
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no fallback notification")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Findings ingestion hands race scans to the auto-validation.
func TestTriageJobHandsRaceScansToValidation(t *testing.T) {
	withTestSQLite(t)
	var got []string
	o := raceAutoValidateFn
	t.Cleanup(func() { raceAutoValidateFn = o })
	raceAutoValidateFn = func(scanID string) int { got = append(got, scanID); return 0 }
	runTriageJob(triageJob{ScanID: "race-cve-2026-8501-20261018"})
	if len(got) != 1 || got[0] != "race-cve-2026-8501-20261018" {
		t.Fatalf("hook calls: %v", got)
	}
}

// "CVE race passes" in the Findings source filter.
func TestFindingsRaceSourceFilter(t *testing.T) {
	withTestSQLite(t)
	for _, f := range []*db.Finding{
		{Title: "race hit", Host: "a.acme.com", ScanID: "race-cve-2026-1-1", Module: "nuclei", FKey: "k1"},
		{Title: "sweep hit", Host: "b.acme.com", ScanID: "scan-9", Module: "nuclei", FKey: "k2"},
	} {
		if err := db.CreateFinding(f); err != nil {
			t.Fatal(err)
		}
	}
	rows, total, err := db.ListFindings(db.FindingFilter{Module: "race"})
	if err != nil || total != 1 || rows[0].Title != "race hit" {
		t.Fatalf("race filter: %d %v %v", total, rows, err)
	}
}
