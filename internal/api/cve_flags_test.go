package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// Per-CVE approval from the radar page, Approve all, and the false-positive
// flag: what each endpoint does to the approval gate, the PoC-day pipeline
// and the radar.

func flagRouter() *gin.Engine {
	r := approvalRouter()
	r.POST("/api/pocday/approve-all", apiPocdayApproveAll)
	r.POST("/api/pocday/:cve/run", apiPocdayRunNow)
	r.GET("/api/pocday/:cve", apiPocdayRun)
	r.POST("/api/cves/:id/flag", apiFlagCVE)
	r.DELETE("/api/cves/:id/flag", apiUnflagCVE)
	r.GET("/api/cves", apiListCVEs)
	return r
}

var flagTestHosts = []db.FingerprintHost{{Subdomain: "app.example.com", URL: "https://app.example.com"}}

// parkForApproval tracks a CVE and runs PoC-day on it until it waits for
// approval; it returns the run.
func parkForApproval(t *testing.T, cve string) *db.PocdayRun {
	t.Helper()
	trackCVE(t, cve, "Network", 9.1)
	pocdayProcess(pocdayJob{CVE: cve, Reason: "radar: github"})
	run, _ := db.GetPocdayRun(cve)
	if run == nil || run.Status != pocdayAwaiting || run.PendingSHA == "" {
		t.Fatalf("%s must wait for approval: %+v", cve, run)
	}
	return run
}

func waitingIDs() map[string]string {
	out := map[string]string{}
	for _, w := range pocdayApprovalWaiting() {
		out[w["cve_id"].(string)] = w["pending_sha"].(string)
	}
	return out
}

func listedCVEs(t *testing.T, r *gin.Engine, query string) (ids []string, flags map[string]any) {
	t.Helper()
	w, out := doJSON(r, http.MethodGet, "/api/cves"+query, "")
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/cves%s = %d %s", query, w.Code, w.Body.String())
	}
	rows, _ := out["cves"].([]any)
	for _, row := range rows {
		ids = append(ids, row.(map[string]any)["cve_id"].(string))
	}
	flags, _ = out["flags"].(map[string]any)
	return ids, flags
}

// A flagged CVE drops off the approval list and the radar table, cannot be
// approved or raced, and is never scanned; unflagged, it waits again with the
// same template, and approving it runs exactly that template.
func TestCVEFlagHoldsApprovalAndScans(t *testing.T) {
	f := setupPocday(t, approvalTemplate(""), "", flagTestHosts, 1)
	t.Setenv("CVE_SCAN_APPROVAL", "") // default: on
	run := parkForApproval(t, "CVE-2026-9101")
	r := flagRouter()

	if sha := waitingIDs()["CVE-2026-9101"]; sha != run.PendingSHA {
		t.Fatalf("the waiting list must carry the pending sha: %q vs %q", sha, run.PendingSHA)
	}

	// Bad input.
	if w, _ := doJSON(r, http.MethodPost, "/api/cves/CVE-2026-9101/flag", `{"kind":"maybe"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("unknown kind = %d", w.Code)
	}
	if w, _ := doJSON(r, http.MethodPost, "/api/cves/CVE-2026-0404/flag", `{}`); w.Code != http.StatusNotFound {
		t.Fatalf("untracked CVE = %d", w.Code)
	}

	// Flag it.
	w, out := doJSON(r, http.MethodPost, "/api/cves/CVE-2026-9101/flag", `{"kind":"false_positive","reason":"the PoC only reads a version banner"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("flag = %d %v", w.Code, out)
	}
	if fl, _ := out["flag"].(map[string]any); fl["kind"] != "false_positive" || fl["flagged_by"] == "" {
		t.Fatalf("flag body: %v", out)
	}
	if events, _ := db.ListAuditEvents(10, "", "cve.flag"); !auditHas(events, "cve.flag") {
		t.Fatalf("flag not audited: %+v", events)
	}
	if _, ok := waitingIDs()["CVE-2026-9101"]; ok {
		t.Fatal("a flagged CVE must leave the waiting list")
	}
	if ids, _ := listedCVEs(t, r, ""); len(ids) != 0 {
		t.Fatalf("the default table must hide flagged CVEs: %v", ids)
	}
	ids, flags := listedCVEs(t, r, "?flagged=only")
	if len(ids) != 1 || ids[0] != "CVE-2026-9101" || flags["CVE-2026-9101"] == nil {
		t.Fatalf("flagged=only: %v %v", ids, flags)
	}
	if ids, _ := listedCVEs(t, r, "?flagged=any&run=waiting"); len(ids) != 1 {
		t.Fatalf("run=waiting incl. flagged: %v", ids)
	}
	if w, _ := doJSON(r, http.MethodGet, "/api/cves?flagged=maybe", ""); w.Code != http.StatusBadRequest {
		t.Fatalf("bad flagged filter = %d", w.Code)
	}

	// Nothing starts it.
	if w, out := doJSON(r, http.MethodPost, "/api/pocday/CVE-2026-9101/approve", `{"sha":"`+run.PendingSHA+`"}`); w.Code != http.StatusConflict || !strings.Contains(out["error"].(string), "flagged") {
		t.Fatalf("approving a flagged CVE = %d %v", w.Code, out)
	}
	w, out = doJSON(r, http.MethodPost, "/api/pocday/approve-all", `{"items":[{"cve":"CVE-2026-9101","sha":"`+run.PendingSHA+`"}]}`)
	if w.Code != http.StatusOK || len(out["approved"].([]any)) != 0 || len(out["failed"].([]any)) != 1 {
		t.Fatalf("approve all with a flagged CVE = %d %v", w.Code, out)
	}
	if w, _ := doJSON(r, http.MethodPost, "/api/pocday/CVE-2026-9101/run", `{}`); w.Code != http.StatusConflict {
		t.Fatalf("racing a flagged CVE = %d", w.Code)
	}
	resolves := f.resolves
	pocdayProcess(pocdayJob{CVE: "CVE-2026-9101", Force: true, Reason: "MCP pocday_run"})
	if got, _ := db.GetPocdayRun("CVE-2026-9101"); got.Status != pocdayAwaiting || got.PendingSHA != run.PendingSHA || f.passSpec != nil || f.resolves != resolves {
		t.Fatalf("a flagged CVE must not be resolved or scanned, and keep its waiting template: %+v", got)
	}
	if res := mcpCallTool("pocday_run", map[string]any{"cve": "CVE-2026-9101"}); res["isError"] != true {
		t.Fatalf("MCP pocday_run must refuse a flagged CVE: %v", res)
	}
	if w, out := doJSON(r, http.MethodGet, "/api/pocday/CVE-2026-9101", ""); w.Code != http.StatusOK || out["flag"] == nil {
		t.Fatalf("the run detail must carry the flag: %d %v", w.Code, out)
	}

	// Unflag: it waits again, with the same template.
	w, out = doJSON(r, http.MethodDelete, "/api/cves/CVE-2026-9101/flag", "")
	if w.Code != http.StatusOK || out["unflagged"] != true {
		t.Fatalf("unflag = %d %v", w.Code, out)
	}
	if sha := waitingIDs()["CVE-2026-9101"]; sha != run.PendingSHA {
		t.Fatalf("unflagged, it must wait again with the same template: %q", sha)
	}
	if ids, _ := listedCVEs(t, r, ""); len(ids) != 1 {
		t.Fatalf("unflagged, it is listed again: %v", ids)
	}
	// Approving now runs exactly the template the gate was holding.
	w, out = doJSON(r, http.MethodPost, "/api/pocday/CVE-2026-9101/approve", `{"sha":"`+run.PendingSHA+`"}`)
	if w.Code != http.StatusAccepted || out["queued"] != true {
		t.Fatalf("approve = %d %v", w.Code, out)
	}
	waitPocdayStatus(t, "CVE-2026-9101", pocdayDone)
	waitPocdayIdle(t)
	f.mu.Lock()
	spec := f.passSpec
	f.mu.Unlock()
	if spec == nil || spec.Raw != goodAITemplate || len(spec.Hosts) != 1 || spec.Hosts[0] != "https://app.example.com" {
		t.Fatalf("the approved template must be what runs, on the hosts it waited for: %+v", spec)
	}
}

// Approve all approves every item pinned to the sha the page showed: a
// template that changed since is refused and keeps waiting; the others run.
func TestPocdayApproveAll(t *testing.T) {
	f := setupPocday(t, approvalTemplate(""), "", flagTestHosts, 0)
	t.Setenv("CVE_SCAN_APPROVAL", "")
	a := parkForApproval(t, "CVE-2026-9101")
	b := parkForApproval(t, "CVE-2026-9102")
	r := flagRouter()

	if w, _ := doJSON(r, http.MethodPost, "/api/pocday/approve-all", `{"items":[]}`); w.Code != http.StatusBadRequest {
		t.Fatalf("empty approve all = %d", w.Code)
	}
	body, _ := json.Marshal(map[string]any{"items": []map[string]string{
		{"cve": a.CVEID, "sha": a.PendingSHA},
		{"cve": b.CVEID, "sha": strings.Repeat("0", 64)}, // changed since the page loaded
		{"cve": "CVE-2026-0404", "sha": a.PendingSHA},    // no run
		{"cve": a.CVEID, "sha": a.PendingSHA},            // listed twice
	}})
	w, out := doJSON(r, http.MethodPost, "/api/pocday/approve-all", string(body))
	if w.Code != http.StatusOK {
		t.Fatalf("approve all = %d %v", w.Code, out)
	}
	approved, _ := out["approved"].([]any)
	failed, _ := out["failed"].([]any)
	if len(approved) != 1 || approved[0] != a.CVEID || len(failed) != 2 || out["queued"] != float64(1) {
		t.Fatalf("approve all result: %v", out)
	}
	waitPocdayStatus(t, a.CVEID, pocdayDone)
	waitPocdayIdle(t)
	if got, _ := db.GetPocdayRun(b.CVEID); got.Status != pocdayAwaiting || got.PendingSHA != b.PendingSHA {
		t.Fatalf("a refused item keeps waiting: %+v", got)
	}
	f.mu.Lock()
	spec := f.passSpec
	f.mu.Unlock()
	if spec == nil || spec.CVE != a.CVEID || spec.Raw != goodAITemplate {
		t.Fatalf("approved run spec: %+v", spec)
	}
	if got, _ := db.GetPocdayRun(a.CVEID); got.ApprovedSHA != a.PendingSHA || got.ApprovedBy == "" {
		t.Fatalf("approved run: %+v", got)
	}
	if _, ok := waitingIDs()[a.CVEID]; ok {
		t.Fatal("an approved CVE leaves the waiting list")
	}
}

// Housekeeping leaves flagged CVEs alone: no retries, no resumes, no
// catch-up from the PoC log, no deferred sweep. A run caught mid-pipeline is
// closed as skipped, and a flagged CVE without a run gets none.
func TestFlaggedCVEStopsPocdayHousekeeping(t *testing.T) {
	f := setupPocday(t, approvalTemplate(""), "", flagTestHosts, 0)
	now := time.Now().UTC()
	old := now.Add(-time.Hour).Unix()
	for _, id := range []string{"CVE-2026-9201", "CVE-2026-9202", "CVE-2026-9203", "CVE-2026-9204", "CVE-2026-9205", "CVE-2026-9206"} {
		trackCVE(t, id, "Network", 9.1)
	}
	for _, r := range []*db.PocdayRun{
		{CVEID: "CVE-2026-9201", Status: pocdayNoTemplate, QueuedAt: old, Attempts: 1}, // retry due, not flagged
		{CVEID: "CVE-2026-9202", Status: pocdayNoTemplate, QueuedAt: old, Attempts: 1}, // retry due, flagged
		{CVEID: "CVE-2026-9203", Status: pocdayQueued, QueuedAt: old},                  // lost on restart, flagged
	} {
		if err := db.SavePocdayRun(r); err != nil {
			t.Fatal(err)
		}
	}
	// PoC-log entries without a run: 9204 is caught up, flagged 9205 is not.
	seen := now.Add(-time.Hour).Format(time.RFC3339)
	logJSON, _ := json.Marshal([]pocScanLogEntry{{CVE: "CVE-2026-9204", SeenAt: seen}, {CVE: "CVE-2026-9205", SeenAt: seen}})
	if err := db.SetSetting(cveRadarPoCLogKey, string(logJSON)); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"CVE-2026-9202", "CVE-2026-9203", "CVE-2026-9205", "CVE-2026-9206"} {
		if _, err := db.FlagCVE(id, db.CVEFlagInvalid, "", "tester"); err != nil {
			t.Fatal(err)
		}
	}
	orig := pocdayNow
	t.Cleanup(func() { pocdayNow = orig })
	pocdayNow = func() time.Time { return now.Add(45 * time.Minute) }
	pocdayMaintain()
	got := strings.Join(f.requeued, " ")
	if !strings.Contains(got, "CVE-2026-9201:retry") || !strings.Contains(got, "CVE-2026-9204:catch-up") ||
		strings.Contains(got, "9202") || strings.Contains(got, "9203") || strings.Contains(got, "9205") {
		t.Fatalf("requeued: %v", f.requeued)
	}

	// A flagged run caught mid-pipeline is closed as skipped, with why.
	pocdayProcess(pocdayJob{CVE: "CVE-2026-9203", Reason: "resumed after restart"})
	if run, _ := db.GetPocdayRun("CVE-2026-9203"); run.Status != pocdaySkipped || !strings.Contains(run.Note, "flagged as not valid") {
		t.Fatalf("mid-pipeline flagged run: %+v", run)
	}
	// A flagged CVE without a run gets none, and nothing is resolved.
	pocdayProcess(pocdayJob{CVE: "CVE-2026-9206", Force: true})
	if run, _ := db.GetPocdayRun("CVE-2026-9206"); run != nil || f.resolves != 0 {
		t.Fatalf("a flagged CVE must not get a run: %+v (resolves %d)", run, f.resolves)
	}
	// The deferred full sweep waits while the CVE is flagged.
	sweep := &db.PocdayRun{CVEID: "CVE-2026-9202", Status: pocdayNoHosts, SweepPending: true, TemplatePath: "/nonexistent.yaml"}
	if pocdayLaunchDeferredSweep(sweep) || !sweep.SweepPending {
		t.Fatalf("a flagged CVE must not sweep, and its sweep stays pending: %+v", sweep)
	}
}

// The radar drops flagged CVEs from a cycle: a fresh one is marked seen with
// no PoC search, a pending one is dropped; the AI re-review skips them too.
func TestCVERadarDropsFlagged(t *testing.T) {
	fresh := []cveRadarItem{{ID: "CVE-2026-9301"}, {ID: "CVE-2026-9302"}}
	pending := []cveRadarPendingItem{{ID: "CVE-2026-9303"}, {ID: "CVE-2026-9304", Proof: "github: <https://github.com/example/poc>"}}
	flagged := map[string]bool{"CVE-2026-9302": true, "CVE-2026-9304": true}
	seen := map[string]bool{}
	f2, p2 := cveRadarDropFlagged(fresh, pending, flagged, seen)
	if len(f2) != 1 || f2[0].ID != "CVE-2026-9301" || len(p2) != 1 || p2[0].ID != "CVE-2026-9303" {
		t.Fatalf("kept: %+v %+v", f2, p2)
	}
	if !seen["CVE-2026-9302"] || seen["CVE-2026-9301"] {
		t.Fatalf("a flagged fresh CVE is marked seen, the others later: %v", seen)
	}
	if len(fresh) != 2 || fresh[1].ID != "CVE-2026-9302" {
		t.Fatalf("the input slice must not be rewritten: %+v", fresh)
	}
	if f3, p3 := cveRadarDropFlagged(fresh, pending, nil, seen); len(f3) != 2 || len(p3) != 2 {
		t.Fatal("no flags: nothing dropped")
	}

	withTestSQLite(t)
	trackCVE(t, "CVE-2026-9305", "Network", 9.8)
	trackCVE(t, "CVE-2026-9306", "Network", 9.8)
	if _, err := db.FlagCVE("CVE-2026-9306", db.CVEFlagFalsePositive, "fake PoC", "tester"); err != nil {
		t.Fatal(err)
	}
	rows, err := cveRereviewList()
	if err != nil || len(rows) != 1 || rows[0].CVEID != "CVE-2026-9305" {
		t.Fatalf("the re-review must skip flagged CVEs: %v %v", rows, err)
	}
	if set := flaggedCVESet(); !set["CVE-2026-9306"] || len(set) != 1 {
		t.Fatalf("flagged set: %v", set)
	}
}

// Members approve, reject, approve all, flag and unflag through the real
// auth middleware: none of it is Settings, Money or a secret.
func TestMemberApprovesAndFlagsCVEs(t *testing.T) {
	f := setupPocday(t, approvalTemplate(""), "", flagTestHosts, 0)
	env := newMemberPagesEnv(t)
	t.Setenv("CVE_SCAN_APPROVAL", "")
	for _, rt := range [][2]string{
		{"POST", "/api/pocday/:cve/approve"}, {"POST", "/api/pocday/:cve/reject"}, {"POST", "/api/pocday/approve-all"},
		{"POST", "/api/cves/:id/flag"}, {"DELETE", "/api/cves/:id/flag"}, {"GET", "/api/cves"},
	} {
		if memberAdminOnlyPath(rt[0], rt[1]) {
			t.Errorf("%s %s must be open to members", rt[0], rt[1])
		}
	}
	a := parkForApproval(t, "CVE-2026-9401")
	b := parkForApproval(t, "CVE-2026-9402")
	c := parkForApproval(t, "CVE-2026-9403")

	gin.SetMode(gin.TestMode)
	r := gin.New()
	g := r.Group("/api", supabaseJWTAuth())
	g.POST("/pocday/:cve/approve", apiPocdayApprove)
	g.POST("/pocday/:cve/reject", apiPocdayReject)
	g.POST("/pocday/approve-all", apiPocdayApproveAll)
	g.POST("/cves/:id/flag", apiFlagCVE)
	g.DELETE("/cves/:id/flag", apiUnflagCVE)

	if w := req(t, r, http.MethodPost, "/api/pocday/"+a.CVEID+"/approve", env.member, map[string]string{"sha": a.PendingSHA}); w.Code != http.StatusAccepted {
		t.Fatalf("member approve = %d %s", w.Code, w.Body.String())
	}
	waitPocdayStatus(t, a.CVEID, pocdayDone)
	waitPocdayIdle(t)
	if run, _ := db.GetPocdayRun(a.CVEID); run.ApprovedBy != "mbr" {
		t.Fatalf("approved by: %+v", run)
	}
	if w := req(t, r, http.MethodPost, "/api/pocday/"+b.CVEID+"/reject", env.member, map[string]string{"reason": "fake PoC"}); w.Code != http.StatusOK {
		t.Fatalf("member reject = %d %s", w.Code, w.Body.String())
	}
	if w := req(t, r, http.MethodPost, "/api/cves/"+c.CVEID+"/flag", env.member, map[string]string{"kind": "invalid"}); w.Code != http.StatusOK {
		t.Fatalf("member flag = %d %s", w.Code, w.Body.String())
	}
	if fl, _ := db.GetCVEFlag(c.CVEID); fl == nil || fl.FlaggedBy != "mbr" {
		t.Fatalf("flagged by: %+v", fl)
	}
	if w := req(t, r, http.MethodDelete, "/api/cves/"+c.CVEID+"/flag", env.member, nil); w.Code != http.StatusOK {
		t.Fatalf("member unflag = %d %s", w.Code, w.Body.String())
	}
	w := req(t, r, http.MethodPost, "/api/pocday/approve-all", env.member, map[string]any{"items": []map[string]string{{"cve": c.CVEID, "sha": c.PendingSHA}}})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"approved":["`+c.CVEID+`"]`) {
		t.Fatalf("member approve all = %d %s", w.Code, w.Body.String())
	}
	waitPocdayStatus(t, c.CVEID, pocdayDone)
	waitPocdayIdle(t)
	_ = f
}
