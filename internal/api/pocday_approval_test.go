package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/scanner/nuclei"
)

// The CVE-scan approval gate: nothing a public PoC produced runs until an
// admin approved that exact template.

func approvalTemplate(extra string) *pocdayTemplate {
	return &pocdayTemplate{Source: "github-pr", T: pdcpTemplate{ID: "CVE-2026-9101", Raw: goodAITemplate + extra,
		Tags: []string{"cve", "cve2026", "zoneminder"}}}
}

func approvalRouter() *gin.Engine {
	r := findingsRouter()
	r.POST("/api/pocday/:cve/approve", apiPocdayApprove)
	r.POST("/api/pocday/:cve/reject", apiPocdayReject)
	return r
}

func waitPocdayStatus(t *testing.T, cve, want string) *db.PocdayRun {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		run, _ := db.GetPocdayRun(cve)
		if run != nil && run.Status == want {
			return run
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s never reached %s: %+v", cve, want, run)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func waitPocdayIdle(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		pocdayMu.Lock()
		idle := !pocdayWorkerOn && pocdayCurrent == "" && len(pocdayQueue) == 0
		pocdayMu.Unlock()
		if idle {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("PoC-day worker still busy")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestPocdayApprovalParksRunUntilApproved(t *testing.T) {
	f := setupPocday(t, approvalTemplate(""), "", 1)
	t.Setenv("CVE_SCAN_APPROVAL", "") // default: on
	trackCVE(t, "CVE-2026-9101", "Network", 9.1)

	pocdayProcess(pocdayJob{CVE: "CVE-2026-9101", Reason: "radar: github"})
	run, _ := db.GetPocdayRun("CVE-2026-9101")
	if run.Status != pocdayAwaiting || len(f.sweeps) != 0 {
		t.Fatalf("must park before scanning: run=%+v sweeps=%+v", run, f.sweeps)
	}
	if run.PendingSHA != templateSHA(goodAITemplate) || run.ApprovedSHA != "" {
		t.Fatalf("pending sha: %+v", run)
	}
	if raw, err := os.ReadFile(run.TemplatePath); err != nil || string(raw) != goodAITemplate {
		t.Fatalf("the staged copy must be the template under review: %v", err)
	}
	if len(f.notes) != 1 || !strings.Contains(f.notes[0], "[APPROVE]") {
		t.Fatalf("approval alert: %v", f.notes)
	}
	if list, _, _ := db.ListNotifications(10); len(list) != 1 || list[0].Kind != "cve_approval" {
		t.Fatalf("bell notification: %+v", list)
	}
	// The radar re-queues it: still parked, not announced twice.
	pocdayProcess(pocdayJob{CVE: "CVE-2026-9101", Reason: "radar: github"})
	if run, _ = db.GetPocdayRun("CVE-2026-9101"); run.Status != pocdayAwaiting || len(f.sweeps) != 0 || len(f.notes) != 1 {
		t.Fatalf("re-queue: run=%+v notes=%v", run, f.notes)
	}
	// The pipeline housekeeping leaves it alone.
	pocdayMaintain()
	for _, r := range f.requeued {
		if strings.HasPrefix(r, "CVE-2026-9101:") {
			t.Fatalf("an awaiting run must not be re-queued: %v", f.requeued)
		}
	}

	r := approvalRouter()
	if w, _ := doJSON(r, http.MethodPost, "/api/pocday/CVE-2026-9101/approve", `{}`); w.Code != http.StatusBadRequest {
		t.Fatalf("approve without sha = %d", w.Code)
	}
	if w, _ := doJSON(r, http.MethodPost, "/api/pocday/CVE-2026-9101/approve", `{"sha":"deadbeef"}`); w.Code != http.StatusConflict {
		t.Fatalf("approve with a stale sha = %d", w.Code)
	}
	if run, _ = db.GetPocdayRun("CVE-2026-9101"); run.Status != pocdayAwaiting || len(f.sweeps) != 0 {
		t.Fatalf("a refused approval must change nothing: %+v", run)
	}
	w, out := doJSON(r, http.MethodPost, "/api/pocday/CVE-2026-9101/approve", `{"sha":"`+run.PendingSHA+`"}`)
	if w.Code != http.StatusAccepted || out["queued"] != true {
		t.Fatalf("approve = %d %v", w.Code, out)
	}
	waitPocdayStatus(t, "CVE-2026-9101", pocdayRunning)
	waitPocdayIdle(t) // the worker must be done with the test seams before cleanup restores them
	if len(f.sweeps) != 1 || f.sweeps[0].Raw != goodAITemplate || !f.sweeps[0].Approved {
		t.Fatalf("the approved template must be what runs, on all targets: %+v", f.sweeps)
	}
	pocdaySettleSweep("CVE-2026-9101")
	run, _ = db.GetPocdayRun("CVE-2026-9101")
	if run.ApprovedSHA != templateSHA(goodAITemplate) || run.ApprovedBy == "" || run.ApprovedAt == 0 || run.PendingSHA != "" || run.Hits != 1 {
		t.Fatalf("approved run: %+v", run)
	}
	if events, _ := db.ListAuditEvents(10, "", "pocday.approve"); !auditHas(events, "pocday.approve") {
		t.Fatalf("approval not audited: %+v", events)
	}
}

func TestPocdayApprovalIsPinnedToTheTemplate(t *testing.T) {
	f := setupPocday(t, approvalTemplate(""), "", 0)
	t.Setenv("CVE_SCAN_APPROVAL", "")
	trackCVE(t, "CVE-2026-9101", "Network", 9.1)
	pocdayProcess(pocdayJob{CVE: "CVE-2026-9101"})
	run, _ := db.GetPocdayRun("CVE-2026-9101")
	// An admin approved this revision...
	run.ApprovedSHA, run.ApprovedBy = run.PendingSHA, "admin"
	if err := db.SavePocdayRun(run); err != nil {
		t.Fatal(err)
	}
	pocdayProcess(pocdayJob{CVE: "CVE-2026-9101"})
	if run, _ = db.GetPocdayRun("CVE-2026-9101"); run.Status != pocdayRunning || len(f.sweeps) != 1 {
		t.Fatalf("the approved revision must run: %+v", run)
	}
	pocdaySettleSweep("CVE-2026-9101")
	// ...then the PR changes: a new revision needs a new approval.
	f.sweeps = nil
	changed := approvalTemplate("\n# revised")
	pocdayResolveFn = func(*db.CVERecord) (*pocdayTemplate, string) { return changed, "" }
	pocdayProcess(pocdayJob{CVE: "CVE-2026-9101", Force: true})
	if run, _ = db.GetPocdayRun("CVE-2026-9101"); run.Status != pocdayAwaiting || len(f.sweeps) != 0 ||
		run.PendingSHA != templateSHA(changed.T.Raw) {
		t.Fatalf("a changed template must wait for approval again: %+v", run)
	}
	// A staged copy edited after approval is refused, not run.
	run.ApprovedSHA = run.PendingSHA
	if err := os.WriteFile(run.TemplatePath, []byte(goodAITemplate+"\n# tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := pocdayApprovedTemplate(run); err == nil || !strings.Contains(err.Error(), "changed after approval") {
		t.Fatalf("tampered copy: %v", err)
	}
}

func TestPocdayRejectIsFinal(t *testing.T) {
	f := setupPocday(t, approvalTemplate(""), "", 0)
	t.Setenv("CVE_SCAN_APPROVAL", "")
	trackCVE(t, "CVE-2026-9101", "Network", 9.1)
	r := approvalRouter()
	if w, _ := doJSON(r, http.MethodPost, "/api/pocday/CVE-2026-9101/reject", `{}`); w.Code != http.StatusNotFound {
		t.Fatalf("reject with no run = %d", w.Code)
	}
	pocdayProcess(pocdayJob{CVE: "CVE-2026-9101"})
	w, _ := doJSON(r, http.MethodPost, "/api/pocday/CVE-2026-9101/reject", `{"reason":"PoC repo ships a binary"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("reject = %d", w.Code)
	}
	run, _ := db.GetPocdayRun("CVE-2026-9101")
	if run.Status != pocdayRejected || !strings.Contains(run.Note, "ships a binary") || run.PendingSHA != "" {
		t.Fatalf("rejected run: %+v", run)
	}
	if w, _ := doJSON(r, http.MethodPost, "/api/pocday/CVE-2026-9101/approve", `{"sha":"x"}`); w.Code != http.StatusConflict {
		t.Fatalf("approving a rejected run = %d", w.Code)
	}
	pocdayProcess(pocdayJob{CVE: "CVE-2026-9101", Reason: "radar: github"})
	if run, _ = db.GetPocdayRun("CVE-2026-9101"); run.Status != pocdayRejected || len(f.sweeps) != 0 {
		t.Fatalf("automatic re-queues must not revive a rejected CVE: %+v", run)
	}
}

func TestPocdayUnapprovedTemplateNeverRuns(t *testing.T) {
	f := setupPocday(t, approvalTemplate(""), "", 0)
	t.Setenv("CVE_SCAN_APPROVAL", "")
	trackCVE(t, "CVE-2026-9101", "Network", 9.1)
	pocdayProcess(pocdayJob{CVE: "CVE-2026-9101"})
	run, _ := db.GetPocdayRun("CVE-2026-9101")
	if run.Status != pocdayAwaiting || run.SweepPending || !strings.Contains(run.Note, "all live targets") {
		t.Fatalf("waiting run: %+v", run)
	}
	// A run that is somehow pending with an unapproved template is dropped and
	// goes back to the approval step.
	run.Status, run.SweepPending = pocdayQueued, true
	if err := db.SavePocdayRun(run); err != nil {
		t.Fatal(err)
	}
	if pocdayLaunchSweep(run) || len(f.sweeps) != 0 {
		t.Fatal("an unapproved template must never run")
	}
	if run, _ = db.GetPocdayRun("CVE-2026-9101"); run.SweepPending || !strings.Contains(run.Note, "not approved") {
		t.Fatalf("not dropped: %+v", run)
	}
}

// The approver can change the waiting template, or paste another one, and
// approve it in the same step: their text is what runs, and what a re-run
// repeats. A text that cannot run is refused and changes nothing.
func TestPocdayApproveAnEditedTemplate(t *testing.T) {
	f := setupPocday(t, approvalTemplate(""), "", 1)
	t.Setenv("CVE_SCAN_APPROVAL", "")
	trackCVE(t, "CVE-2026-9101", "Network", 9.1)
	pocdayProcess(pocdayJob{CVE: "CVE-2026-9101"})
	run, _ := db.GetPocdayRun("CVE-2026-9101")
	sha := run.PendingSHA
	r := approvalRouter()
	approve := func(sha, tpl string) (int, string) {
		body, _ := json.Marshal(map[string]string{"sha": sha, "template": tpl})
		w, out := doJSON(r, http.MethodPost, "/api/pocday/CVE-2026-9101/approve", string(body))
		return w.Code, fmt.Sprint(out["error"])
	}
	pocdayCompileCheck = func(_ context.Context, path string) error {
		if b, _ := os.ReadFile(path); strings.Contains(string(b), "nonsense-matcher") {
			return fmt.Errorf("%w: no such matcher", nuclei.ErrTemplateRefused)
		} else if strings.Contains(string(b), "Disk full") {
			return errors.New("no space left on device")
		}
		return nil
	}
	for name, c := range map[string]struct {
		tpl, why string
		code     int
	}{
		"broken yaml": {"id: x\n  info: [", "yaml", 400},
		"no id":       {"info:\n  severity: high\n", "no id", 400},
		"runs code":   {"id: x\ninfo: {name: x, severity: high}\ncode:\n  - engine: [sh]\n    source: id\n", "code protocol", 400},
		"info":        {strings.Replace(goodAITemplate, "severity: high", "severity: info", 1), "severity", 400},
		"not nuclei":  {strings.Replace(goodAITemplate, "type: regex", "type: nonsense-matcher", 1), "does not accept", 400},
		"not checked": {strings.Replace(goodAITemplate, "name: Acme", "name: Disk full", 1), "could not be checked: no space", 500},
		"no author":   {strings.Replace(goodAITemplate, "  author: tester\n", "", 1), "needs info.author", 400},
		"too large":   {goodAITemplate + strings.Repeat("# x\n", pocdayTemplateMax/4), "larger than", 400},
	} {
		if code, why := approve(sha, c.tpl); code != c.code || !strings.Contains(why, c.why) || strings.Contains(why, "pocday-check-") {
			t.Fatalf("%s = %d %q", name, code, why)
		}
	}
	mine := strings.Replace(goodAITemplate, "id: whatever", "id: my-own-check", 1) + "# changed by hand\n"
	if code, _ := approve("deadbeef", mine); code != http.StatusConflict {
		t.Fatalf("an edit of a template that changed meanwhile = %d", code)
	}
	if now, _ := db.GetPocdayRun("CVE-2026-9101"); now.Status != pocdayAwaiting || now.PendingSHA != sha || now.TemplateSource != "github-pr" || len(f.sweeps) != 0 {
		t.Fatalf("a refused edit must change nothing: %+v", now)
	}
	// A browser may send Windows line ends: stored and hashed without them.
	if code, why := approve(sha, strings.ReplaceAll(mine, "\n", "\r\n")); code != http.StatusAccepted {
		t.Fatalf("approve edited = %d %s", code, why)
	}
	waitPocdayStatus(t, "CVE-2026-9101", pocdayRunning)
	waitPocdayIdle(t)
	if len(f.sweeps) != 1 || f.sweeps[0].Raw != mine || !f.sweeps[0].Approved {
		t.Fatalf("the edited template must be what runs: %+v", f.sweeps)
	}
	pocdaySettleSweep("CVE-2026-9101")
	run, _ = db.GetPocdayRun("CVE-2026-9101")
	if run.Status != pocdayDone || run.TemplateSource != pocdayEditedSource || run.TemplateID != "my-own-check" || run.ApprovedSHA != templateSHA(mine) || run.Hits != 1 {
		t.Fatalf("edited run: %+v", run)
	}
	resolves := f.resolves
	pocdayProcess(pocdayJob{CVE: "CVE-2026-9101", Force: true})
	if len(f.sweeps) != 2 || f.sweeps[1].Raw != mine || f.resolves != resolves {
		t.Fatalf("a re-run must repeat the edited template: %+v", f.sweeps)
	}
	if events, _ := db.ListAuditEvents(10, "", "pocday.approve"); len(events) != 1 || !strings.Contains(events[0].Detail, "edited") {
		t.Fatalf("audit: %+v", events)
	}
}

// With nuclei's own loader behind it, not the stand-in of the other tests.
func TestPocdayCompileTextAsksNuclei(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := pocdayCompileText(goodAITemplate); err != nil {
		t.Fatalf("a good template: %v", err)
	}
	for _, change := range [][2]string{{"type: regex", "type: nonsense"}, {"root:.*:0:0:", "root:("}} {
		bad := strings.Replace(goodAITemplate, change[0], change[1], 1)
		if err := pocdayCompileText(bad); bad == goodAITemplate || err == nil || strings.Contains(err.Error(), "pocday-check-") {
			t.Fatalf("%s: %v", change[1], err)
		}
	}
}

// Sending the waiting template back as it was is no edit.
func TestPocdayApproveUnchangedKeepsTheSource(t *testing.T) {
	setupPocday(t, nil, "", 0)
	run := &db.PocdayRun{CVEID: "CVE-2026-9101", TemplateSource: "github-pr", PendingSHA: templateSHA(goodAITemplate)}
	crlf := strings.ReplaceAll(goodAITemplate, "\n", "\r\n")
	if status, why := pocdayApplyEdit(run, goodAITemplate, crlf, "tester"); status != 0 || run.TemplateSource != "github-pr" || run.PendingSHA != templateSHA(goodAITemplate) {
		t.Fatalf("%d %s %+v", status, why, run)
	}
}

// An approved run interrupted by a restart, before the worker got to it,
// starts the approved file: no new search for a template.
func TestPocdayApprovedRunSurvivesARestart(t *testing.T) {
	f := setupPocday(t, approvalTemplate(""), "", 0)
	t.Setenv("CVE_SCAN_APPROVAL", "")
	path, _, err := pocdayStageTemplateCopy("CVE-2026-9101", "edited", goodAITemplate)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SavePocdayRun(&db.PocdayRun{CVEID: "CVE-2026-9101", Status: pocdayQueued, TemplateSource: pocdayEditedSource, TemplatePath: path,
		ApprovedSHA: templateSHA(goodAITemplate), SweepPending: true}); err != nil {
		t.Fatal(err)
	}
	pocdayMaintain()
	if len(f.sweeps) != 1 || f.resolves != 0 || len(f.requeued) != 0 {
		t.Fatalf("sweeps %+v, resolves %d, requeued %v", f.sweeps, f.resolves, f.requeued)
	}
}

func TestCVEScanApprovalSwitches(t *testing.T) {
	withTestDB(t)
	t.Setenv("CVE_SCAN_APPROVAL", "")
	t.Setenv("NUCLEI_TEMPLATE_AUTORUN", "")
	if !cveScanApprovalRequired() || nucleiAutoRunAllowed() {
		t.Fatal("approval must default on and hold the auto-run of unreviewed templates")
	}
	// Merged nuclei-templates are reviewed upstream: approval does not hold them.
	if !nucleiTemplateAutoRunEnabled() {
		t.Fatal("approval must not hold merged templates")
	}
	// Agents can never switch it off.
	if res := mcpCallTool("settings", map[string]any{"action": "set", "key": "CVE_SCAN_APPROVAL", "value": "off"}); res["isError"] != true {
		t.Fatalf("MCP must not write CVE_SCAN_APPROVAL: %v", res)
	}
	if !cveScanApprovalRequired() {
		t.Fatal("the refused MCP write changed the setting")
	}
	// The admin can, from the CVE Radar page.
	r := findingsRouter()
	r.PUT("/api/pocday/settings", apiPocdaySettings)
	if w, _ := doJSON(r, http.MethodPut, "/api/pocday/settings", `{"approval":false}`); w.Code != http.StatusOK {
		t.Fatalf("approval off = %d", w.Code)
	}
	if cveScanApprovalRequired() || !nucleiAutoRunAllowed() {
		t.Fatal("approval off must release the gate")
	}
	payload := pocdayStatusPayload(10)
	if a, ok := payload["approval"].(gin.H); !ok || a["required"] != false {
		t.Fatalf("status payload: %v", payload["approval"])
	}
}

func auditHas(events []db.AuditEvent, action string) bool {
	for _, e := range events {
		if e.Action == action {
			return true
		}
	}
	return false
}
