package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// What a person and an agent can change on any CVE: verdict and template, with
// and without a run, and what a change does to a scan.

const detailCVE = "CVE-2026-9501"

func ownTemplate(id string) string {
	return strings.Replace(goodAITemplate, "id: whatever", "id: "+id, 1)
}

func putTemplate(t *testing.T, r http.Handler, text string) (int, string) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"template": text})
	w, out := doJSON(flagRouter(), http.MethodPut, "/api/cves/"+detailCVE+"/template", string(body))
	return w.Code, fmt.Sprint(out["error"])
}

func detailOf(t *testing.T) map[string]any {
	t.Helper()
	w, out := doJSON(flagRouter(), http.MethodGet, "/api/cves/"+strings.ToLower(detailCVE), "")
	if w.Code != http.StatusOK {
		t.Fatalf("detail = %d %s", w.Code, w.Body.String())
	}
	return out
}

func TestCVEDetailWithoutARun(t *testing.T) {
	f := setupPocday(t, nil, "none", 0)
	t.Setenv("CVE_SCAN_APPROVAL", "")
	r := flagRouter()
	if w, _ := doJSON(r, http.MethodGet, "/api/cves/"+detailCVE, ""); w.Code != http.StatusNotFound {
		t.Fatalf("untracked = %d", w.Code)
	}
	if code, _ := putTemplate(t, r, goodAITemplate); code != http.StatusNotFound {
		t.Fatalf("a template on an untracked CVE = %d", code)
	}
	trackCVE(t, detailCVE, "Local", 9.1)
	if d := detailOf(t); d["run"] != nil || d["template"] != "" || d["run_state"] != "never" || d["cve_id"] != detailCVE {
		t.Fatalf("a CVE nothing ran for: %v", d)
	}
	if code, why := putTemplate(t, r, strings.Replace(goodAITemplate, "severity: high", "severity: info", 1)); code != http.StatusBadRequest || !strings.Contains(why, "severity") {
		t.Fatalf("a template that cannot run = %d %s", code, why)
	}
	mine := ownTemplate("mine")
	if code, why := putTemplate(t, r, strings.ReplaceAll(mine, "\n", "\r\n")); code != http.StatusOK {
		t.Fatalf("save = %d %s", code, why)
	}
	d := detailOf(t)
	if d["template"] != mine || d["template_id"] != "mine" || d["template_source"] != "edited" || d["saved_template"] != "edited" || d["template_by"] == "" {
		t.Fatalf("the saved template must show: %v", d)
	}
	// Saving starts nothing: no run, and the CVE still counts as never run.
	pocdayMaintain()
	if run, _ := db.GetPocdayRun(detailCVE); run != nil || len(f.sweeps) != 0 || d["run_state"] != "never" {
		t.Fatalf("saving a template must not start or queue a scan: %+v", run)
	}
	_, out := doJSON(r, http.MethodGet, "/api/cves", "")
	if rows := out["cves"].([]any); rows[0].(map[string]any)["saved_template"] != "edited" {
		t.Fatalf("the list says which CVEs have a template: %v", rows)
	}
	// Run: exactly this text, although the CVE is not reachable over the network.
	body, _ := json.Marshal(map[string]string{"template": mine})
	if w, out := doJSON(r, http.MethodPost, "/api/pocday/"+detailCVE+"/run", string(body)); w.Code != http.StatusAccepted {
		t.Fatalf("run = %d %v", w.Code, out)
	}
	waitPocdayStatus(t, detailCVE, pocdayRunning)
	waitPocdayIdle(t)
	if len(f.sweeps) != 1 || f.sweeps[0].Raw != mine || !f.sweeps[0].Approved || f.resolves != 0 {
		t.Fatalf("sweeps %+v, searches %d", f.sweeps, f.resolves)
	}
	if w, _ := doJSON(r, http.MethodPost, "/api/pocday/"+detailCVE+"/run", string(body)); w.Code != http.StatusConflict {
		t.Fatalf("a second run beside it = %d", w.Code)
	}
}

func TestCVERunExactText(t *testing.T) {
	f := setupPocday(t, approvalTemplate(""), "", 1)
	t.Setenv("CVE_SCAN_APPROVAL", "")
	trackCVE(t, detailCVE, "Network", 9.1)
	r := flagRouter()
	run := func(text string) (int, string) {
		body, _ := json.Marshal(map[string]string{"template": text})
		w, out := doJSON(r, http.MethodPost, "/api/pocday/"+detailCVE+"/run", string(body))
		if w.Code == http.StatusAccepted {
			waitPocdayStatus(t, detailCVE, pocdayRunning)
			waitPocdayIdle(t)
			pocdaySettleSweep(detailCVE)
		}
		return w.Code, fmt.Sprint(out["error"])
	}
	if code, why := run(" "); code != http.StatusBadRequest || !strings.Contains(why, "empty") {
		t.Fatalf("empty = %d %s", code, why)
	}
	if code, why := run("id: x"); code != http.StatusBadRequest || len(f.sweeps) != 0 {
		t.Fatalf("broken = %d %s", code, why)
	}
	// The community template, run as it is, stays a community template.
	pocdayProcess(pocdayJob{CVE: detailCVE})
	if code, why := run(goodAITemplate); code != http.StatusAccepted {
		t.Fatalf("run the shown one = %d %s", code, why)
	}
	if now, _ := db.GetPocdayRun(detailCVE); now.TemplateSource != "github-pr" || now.Status != pocdayDone || now.ApprovedSHA != templateSHA(goodAITemplate) {
		t.Fatalf("source: %+v", now)
	}
	if saved, _ := db.GetCVETemplate(detailCVE); saved != nil {
		t.Fatalf("an unchanged text is nobody's own: %+v", saved)
	}
	// Changed, it is saved on the CVE and runs.
	mine := ownTemplate("mine")
	if code, why := run(mine); code != http.StatusAccepted {
		t.Fatalf("run a changed one = %d %s", code, why)
	}
	if saved, _ := db.GetCVETemplate(detailCVE); saved == nil || saved.Body != mine || f.sweeps[1].Raw != mine {
		t.Fatalf("saved %+v, sweeps %+v", saved, f.sweeps)
	}
	// An empty text takes the saved one off; the CVE shows its last run's again.
	if code, why := putTemplate(t, r, " "); code != http.StatusOK {
		t.Fatalf("take it off = %d %s", code, why)
	}
	if saved, _ := db.GetCVETemplate(detailCVE); saved != nil || detailOf(t)["template"] != mine {
		t.Fatalf("still saved: %+v", saved)
	}
	// Off the radar, nothing runs and nothing is saved.
	if w, _ := doJSON(r, http.MethodPatch, "/api/cves/"+detailCVE+"/verdict", `{"verdict":"false_positive"}`); w.Code != http.StatusOK {
		t.Fatalf("verdict = %d", w.Code)
	}
	if code, _ := run(mine); code != http.StatusConflict || len(f.sweeps) != 2 {
		t.Fatalf("a false positive ran: %d", code)
	}
	if code, why := putTemplate(t, r, mine); code != http.StatusConflict || !strings.Contains(why, "verdict") {
		t.Fatalf("a template on a false positive = %d %s", code, why)
	}
	if events, _ := db.ListAuditEvents(10, "", "pocday.approve"); len(events) != 2 {
		t.Fatalf("each run is somebody's approval: %+v", events)
	}
}

func TestSavedTemplateReplacesTheWaitingOne(t *testing.T) {
	f := setupPocday(t, approvalTemplate(""), "", 0)
	t.Setenv("CVE_SCAN_APPROVAL", "")
	trackCVE(t, detailCVE, "Network", 9.1)
	pocdayProcess(pocdayJob{CVE: detailCVE})
	old, _ := db.GetPocdayRun(detailCVE)
	bells := func() int { list, _, _ := db.ListNotifications(50); return len(list) }
	before := bells()
	mine := ownTemplate("mine")
	if code, why := putTemplate(t, nil, mine); code != http.StatusOK {
		t.Fatalf("save = %d %s", code, why)
	}
	now, _ := db.GetPocdayRun(detailCVE)
	if now.Status != pocdayAwaiting || now.PendingSHA != templateSHA(mine) || now.TemplateSource != "edited" || bells() != before {
		t.Fatalf("the saved one waits now, and nobody is told what they did themselves: %+v", now)
	}
	r := flagRouter()
	if w, _ := doJSON(r, http.MethodPost, "/api/pocday/"+detailCVE+"/approve", `{"sha":"`+old.PendingSHA+`"}`); w.Code != http.StatusConflict {
		t.Fatalf("approving the one that was replaced = %d", w.Code)
	}
	if code, why := putTemplate(t, nil, ""); code != http.StatusConflict || !strings.Contains(why, "reject") {
		t.Fatalf("emptying the one that waits = %d %s", code, why)
	}
	// Rejecting it takes it off the CVE: a re-run looks for a template again.
	if w, _ := doJSON(r, http.MethodPost, "/api/pocday/"+detailCVE+"/reject", `{}`); w.Code != http.StatusOK {
		t.Fatalf("reject = %d", w.Code)
	}
	if saved, _ := db.GetCVETemplate(detailCVE); saved != nil {
		t.Fatalf("a rejected template stays: %+v", saved)
	}
	searches := f.resolves
	pocdayProcess(pocdayJob{CVE: detailCVE, Force: true})
	if now, _ = db.GetPocdayRun(detailCVE); f.resolves != searches+1 || now.TemplateSource != "github-pr" || len(f.sweeps) != 0 {
		t.Fatalf("re-run: %+v", now)
	}
}

// Over MCP an agent reads a CVE, says what it found out and leaves a template.
// It cannot start or approve that template.
func TestMCPChangesACVE(t *testing.T) {
	f := setupPocday(t, nil, "no template anywhere", 0)
	t.Setenv("CVE_SCAN_APPROVAL", "")
	trackCVE(t, detailCVE, "Network", 9.1)
	cves := func(args map[string]any) map[string]any {
		args["cve"] = detailCVE
		return mcpCallTool("cves", args)
	}
	lookup := func() map[string]any {
		t.Helper()
		var d map[string]any
		if err := json.Unmarshal([]byte(mcpOK(t, cves(map[string]any{"action": "lookup"}))), &d); err != nil {
			t.Fatal(err)
		}
		return d
	}
	for _, bad := range []map[string]any{
		{"action": "verdict"}, {"action": "verdict", "verdict": "removed"}, {"action": "verdict", "verdict": "maybe"},
		{"action": "set_template"}, {"action": "set_template", "template": "id: x"},
	} {
		if res := cves(bad); res["isError"] != true {
			t.Fatalf("%v was accepted: %v", bad, res)
		}
	}
	mcpOK(t, cves(map[string]any{"action": "verdict", "verdict": "validated"}))
	if out := mcpOK(t, mcpCallTool("cves", map[string]any{"action": "list", "verdict": "validated"})); !strings.Contains(out, detailCVE) || !strings.Contains(out, "| validated") {
		t.Fatalf("list: %s", out)
	}
	if out := mcpOK(t, cves(map[string]any{"action": "set_template", "template": ownTemplate("by-agent")})); !strings.Contains(out, "nothing was started") {
		t.Fatalf("set_template: %s", out)
	}
	if d := lookup(); d["template_source"] != "agent" || d["template_id"] != "by-agent" || d["validated_by"] != "MCP" || d["run"] != nil {
		t.Fatalf("lookup: %v", d)
	}
	// Asking for a scan: the agent's template waits for a person.
	pocdayProcess(pocdayJob{CVE: detailCVE, Reason: "MCP pocday_run", Force: true})
	run, _ := db.GetPocdayRun(detailCVE)
	if run.Status != pocdayAwaiting || run.TemplateSource != pocdayAgentSource || len(f.sweeps) != 0 || f.resolves != 0 {
		t.Fatalf("an agent's template must wait: %+v", run)
	}
	told := len(f.notes)
	if out := mcpOK(t, cves(map[string]any{"action": "set_template", "template": ownTemplate("second-try")})); !strings.Contains(out, "waits for the operator's approval") {
		t.Fatalf("set_template: %s", out)
	}
	if run, _ = db.GetPocdayRun(detailCVE); run.TemplateID != "second-try" || run.ApprovedSHA != "" || len(f.sweeps) != 0 || len(f.notes) != told+1 {
		t.Fatalf("a new version waits again, and the operator hears of it: %+v %v", run, f.notes)
	}
	mcpOK(t, cves(map[string]any{"action": "verdict", "verdict": "false_positive", "reason": "only a banner"}))
	if fl, _ := db.GetCVEFlag(detailCVE); fl == nil || fl.Reason != "only a banner" {
		t.Fatalf("flag: %+v", fl)
	}
	mcpOK(t, cves(map[string]any{"action": "verdict", "verdict": "none"}))
	if fl, _ := db.GetCVEFlag(detailCVE); fl != nil {
		t.Fatalf("still flagged: %+v", fl)
	}
}
