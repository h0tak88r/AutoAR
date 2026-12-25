package api

// Human approval for CVE scans. A public PoC repo is untrusted (fake PoCs
// and malware drops are common), and PoC-day turns it — or a community PR,
// or an AI reading it — into a template it runs against real hosts. With
// CVE_SCAN_APPROVAL on (the default) every run stops right before anything
// is sent, as awaiting_approval, until an admin reads the exact template on
// the CVE Radar page and approves it. The approval is pinned to the
// template's sha256: a different template (a newer PR revision, an official
// one landing, a fresh AI draft) needs a new approval. Agents cannot approve:
// there is no MCP action for it and the setting cannot be written over MCP.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/logger"
)

const cveScanApprovalKey = "CVE_SCAN_APPROVAL"

// cveScanApprovalRequired is on unless the settings table or the env says
// "off" explicitly.
func cveScanApprovalRequired() bool {
	if v, _ := db.GetSetting(cveScanApprovalKey); strings.EqualFold(strings.TrimSpace(v), "off") {
		return false
	}
	return !strings.EqualFold(strings.TrimSpace(os.Getenv(cveScanApprovalKey)), "off")
}

func templateSHA(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// pocdayTemplateApproved reports whether this exact template may run.
func pocdayTemplateApproved(run *db.PocdayRun, raw string) bool {
	if !cveScanApprovalRequired() {
		return true
	}
	return run != nil && run.ApprovedSHA != "" && run.ApprovedSHA == templateSHA(raw)
}

// pocdayStageLabel is the label pocdayStageTemplateCopy files a template
// under (the same names the resolver uses, so re-staging is idempotent).
func pocdayStageLabel(src string) string {
	if src == "ai" {
		return "autoar-ai"
	}
	return firstNonEmptyStr(src, "tpl")
}

// pocdayPark makes a template the one that waits for approval on its run. The
// template is staged to disk first, so the copy a person reads is the copy that
// runs. It returns false when this exact template waited already, or when it
// could not be stored.
func pocdayPark(run *db.PocdayRun, tpl *pocdayTemplate, prevStatus string, save func(status, note string)) bool {
	sha := templateSHA(tpl.T.Raw)
	path, _, err := pocdayStageTemplateCopy(run.CVEID, pocdayStageLabel(tpl.Source), tpl.T.Raw)
	if err != nil {
		save(pocdayError, "could not stage the template for approval: "+err.Error())
		return false
	}
	same := prevStatus == pocdayAwaiting && run.PendingSHA == sha
	run.TemplatePath, run.PendingSHA = path, sha
	save(pocdayAwaiting, pocdayAwaitingNote(tpl.Source))
	return !same
}

// pocdayAwaitApproval parks a run until a person decides, and tells them.
func pocdayAwaitApproval(run *db.PocdayRun, rec *db.CVERecord, tpl *pocdayTemplate, prevStatus string,
	quiet bool, save func(status, note string)) {
	if !pocdayPark(run, tpl, prevStatus, save) {
		return
	}
	// Auto-race backlog runs only ring the dashboard bell (a batch of them
	// would flood Discord); everything else also alerts Discord.
	if !quiet {
		pocdayNotify(fmt.Sprintf("[APPROVE] **PoC-day** — `%s` (CVSS %.1f): %s template `%s` is ready to run on all live targets. Nothing runs until you approve it on the CVE Radar page.",
			rec.CVEID, rec.CVSSScore, pocdaySourceLabel(tpl.Source), nucleiSafeToken(tpl.T.ID)))
	}
	if err := db.CreateNotification(db.Notification{
		Kind:  "cve_approval",
		Title: rec.CVEID + ": CVE scan waiting for approval",
		Body:  fmt.Sprintf("%s template, to run on all live targets. Review or edit it before it runs.", pocdaySourceLabel(tpl.Source)),
		Link:  "/cve-radar",
	}); err != nil {
		logger.GetLogger().Infof("[POC-DAY] %s: approval notification failed: %v", rec.CVEID, err)
	}
}

func pocdayAwaitingNote(source string) string {
	return pocdaySourceLabel(source) + " template ready: waiting for your approval before it runs on all live targets"
}

// pocdayApprovedTemplate loads the template an admin approved, refusing it
// when the staged copy no longer matches the approved hash.
func pocdayApprovedTemplate(run *db.PocdayRun) (*pocdayTemplate, error) {
	if run == nil || run.ApprovedSHA == "" || run.TemplatePath == "" {
		return nil, errors.New("no approved template on this run")
	}
	raw, err := os.ReadFile(run.TemplatePath)
	if err != nil {
		return nil, fmt.Errorf("approved template copy is gone: %w", err)
	}
	if templateSHA(string(raw)) != run.ApprovedSHA {
		return nil, errors.New("the template on disk changed after approval")
	}
	merged := run.TemplateSource == "pdcp" || run.TemplateSource == "github"
	t, err := templateFromRaw(string(raw), run.TemplatePath, merged)
	if err != nil {
		return nil, err
	}
	out := &pocdayTemplate{T: t, Source: run.TemplateSource, Path: run.TemplatePath}
	if run.TemplateSource == "ai" {
		out.T.ID = strings.ToLower(run.CVEID) + "-autoar-ai"
	}
	return out, nil
}

// pocdayApprovalWaiting lists the runs waiting for a decision, with the sha
// of the template each one holds (Approve and Approve all send it back, so
// what runs is what the page showed). Flagged CVEs (false positive / not
// valid) are left out: they are not scanned until unflagged.
func pocdayApprovalWaiting() []gin.H {
	runs, _ := db.ListPocdayRuns(200, pocdayAwaiting)
	ids := make([]string, 0, len(runs))
	for _, r := range runs {
		ids = append(ids, r.CVEID)
	}
	flags, err := db.CVEFlagsFor(ids)
	if err != nil {
		flags = nil
	}
	out := make([]gin.H, 0, len(runs))
	for _, r := range runs {
		if flags[r.CVEID] != nil {
			continue
		}
		out = append(out, gin.H{"cve_id": r.CVEID, "template_source": r.TemplateSource, "template_id": r.TemplateID,
			"pending_sha": r.PendingSHA, "note": r.Note, "updated_at": r.UpdatedAt})
	}
	return out
}

// pocdayApproveOne approves the template waiting on cve, pinned to the sha
// the approver saw: the run is queued to scan exactly that staged file. On a
// refusal it returns the HTTP status and why (status 0 = approved); queued
// is false when the CVE was already in the PoC-day queue. A non-empty edited
// text replaces the waiting template: it is checked, stored and approved in
// one step, and it is what runs.
func pocdayApproveOne(cve, sha, edited, actor string) (queued bool, run *db.PocdayRun, status int, why string) {
	cve = strings.ToUpper(strings.TrimSpace(cve))
	sha = strings.TrimSpace(sha)
	if !cveIDRE.MatchString(cve) {
		return false, nil, http.StatusBadRequest, "invalid CVE id"
	}
	if sha == "" {
		return false, nil, http.StatusBadRequest, "send the sha of the template you reviewed"
	}
	if !pocdayEnabled() {
		return false, nil, http.StatusConflict, "PoC-day is switched off (POCDAY=off)"
	}
	run, err := db.GetPocdayRun(cve)
	if err != nil || run == nil {
		return false, nil, http.StatusNotFound, "no PoC-day run for " + cve
	}
	if run.Status != pocdayAwaiting || run.PendingSHA == "" {
		return false, run, http.StatusConflict, cve + " is not waiting for approval (status " + run.Status + ")"
	}
	if f := cveFlagOf(cve); f != nil {
		return false, run, http.StatusConflict, cve + " is flagged as " + db.CVEFlagLabel(f.Kind) + " — unflag it before approving"
	}
	if !strings.EqualFold(sha, run.PendingSHA) {
		return false, run, http.StatusConflict, "the template changed since you opened it — reopen and review it again"
	}
	raw, err := os.ReadFile(run.TemplatePath)
	if err != nil || templateSHA(string(raw)) != run.PendingSHA {
		return false, run, http.StatusConflict, "the staged template no longer matches what you reviewed — re-run the CVE"
	}
	if edited != "" {
		if status, why := pocdayApplyEdit(run, string(raw), edited, actor); status != 0 {
			return false, run, status, why
		}
	}
	return pocdayApproveRun(run, actor)
}

// pocdayApproveRun records actor's approval of run.PendingSHA and queues the scan.
func pocdayApproveRun(run *db.PocdayRun, actor string) (queued bool, _ *db.PocdayRun, status int, why string) {
	run.ApprovedSHA, run.ApprovedBy, run.ApprovedAt, run.PendingSHA = run.PendingSHA, actor, time.Now().UTC().Unix(), ""
	// Pending from here on: a restart before the worker gets to it launches the
	// approved file, and does not look for a template again.
	run.ScanID, run.SweepScanID, run.SweepPending = "", "", true
	run.Status, run.Note = pocdayQueued, "approved by "+actor+" — queued"
	if err := db.SavePocdayRun(run); err != nil {
		return false, run, http.StatusInternalServerError, err.Error()
	}
	queued = pocdayEnqueueJob(pocdayJob{CVE: run.CVEID, Reason: "approved by " + actor, Approved: true})
	return queued, run, 0, ""
}

// POST /api/pocday/:cve/approve {"sha": "<pending_sha>", "template": "…"} —
// run exactly the template the approver reviewed, or their own version of it
// (template, optional), on all live targets (admin and members).
func apiPocdayApprove(c *gin.Context) {
	var body struct {
		SHA      string `json:"sha"`
		Template string `json:"template"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || strings.TrimSpace(body.SHA) == "" {
		if !cveIDRE.MatchString(strings.ToUpper(strings.TrimSpace(c.Param("cve")))) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid CVE id"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": "send the sha of the template you reviewed"})
		return
	}
	actor := firstNonEmptyStr(currentUsername(c), "admin")
	queued, run, status, why := pocdayApproveOne(c.Param("cve"), body.SHA, body.Template, actor)
	if status != 0 {
		c.JSON(status, gin.H{"error": why})
		return
	}
	audit(c, "pocday.approve", run.CVEID, fmt.Sprintf("%s template %s sha256:%s", run.TemplateSource, run.TemplateID, run.ApprovedSHA[:12]))
	c.JSON(http.StatusAccepted, gin.H{"queued": queued, "cve": run.CVEID, "note": pocdayApprovedNote(queued)})
}

func pocdayApprovedNote(queued bool) string {
	if queued {
		return "approved — it runs on all live targets"
	}
	return "approved — it runs when the current pass for this CVE ends"
}

// pocdayApproveAllMax caps one Approve all (the waiting list shows at most 200).
const pocdayApproveAllMax = 200

// POST /api/pocday/approve-all {"items": [{"cve": "CVE-…", "sha": "<pending_sha>"}, …]}
// — Approve all on the waiting list. Every item is pinned to the sha the
// page showed: a template that changed since is refused, not run. Each
// approval is audited on its own.
func apiPocdayApproveAll(c *gin.Context) {
	var body struct {
		Items []struct {
			CVE string `json:"cve"`
			SHA string `json:"sha"`
		} `json:"items"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || len(body.Items) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "send items: [{cve, sha}] from the waiting list"})
		return
	}
	if len(body.Items) > pocdayApproveAllMax {
		c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("at most %d approvals at once", pocdayApproveAllMax)})
		return
	}
	actor := firstNonEmptyStr(currentUsername(c), "admin")
	approved := []string{}
	failed := []gin.H{}
	queuedN := 0
	seen := map[string]bool{}
	for _, it := range body.Items {
		cve := strings.ToUpper(strings.TrimSpace(it.CVE))
		if seen[cve] {
			continue
		}
		seen[cve] = true
		queued, run, status, why := pocdayApproveOne(cve, it.SHA, "", actor)
		if status != 0 {
			failed = append(failed, gin.H{"cve": cve, "error": why})
			continue
		}
		if queued {
			queuedN++
		}
		approved = append(approved, run.CVEID)
		audit(c, "pocday.approve", run.CVEID, fmt.Sprintf("approve all: %s template %s sha256:%s", run.TemplateSource, run.TemplateID, run.ApprovedSHA[:12]))
	}
	c.JSON(http.StatusOK, gin.H{"approved": approved, "queued": queuedN, "failed": failed})
}

// POST /api/pocday/:cve/reject {"reason": "..."} — never run this template
// (admin and members). A saved template that is rejected leaves the CVE. Only a
// manual re-run brings the CVE back.
func apiPocdayReject(c *gin.Context) {
	cve := strings.ToUpper(strings.TrimSpace(c.Param("cve")))
	if !cveIDRE.MatchString(cve) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid CVE id"})
		return
	}
	var body struct {
		Reason string `json:"reason"`
	}
	_ = c.ShouldBindJSON(&body)
	run, err := db.GetPocdayRun(cve)
	if err != nil || run == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "no PoC-day run for " + cve})
		return
	}
	if run.Status != pocdayAwaiting {
		c.JSON(http.StatusConflict, gin.H{"error": cve + " is not waiting for approval (status " + run.Status + ")"})
		return
	}
	actor := firstNonEmptyStr(currentUsername(c), "admin")
	reason := clipText(strings.TrimSpace(body.Reason), 300)
	note := "rejected by " + actor
	if reason != "" {
		note += ": " + reason
	}
	if run.TemplateSource == pocdayEditedSource || run.TemplateSource == pocdayAgentSource {
		if err := db.DeleteCVETemplate(cve); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
	}
	run.Status, run.Note, run.PendingSHA, run.SweepPending = pocdayRejected, note, "", false
	if err := db.SavePocdayRun(run); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	audit(c, "pocday.reject", cve, reason)
	c.JSON(http.StatusOK, gin.H{"ok": true, "cve": cve, "status": pocdayRejected})
}
