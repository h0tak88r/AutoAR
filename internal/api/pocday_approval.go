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
	"github.com/h0tak88r/AutoAR/internal/utils"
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

// pocdayAwaitApproval parks a run until an admin decides. The template is
// staged to disk first, so the copy the admin reads is the copy that runs.
func pocdayAwaitApproval(run *db.PocdayRun, rec *db.CVERecord, tpl *pocdayTemplate, hosts, total int, prevStatus string,
	quiet bool, save func(status, note string)) {
	sha := templateSHA(tpl.T.Raw)
	path, _, err := pocdayStageTemplateCopy(rec.CVEID, pocdayStageLabel(tpl.Source), tpl.T.Raw)
	if err != nil {
		save(pocdayError, "could not stage the template for approval: "+err.Error())
		return
	}
	samePending := prevStatus == pocdayAwaiting && run.PendingSHA == sha
	run.TemplatePath, run.PendingSHA = path, sha
	var what string
	if hosts > 0 {
		what = fmt.Sprintf("targeted pass on %d host(s)", hosts)
		if total > hosts {
			what += fmt.Sprintf(" (first %d of %d matches)", hosts, total)
		}
	} else {
		what = "full-corpus sweep (no fingerprinted host matched " + firstNonEmptyStr(run.Keywords, "its keywords") + ")"
	}
	save(pocdayAwaiting, fmt.Sprintf("%s template ready — waiting for your approval before the %s", pocdaySourceLabel(tpl.Source), what))
	if samePending {
		return // already announced this exact template
	}
	// Auto-race backlog runs only ring the dashboard bell (a batch of them
	// would flood Discord); everything else also alerts Discord.
	if !quiet {
		pocdayNotify(fmt.Sprintf("[APPROVE] **PoC-day** — `%s` (CVSS %.1f): %s template `%s` is ready for a %s. Nothing runs until you approve it on the CVE Radar page.",
			rec.CVEID, rec.CVSSScore, pocdaySourceLabel(tpl.Source), nucleiSafeToken(tpl.T.ID), utils.DiscordEscapeTrunc(what, 200)))
	}
	if err := db.CreateNotification(db.Notification{
		Kind:  "cve_approval",
		Title: rec.CVEID + ": CVE scan waiting for approval",
		Body:  fmt.Sprintf("%s template, %s. Review the template before it runs.", pocdaySourceLabel(tpl.Source), what),
		Link:  "/cve-radar",
	}); err != nil {
		logger.GetLogger().Infof("[POC-DAY] %s: approval notification failed: %v", rec.CVEID, err)
	}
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
		for _, k := range strings.Split(run.Keywords, ",") {
			if k = strings.TrimSpace(k); k != "" {
				out.Keywords = append(out.Keywords, k)
			}
		}
	}
	return out, nil
}

// pocdayApprovalWaiting lists the runs waiting for a decision.
func pocdayApprovalWaiting() []gin.H {
	runs, _ := db.ListPocdayRuns(200, pocdayAwaiting)
	out := make([]gin.H, 0, len(runs))
	for _, r := range runs {
		out = append(out, gin.H{"cve_id": r.CVEID, "template_source": r.TemplateSource, "template_id": r.TemplateID,
			"hosts_matched": r.HostsMatched, "note": r.Note, "updated_at": r.UpdatedAt})
	}
	return out
}

// POST /api/pocday/:cve/approve {"sha": "<pending_sha>"} — run exactly the
// template the admin reviewed (admin).
func apiPocdayApprove(c *gin.Context) {
	cve := strings.ToUpper(strings.TrimSpace(c.Param("cve")))
	if !cveIDRE.MatchString(cve) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid CVE id"})
		return
	}
	var body struct {
		SHA string `json:"sha"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || strings.TrimSpace(body.SHA) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "send the sha of the template you reviewed"})
		return
	}
	if !pocdayEnabled() {
		c.JSON(http.StatusConflict, gin.H{"error": "PoC-day is switched off (POCDAY=off)"})
		return
	}
	run, err := db.GetPocdayRun(cve)
	if err != nil || run == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "no PoC-day run for " + cve})
		return
	}
	if run.Status != pocdayAwaiting || run.PendingSHA == "" {
		c.JSON(http.StatusConflict, gin.H{"error": cve + " is not waiting for approval (status " + run.Status + ")"})
		return
	}
	if !strings.EqualFold(strings.TrimSpace(body.SHA), run.PendingSHA) {
		c.JSON(http.StatusConflict, gin.H{"error": "the template changed since you opened it — reopen and review it again"})
		return
	}
	raw, err := os.ReadFile(run.TemplatePath)
	if err != nil || templateSHA(string(raw)) != run.PendingSHA {
		c.JSON(http.StatusConflict, gin.H{"error": "the staged template no longer matches what you reviewed — re-run the CVE"})
		return
	}
	actor := firstNonEmptyStr(currentUsername(c), "admin")
	run.ApprovedSHA, run.ApprovedBy, run.ApprovedAt, run.PendingSHA = run.PendingSHA, actor, time.Now().UTC().Unix(), ""
	run.Status, run.Note = pocdayQueued, "approved by "+actor+" — queued"
	if err := db.SavePocdayRun(run); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	queued := pocdayEnqueueJob(pocdayJob{CVE: cve, Reason: "approved by " + actor, Approved: true})
	audit(c, "pocday.approve", cve, fmt.Sprintf("%s template %s sha256:%s", run.TemplateSource, run.TemplateID, run.ApprovedSHA[:12]))
	c.JSON(http.StatusAccepted, gin.H{"queued": queued, "cve": cve,
		"note": map[bool]string{true: "approved — running now", false: "approved — it runs when the current pass for this CVE ends"}[queued]})
}

// POST /api/pocday/:cve/reject {"reason": "..."} — never run this template
// (admin). Only a manual re-run brings the CVE back.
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
	run.Status, run.Note, run.PendingSHA, run.SweepPending = pocdayRejected, note, "", false
	if err := db.SavePocdayRun(run); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	audit(c, "pocday.reject", cve, reason)
	c.JSON(http.StatusOK, gin.H{"ok": true, "cve": cve, "status": pocdayRejected})
}
