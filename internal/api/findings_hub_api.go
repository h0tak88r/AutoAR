package api

// Merged Findings actions: one finding, its AI review, the operator's
// verdict, Discord delivery, importing a scan, and cleanup. The AI review is
// the triage engine's record under the finding's fkey.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/brain"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/triage"
)

func findingFromParam(c *gin.Context) (*db.Finding, bool) {
	_ = db.Init()
	id, err := parseID64(c.Param("id"))
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid id"})
		return nil, false
	}
	f, err := db.GetFinding(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "finding not found"})
		return nil, false
	}
	return f, true
}

// GET /api/findings/:id — one finding with evidence, the AI draft and the
// agent validation.
func apiGetFinding(c *gin.Context) {
	if f, ok := findingFromParam(c); ok {
		attachValidations(f)
		attachProgramURLs(f)
		attachCollabs(f)
		c.JSON(http.StatusOK, gin.H{"finding": f})
	}
}

// POST /api/findings/:id/ai-review {force} — run the AI on one finding now
// (any severity; the daily budget applies).
func apiFindingAIReview(c *gin.Context) {
	f, ok := findingFromParam(c)
	if !ok {
		return
	}
	if !brain.Available() {
		c.JSON(http.StatusPreconditionFailed, gin.H{"error": "no AI provider key configured — add one in Settings ▸ AI Providers"})
		return
	}
	var body struct {
		Force *bool `json:"force"`
	}
	_ = c.ShouldBindJSON(&body)
	force := body.Force == nil || *body.Force // a click means "review it now"
	tf, err := findingForReview(f)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 4*time.Minute)
	defer cancel()
	rec, err := triageEngine.ReviewOne(ctx, loadTriageConfig(), tf, force)
	switch {
	case errors.Is(err, triage.ErrBudget):
		c.JSON(http.StatusTooManyRequests, gin.H{"error": err.Error()})
		return
	case err != nil:
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	audit(c, "finding.ai_review", f.Title, rec.Verdict)
	out, _ := db.GetFinding(f.ID)
	c.JSON(http.StatusOK, gin.H{"finding": out})
}

var findingVerdicts = map[string]bool{"": true, "true_positive": true, "likely": true, "needs_manual_review": true, "needs_more_impact": true, "false_positive": true}

// POST /api/findings/:id/verdict {verdict} — the operator's label; "" clears it.
func apiFindingVerdict(c *gin.Context) {
	f, ok := findingFromParam(c)
	if !ok {
		return
	}
	var body struct {
		Verdict string `json:"verdict"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || !findingVerdicts[body.Verdict] {
		c.JSON(http.StatusBadRequest, gin.H{"error": "verdict must be true_positive, likely, needs_manual_review, false_positive or empty"})
		return
	}
	if f.FKey == "" {
		if _, err := findingForReview(f); err != nil { // gives manual findings a key
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
	}
	if err := db.SetFindingVerdict(f, body.Verdict); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	audit(c, "finding.verdict", f.Title, body.Verdict)
	out, _ := db.GetFinding(f.ID)
	c.JSON(http.StatusOK, gin.H{"finding": out})
}

// POST /api/findings/:id/notify — send the finding to the Discord findings
// channel with its report (the stored report, else the AI draft).
func apiFindingNotify(c *gin.Context) {
	f, ok := findingFromParam(c)
	if !ok {
		return
	}
	now, err := notifyFindingDiscord(c.Request.Context(), f, currentUsername(c))
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	audit(c, "finding.notify", f.Title, f.Host)
	c.JSON(http.StatusOK, gin.H{"ok": true, "notified_at": now})
}

// notifyFindingDiscord posts a finding (dashboard and MCP share it).
func notifyFindingDiscord(ctx context.Context, f *db.Finding, actor string) (int64, error) {
	rec := &db.TriageRecord{ID: f.FKey, ScanID: f.ScanID, TemplateID: f.TemplateID, Title: f.Title, Host: f.Host,
		MatchedAt: f.MatchedAt, Severity: f.Severity}
	if f.AI != nil {
		rec.Verdict, rec.Confidence, rec.Reason, rec.AISeverity = f.AI.Verdict, f.AI.Confidence, f.AI.Reason, f.AI.Severity
		rec.Scope, rec.ScopeProgram, rec.Reportable = f.AI.Scope, f.AI.ScopeProgram, f.AI.Reportable
		rec.ReportMD = f.AI.ReportMD
	}
	if strings.TrimSpace(f.ReportMD) != "" {
		rec.ReportMD = f.ReportMD
	}
	if strings.TrimSpace(rec.ReportMD) == "" {
		rec.ReportMD = "## Title\n" + f.Title + "\n\n## Summary\n" + rec.Reason + "\n\n## Steps to Reproduce\n1. " + firstNonEmptyStr(f.MatchedAt, f.Host) + "\n"
	}
	if err := triage.NotifyDiscord(ctx, rec, loadTriageConfig()); err != nil {
		return 0, err
	}
	now := time.Now().Unix()
	if f.FKey != "" && f.AI != nil {
		_ = db.SetTriageNotified(f.FKey, now, "sent to Discord by "+firstNonEmptyStr(actor, "dashboard"))
	}
	return now, nil
}

// POST /api/findings/import-scan {scan_id, include_info, ai} — pull a scan's
// hits into Findings (queued; ai=true also reviews medium+ hits).
func apiFindingsImportScan(c *gin.Context) {
	var body struct {
		ScanID      string `json:"scan_id"`
		IncludeInfo bool   `json:"include_info"`
		AI          *bool  `json:"ai"`
		Force       bool   `json:"force"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || strings.TrimSpace(body.ScanID) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "scan_id required"})
		return
	}
	id := strings.TrimSpace(body.ScanID)
	rec, err := db.GetScan(id)
	// Any scan the caller can read (a member: any non-private scan, as the
	// MCP import_scan_findings tool allows): this adds to the shared Findings
	// pool and does not change the scan.
	if err != nil || rec == nil || !scanVisible(c, rec) {
		c.JSON(http.StatusNotFound, gin.H{"error": "scan not found"})
		return
	}
	withAI := (body.AI == nil || *body.AI) && brain.Available()
	enqueueTriage(triageJob{ScanID: id, Force: body.Force, Reason: "import", AI: withAI, IncludeInfo: body.IncludeInfo}, true)
	audit(c, "findings.import", id, "")
	c.JSON(http.StatusAccepted, gin.H{"queued": true, "scan_id": id, "ai": withAI})
}

// POST /api/findings/bulk-delete {ids:[...]} or {filter:{...}} — delete an
// explicit set of ids, or everything the current list filter matches (the
// dashboard's "Delete all N matching"). The filter is the same one GET
// /api/findings takes, so the count in the confirmation is the count deleted.
func apiFindingsBulkDelete(c *gin.Context) {
	var body struct {
		IDs    []int64 `json:"ids"`
		Filter *struct {
			Status   string `json:"status"`
			Platform string `json:"platform"`
			AI       string `json:"ai"`
			Stage    string `json:"stage"`
			Severity string `json:"severity"`
			Module   string `json:"module"`
			Program  string `json:"program"`
			Report   string `json:"report"`
			ScanID   string `json:"scan_id"`
			Target   string `json:"target"`
			Q        string `json:"q"`
			Remind   string `json:"remind"`
			Closed   string `json:"closed"`
		} `json:"filter"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	if body.Filter != nil && len(body.IDs) == 0 {
		fl := db.FindingFilter{
			Status: strings.TrimSpace(body.Filter.Status), Platform: strings.TrimSpace(body.Filter.Platform),
			AI: strings.TrimSpace(body.Filter.AI), Stage: strings.TrimSpace(body.Filter.Stage),
			Severity: strings.TrimSpace(body.Filter.Severity), Module: strings.TrimSpace(body.Filter.Module),
			Program: strings.TrimSpace(body.Filter.Program), Report: strings.TrimSpace(body.Filter.Report),
			ScanID: strings.TrimSpace(body.Filter.ScanID), Target: strings.TrimSpace(body.Filter.Target),
			Q: strings.TrimSpace(body.Filter.Q), HideClosed: body.Filter.Closed == "0",
			ExcludePrivate: !requestIsAdmin(c),
		}
		if body.Filter.Remind == "due" {
			fl.RemindDueBefore = time.Now().UTC().Unix()
		}
		n, err := db.DeleteFindingsByFilter(fl)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		audit(c, "findings.delete", "", fmt.Sprintf("%d deleted by filter", n))
		c.JSON(http.StatusOK, gin.H{"deleted": n, "by": "filter"})
		return
	}
	if len(body.IDs) == 0 || len(body.IDs) > 1000 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "ids required (max 1000), or a filter"})
		return
	}
	ids := body.IDs
	if !requestIsAdmin(c) {
		ids = slices.DeleteFunc(slices.Clone(ids), db.FindingIsPrivate) // a member never deletes a private scan's finding
	}
	n, err := db.DeleteFindings(ids)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	audit(c, "findings.delete", "", fmt.Sprintf("%d deleted", n))
	c.JSON(http.StatusOK, gin.H{"deleted": n, "by": "ids"})
}
