package api

// Actions on findings: load one, send it to Discord, import a scan, delete.

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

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

// GET /api/findings/:id — one finding with its evidence.
func apiGetFinding(c *gin.Context) {
	if f, ok := findingFromParam(c); ok {
		attachProgramURLs(f)
		attachCollabs(f)
		c.JSON(http.StatusOK, gin.H{"finding": withReport(f)})
	}
}

// hideInFinding takes the passwords and tokens out of a finding before a hunt reads it:
// agents leave those of the test accounts in the evidence. The notes of a hunt's or a
// typed-in finding repeat the evidence, and Short is their first line. Only what is read
// changes, never what is stored.
func hideInFinding(f *db.Finding) {
	hide := secretsMask()
	f.Evidence = hideInEvidence(f.Evidence, hide)
	if notes := hide(f.Notes); notes != f.Notes {
		f.Notes = notes
		f.Short = clipRunes(strings.Join(strings.Fields(notes), " "), 160) // the old one may end within a token
	}
	f.Short = hide(f.Short)
	if f.AI != nil {
		f.AI.ReportMD = hide(f.AI.ReportMD)
	}
}

// secretsMask hides the test accounts' passwords and tokens, and whatever else signs in.
func secretsMask() func(string) string {
	accounts, err := huntAccountMask()
	return func(s string) string {
		if err != nil && s != "" {
			return "(hidden)" // nobody can tell what is in it
		}
		if s == "" {
			return s
		}
		return memberText(accounts, s)
	}
}

func memberText(accounts *strings.Replacer, s string) string {
	return hideHuntValue(writeupTokenField, redactHuntText(accounts.Replace(s)))
}

// hideInEvidence hides in evidence of either kind. In JSON every text is taken on its own:
// over the whole of it a value with a quotation mark would only go in part, and what is
// left would be no JSON any more.
func hideInEvidence(s string, hide func(string) string) string {
	v, ok := evidenceJSON(s)
	if !ok {
		return hide(s)
	}
	changed := false
	var walk func(v any, secret bool) any
	walk = func(v any, secret bool) any {
		switch v := v.(type) {
		case string:
			to := hide(v)
			if secret && v != "" && !huntStandIn.MatchString(v) {
				to = "(hidden)"
			}
			changed = changed || to != v
			return to
		case []any:
			for i := range v {
				v[i] = walk(v[i], secret)
			}
		case map[string]any:
			for k, one := range v {
				// {"password": "x"}: only the name says that x is one.
				probe := strconv.Quote(k) + `:"0123456789abcdef"`
				v[k] = walk(one, hide(probe) != probe)
			}
		}
		return v
	}
	if v = walk(v, false); !changed {
		return s
	}
	return evidenceText(v)
}

// POST /api/findings/:id/notify — send the finding to the Discord findings
// channel with its report.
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
	report := f.ReportMD
	if strings.TrimSpace(report) == "" && f.AI != nil {
		report = f.AI.ReportMD // the draft of an AI review from before
	}
	if err := triage.NotifyDiscord(ctx, f, report); err != nil {
		return 0, err
	}
	now := time.Now().Unix()
	if f.FKey != "" && f.AI != nil {
		_ = db.SetTriageNotified(f.FKey, now, "sent to Discord by "+firstNonEmptyStr(actor, "dashboard"))
	}
	return now, nil
}

// POST /api/findings/import-scan {scan_id, include_info} — pull a scan's hits
// into Findings (queued).
func apiFindingsImportScan(c *gin.Context) {
	var body struct {
		ScanID      string `json:"scan_id"`
		IncludeInfo bool   `json:"include_info"`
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
	queueScanImport(scanImport{ScanID: id, Reason: "import", IncludeInfo: body.IncludeInfo}, true)
	audit(c, "findings.import", id, "")
	c.JSON(http.StatusAccepted, gin.H{"queued": true, "scan_id": id})
}

// POST /api/findings/bulk-delete {ids:[...]} or {filter:{...}} — delete an
// explicit set of ids (what the page sends), or everything a filter matches.
// The filter is the same one GET /api/findings takes.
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
