package api

// PoC-day settings and race-hit validation. Race passes run only when the
// operator starts one (the Race button / pocday_run); nothing queues CVEs on
// a schedule any more. Hits from any race pass can be validated by the AI
// agent, and the ones it confirms are posted to the findings channel with a
// report attached.
//
// Switch (setting or env): POCDAY_AUTOVALIDATE=off.

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/brain"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/logger"
	"github.com/h0tak88r/AutoAR/internal/triage"
)

const (
	raceValidateMaxPerScan = 5
)

// pocdaySwitch reads an on/off switch: the setting wins, then the env;
// default on.
func pocdaySwitch(key string) bool {
	if v, _ := db.GetSetting(key); strings.TrimSpace(v) != "" {
		return !strings.EqualFold(strings.TrimSpace(v), "off")
	}
	return !strings.EqualFold(strings.TrimSpace(os.Getenv(key)), "off")
}

func raceAutoValidateEnabled() bool { return pocdaySwitch("POCDAY_AUTOVALIDATE") }

// pocdayAutoRaceStatus is the radar page's view of the backlog. "enabled" is
// always false: scheduled races were removed.
func pocdayAutoRaceStatus() gin.H {
	counts, _ := db.CountPoCCVEsByRunState()
	if counts == nil {
		counts = map[string]int{}
	}
	return gin.H{
		"enabled":       false,
		"auto_validate": raceAutoValidateEnabled(),
		"poc_by_state":  counts,
	}
}

// PUT /api/pocday/settings {auto_validate?, approval?} (admin).
func apiPocdaySettings(c *gin.Context) {
	var body struct {
		AutoValidate *bool `json:"auto_validate"`
		Approval     *bool `json:"approval"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || (body.AutoValidate == nil && body.Approval == nil) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "send auto_validate and/or approval"})
		return
	}
	onOff := map[bool]string{true: "on", false: "off"}
	if body.Approval != nil {
		if err := db.SetSetting(cveScanApprovalKey, onOff[*body.Approval]); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		audit(c, "pocday.approval", "", onOff[*body.Approval])
	}
	if body.AutoValidate != nil {
		if err := db.SetSetting("POCDAY_AUTOVALIDATE", onOff[*body.AutoValidate]); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		audit(c, "pocday.auto_validate", "", onOff[*body.AutoValidate])
	}
	c.JSON(http.StatusOK, pocdayAutoRaceStatus())
}

// ── race hits → agent validation → Discord report ───────────────────────────

// isRaceScan reports whether a scan is a race pass (PoC-day or the template
// watcher's): their ids are race-<cve>-<timestamp>.
func isRaceScan(scanID string) bool { return strings.HasPrefix(scanID, "race-cve-") }

// raceAutoValidate queues the agent validation of a race pass's findings
// (after Findings ingested them). At most raceValidateMaxPerScan per scan —
// a template that hits hundreds of hosts is usually the template's fault,
// and the first few verdicts say so. Highest severity first; findings with a
// human verdict or an existing validation are left alone.
func raceAutoValidate(scanID string) int {
	if !isRaceScan(scanID) || !raceAutoValidateEnabled() || !brain.Available() {
		return 0
	}
	rows, _, err := db.ListFindings(db.FindingFilter{ScanID: scanID, Limit: 200})
	if err != nil || len(rows) == 0 {
		return 0
	}
	ids := make([]int64, 0, len(rows))
	for _, f := range rows {
		ids = append(ids, f.ID)
	}
	have, err := db.FindingValidationsFor(ids)
	if err != nil {
		return 0
	}
	sort.SliceStable(rows, func(i, j int) bool {
		return triage.SeverityRank(rows[i].Severity) > triage.SeverityRank(rows[j].Severity)
	})
	queued := 0
	for _, f := range rows {
		if queued >= raceValidateMaxPerScan {
			break
		}
		if have[f.ID] != nil || (f.AI != nil && f.AI.HumanVerdict != "") {
			continue
		}
		if enqueueFindingValidation(f.ID) {
			queued++
		}
	}
	if queued > 0 {
		logger.GetLogger().Infof("[VALIDATE] %s: queued %d race finding(s) for agent validation", scanID, queued)
	}
	return queued
}

// validationReportMD is the report draft built from an agent validation.
func validationReportMD(f *db.Finding, v *db.FindingValidation, host string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## Title\n%s\n\n", f.Title)
	fmt.Fprintf(&b, "## Summary\n%s\n\n", strings.TrimSpace(v.Summary))
	b.WriteString("## Details\n")
	if f.CVE != "" {
		fmt.Fprintf(&b, "- CVE: %s\n", f.CVE)
	}
	fmt.Fprintf(&b, "- Host: %s\n", host)
	if f.MatchedAt != "" {
		fmt.Fprintf(&b, "- Matched at: %s\n", f.MatchedAt)
	}
	if f.TemplateID != "" {
		fmt.Fprintf(&b, "- Template: %s\n", f.TemplateID)
	}
	fmt.Fprintf(&b, "- Severity (agent): %s\n\n", firstNonEmptyStr(v.Severity, f.Severity))
	fmt.Fprintf(&b, "## Steps to Reproduce\n%s\n\n", firstNonEmptyStr(strings.TrimSpace(v.Reproduction), "1. "+firstNonEmptyStr(f.MatchedAt, host)))
	if e := strings.TrimSpace(v.Evidence); e != "" {
		fmt.Fprintf(&b, "## Evidence\n%s\n\n", e)
	}
	if n := strings.TrimSpace(v.NextSteps); n != "" {
		fmt.Fprintf(&b, "## Before filing\n%s\n\n", n)
	}
	fmt.Fprintf(&b, "---\nValidated by the AutoAR AI agent (%s, %d%% confidence, %d steps, session %s). Re-check by hand and confirm scope before submitting.\n",
		strings.ReplaceAll(v.Verdict, "_", " "), v.Confidence, v.Steps, v.SessionID)
	return b.String()
}

// Seams for tests.
var (
	postFindingDiscord = triage.NotifyDiscord
	raceAutoValidateFn = raceAutoValidate
)

// reportValidatedFinding saves the agent's report on the finding (when it
// has none) and posts it to the findings channel with the report attached.
func reportValidatedFinding(f *db.Finding, v *db.FindingValidation, host string) error {
	report := validationReportMD(f, v, host)
	if strings.TrimSpace(f.ReportMD) == "" {
		_ = db.UpdateFindingFields(f.ID, db.FindingEdit{ReportMD: &report})
	} else {
		report = f.ReportMD
	}
	rec := &db.TriageRecord{ID: firstNonEmptyStr(f.FKey, fmt.Sprintf("finding-%d", f.ID)), ScanID: f.ScanID,
		TemplateID: f.TemplateID, Title: "[agent] " + f.Title, Host: host, MatchedAt: f.MatchedAt, Severity: f.Severity,
		Verdict: v.Verdict, Confidence: v.Confidence, Reason: v.Summary, AISeverity: v.Severity,
		Reportable: v.Reportable, ReportMD: report}
	if programs := raceProgramsForHost(raceHostOf(host)); len(programs) > 0 {
		p := programs[0]
		if p.InScope && catalogProgramInactive(programPauseStates(), p) == "" {
			rec.Scope, rec.ScopeProgram = "in", p.Source+" "+p.Handle
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := postFindingDiscord(ctx, rec, loadTriageConfig()); err != nil {
		return err
	}
	if f.FKey != "" && f.AI != nil {
		_ = db.SetTriageNotified(f.FKey, time.Now().Unix(), "agent validation report sent to Discord")
	}
	return nil
}
