package api

// PoC-day auto-race: the scheduled sweep of the CVE backlog. The radar queues
// the PoCs it confirms itself, but PoC-published CVEs also arrive by other
// paths that never reach the queue (the daily brief writes straight into the
// cves table, PoCs flagged while the pipeline was off, older rows). Every
// pocdayAutoRaceEvery the bridge tick takes a few of those never-run CVEs —
// newest PoC first — through the normal pipeline. Hits from any race pass are
// then validated by the AI agent, and the ones it confirms are posted to the
// findings channel with a report attached.
//
// Pacing: a few per tick, only while the PoC-day queue is idle (fresh radar
// PoCs always go first), and paused when fewer than pocdayAIReserve AI
// template calls are left today — that remainder belongs to fresh PoCs.
//
// Switches (setting or env): POCDAY_AUTORACE=off, POCDAY_AUTOVALIDATE=off.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/brain"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/logger"
	"github.com/h0tak88r/AutoAR/internal/triage"
)

const (
	pocdayAutoRaceEvery    = 30 * time.Minute
	pocdayAutoRaceBatch    = 3
	pocdayAIReserve        = 5 // AI template calls per day kept for fresh radar PoCs
	pocdayAutoRaceReason   = "auto-race: PoC public, never run"
	pocdayAutoRaceStatsKey = "pocday_autorace_stats"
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

func pocdayAutoRaceEnabled() bool   { return pocdayEnabled() && pocdaySwitch("POCDAY_AUTORACE") }
func raceAutoValidateEnabled() bool { return pocdaySwitch("POCDAY_AUTOVALIDATE") }

func pocdayAutoRaceBatchSize() int {
	if v, _ := db.GetSetting("POCDAY_AUTORACE_BATCH"); v != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 1 && n <= 20 {
			return n
		}
	}
	return pocdayAutoRaceBatch
}

// pocdayAutoRaceStats is what the last tick did (the radar page shows it).
type pocdayAutoRaceStats struct {
	At      int64    `json:"at"`
	Queued  []string `json:"queued"`
	Backlog int      `json:"backlog"` // never-run PoC CVEs left after this tick
	Paused  string   `json:"paused,omitempty"`
}

var (
	pocdayAutoRaceMu   sync.Mutex
	pocdayAutoRaceLast time.Time
)

// pocdayAutoRaceTick queues the next never-run PoC CVEs. Returns how many.
func pocdayAutoRaceTick(now time.Time) int {
	if !pocdayAutoRaceEnabled() {
		return 0
	}
	pocdayAutoRaceMu.Lock()
	if !pocdayAutoRaceLast.IsZero() && now.Sub(pocdayAutoRaceLast) < pocdayAutoRaceEvery {
		pocdayAutoRaceMu.Unlock()
		return 0
	}
	pocdayAutoRaceMu.Unlock()

	stats := pocdayAutoRaceStats{At: now.Unix(), Queued: []string{}}
	save := func() {
		if b, err := json.Marshal(stats); err == nil {
			_ = db.SetSetting(pocdayAutoRaceStatsKey, string(b))
		}
	}
	// Fresh radar PoCs and retries first: wait for an idle queue (the next
	// bridge tick looks again, so this costs at most 5 minutes).
	if cur, queued := pocdayQueueSnapshot(); cur != "" || len(queued) > 0 {
		return 0
	}
	pocdayAutoRaceMu.Lock()
	pocdayAutoRaceLast = now
	pocdayAutoRaceMu.Unlock()

	if pocdayAIEnabled() {
		if used, max := pocdayAIBudgetUsage(now); max-used <= pocdayAIReserve {
			_, stats.Backlog, _ = db.ListUnracedPoCCVEs(0, pocdayMinCVSS)
			stats.Paused = fmt.Sprintf("AI template budget: %d/%d used today — the last %d are kept for fresh PoCs", used, max, pocdayAIReserve)
			save()
			return 0
		}
	}
	recs, total, err := db.ListUnracedPoCCVEs(pocdayAutoRaceBatchSize(), pocdayMinCVSS)
	if err != nil {
		logger.GetLogger().Infof("[POC-DAY] auto-race: backlog query failed: %v", err)
		return 0
	}
	for _, r := range recs {
		if pocdayRequeueFn(r.CVEID, pocdayAutoRaceReason, false) {
			stats.Queued = append(stats.Queued, r.CVEID)
		}
	}
	stats.Backlog = total - len(stats.Queued)
	save()
	if len(stats.Queued) > 0 {
		logger.GetLogger().Infof("[POC-DAY] auto-race: queued %s (%d never-run left)", strings.Join(stats.Queued, ", "), stats.Backlog)
	}
	return len(stats.Queued)
}

// pocdayAutoRaceStatus is the radar page's view of the backlog.
func pocdayAutoRaceStatus() gin.H {
	var st pocdayAutoRaceStats
	if v, _ := db.GetSetting(pocdayAutoRaceStatsKey); v != "" {
		_ = json.Unmarshal([]byte(v), &st)
	}
	counts, _ := db.CountPoCCVEsByRunState()
	if counts == nil {
		counts = map[string]int{}
	}
	return gin.H{
		"enabled":       pocdayAutoRaceEnabled(),
		"auto_validate": raceAutoValidateEnabled(),
		"every_minutes": int(pocdayAutoRaceEvery / time.Minute),
		"batch":         pocdayAutoRaceBatchSize(),
		"last":          st,
		"poc_by_state":  counts,
	}
}

// PUT /api/pocday/settings {auto_race?, auto_validate?} (admin).
func apiPocdaySettings(c *gin.Context) {
	var body struct {
		AutoRace     *bool `json:"auto_race"`
		AutoValidate *bool `json:"auto_validate"`
		Approval     *bool `json:"approval"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || (body.AutoRace == nil && body.AutoValidate == nil && body.Approval == nil) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "send auto_race, auto_validate and/or approval"})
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
	if body.AutoRace != nil {
		if err := db.SetSetting("POCDAY_AUTORACE", onOff[*body.AutoRace]); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		if *body.AutoRace { // run on the next bridge tick, not 30 minutes later
			pocdayAutoRaceMu.Lock()
			pocdayAutoRaceLast = time.Time{}
			pocdayAutoRaceMu.Unlock()
		}
		audit(c, "pocday.auto_race", "", onOff[*body.AutoRace])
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
