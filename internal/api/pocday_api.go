package api

// PoC-day dashboard/API endpoints: pipeline state for the CVE Radar page, one
// run's detail (with the template that ran), and a manual "race it now".

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

var (
	fpCoverageMu    sync.Mutex
	fpCoverageCache db.FingerprintCoverageStats
	fpCoverageAt    time.Time
	fpCoverageBusy  bool
)

// fingerprintCoverageCached counts at most once a minute (a full table count).
// The first call waits for the count; later ones get the last count at once
// while a new one is made, so that no page waits for it.
func fingerprintCoverageCached() db.FingerprintCoverageStats {
	fpCoverageMu.Lock()
	defer fpCoverageMu.Unlock()
	switch {
	case fpCoverageAt.IsZero():
		if s, err := db.FingerprintCoverage(); err == nil {
			fpCoverageCache, fpCoverageAt = s, time.Now()
		}
	case time.Since(fpCoverageAt) >= time.Minute && !fpCoverageBusy:
		fpCoverageBusy = true
		go utils.GuardedRun("fingerprint-coverage", func() {
			var s db.FingerprintCoverageStats
			err := errors.New("not counted")
			defer func() {
				fpCoverageMu.Lock()
				defer fpCoverageMu.Unlock()
				fpCoverageBusy = false
				if err == nil {
					fpCoverageCache, fpCoverageAt = s, time.Now()
				}
			}()
			s, err = db.FingerprintCoverage()
		})
	}
	return fpCoverageCache
}

// pocdayMetrics summarises the last 7 days of runs.
type pocdayMetricsOut struct {
	Runs7d            int   `json:"runs_7d"`
	Done7d            int   `json:"done_7d"`
	Hits7d            int   `json:"hits_7d"`
	AITemplates7d     int   `json:"ai_templates_7d"`
	MedianPoCToResult int64 `json:"median_poc_to_result_s"` // 0 = no data
	MedianPoCToStart  int64 `json:"median_poc_to_start_s"`
}

func pocdayMetrics(runs []*db.PocdayRun, now time.Time) pocdayMetricsOut {
	var m pocdayMetricsOut
	var toResult, toStart []int64
	for _, r := range runs {
		if now.Sub(time.Unix(r.QueuedAt, 0)) > 7*24*time.Hour {
			continue
		}
		m.Runs7d++
		if r.TemplateSource == "ai" {
			m.AITemplates7d++
		}
		if r.Status == pocdayDone {
			m.Done7d++
			m.Hits7d += r.Hits
			if r.PoCAt > 0 && r.FinishedAt >= r.PoCAt {
				toResult = append(toResult, r.FinishedAt-r.PoCAt)
			}
		}
		if r.PoCAt > 0 && r.StartedAt >= r.PoCAt {
			toStart = append(toStart, r.StartedAt-r.PoCAt)
		}
	}
	median := func(v []int64) int64 {
		if len(v) == 0 {
			return 0
		}
		sort.Slice(v, func(i, j int) bool { return v[i] < v[j] })
		return v[len(v)/2]
	}
	m.MedianPoCToResult, m.MedianPoCToStart = median(toResult), median(toStart)
	return m
}

// pocdayStatusPayload is shared by the API and the MCP pocday_status tool.
func pocdayStatusPayload(limit int) gin.H {
	runs, _ := db.ListPocdayRuns(limit)
	if runs == nil {
		runs = []*db.PocdayRun{}
	}
	cur, queued := pocdayQueueSnapshot()
	if queued == nil {
		queued = []string{}
	}
	var fh pocFirehoseStats
	if v, _ := db.GetSetting(pocFirehoseStatsKey); v != "" {
		_ = json.Unmarshal([]byte(v), &fh)
	}
	return gin.H{
		"enabled":                pocdayEnabled(),
		"radar_interval_minutes": int(cveRadarInterval() / time.Minute),
		"current":                cur,
		"queued":                 queued,
		"runs":                   runs,
		"metrics":                pocdayMetrics(runs, time.Now().UTC()),
		"fingerprints": gin.H{
			"enabled":  fingerprintBackfillEnabled(),
			"coverage": fingerprintCoverageCached(),
			"backfill": fingerprintBackfillSnapshot(),
		},
		"firehose":  fh,
		"auto_race": pocdayAutoRaceStatus(),
		"approval":  gin.H{"required": cveScanApprovalRequired(), "waiting": pocdayApprovalWaiting()},
	}
}

// pocdayAutoRaceStatus is the radar page's view of the backlog. "enabled" is
// always false: scheduled races were removed.
func pocdayAutoRaceStatus() gin.H {
	counts, _ := db.CountPoCCVEsByRunState()
	if counts == nil {
		counts = map[string]int{}
	}
	return gin.H{"enabled": false, "poc_by_state": counts}
}

// PUT /api/pocday/settings {approval}.
func apiPocdaySettings(c *gin.Context) {
	var body struct {
		Approval *bool `json:"approval"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Approval == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "send approval"})
		return
	}
	onOff := map[bool]string{true: "on", false: "off"}[*body.Approval]
	if err := saveEnvSetting(cveScanApprovalKey, onOff); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	audit(c, "pocday.approval", "", onOff)
	c.JSON(http.StatusOK, pocdayAutoRaceStatus())
}

// GET /api/pocday — pipeline state.
func apiPocdayStatus(c *gin.Context) {
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "100"))
	payload := pocdayStatusPayload(limit)
	if runs, ok := payload["runs"].([]*db.PocdayRun); ok {
		hide := scanRefHider(c)
		for _, r := range runs {
			if r != nil {
				hide(&r.ScanID)
				hide(&r.SweepScanID)
			}
		}
	}
	c.JSON(http.StatusOK, payload)
}

// pocdayTemplateText returns a run's template YAML when the path is one the
// pipeline wrote (under the results dir's template tree).
func pocdayTemplateText(path string) string {
	if strings.TrimSpace(path) == "" {
		return ""
	}
	root, err := filepath.Abs(filepath.Join(utils.GetResultsDir(), "global-subdomains", "templates"))
	if err != nil {
		return ""
	}
	abs, err := filepath.Abs(path)
	if err != nil || !strings.HasPrefix(abs, root+string(os.PathSeparator)) {
		return ""
	}
	b, err := os.ReadFile(abs)
	if err != nil {
		return ""
	}
	return string(b)
}

// POST /api/pocday/:cve/run {"template": "…"} — race a tracked CVE now (admin
// and members); with a template, run exactly that text on all live targets. A
// flagged CVE (false positive / not valid) is refused until unflagged.
func apiPocdayRunNow(c *gin.Context) {
	cve := strings.ToUpper(strings.TrimSpace(c.Param("cve")))
	if !cveIDRE.MatchString(cve) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid CVE id"})
		return
	}
	if !pocdayEnabled() {
		c.JSON(http.StatusConflict, gin.H{"error": "PoC-day is switched off (POCDAY=off)"})
		return
	}
	if rec, err := db.GetCVE(cve); err != nil || rec == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": cve + " is not tracked by the radar"})
		return
	}
	if f := cveFlagOf(cve); f != nil {
		c.JSON(http.StatusConflict, gin.H{"error": cve + " is " + cveFlagNote(f)})
		return
	}
	var body struct {
		Template *string `json:"template"`
	}
	if c.Request.ContentLength != 0 {
		if err := c.ShouldBindJSON(&body); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "send {template} or nothing"})
			return
		}
	}
	if body.Template != nil {
		queued, run, status, why := pocdayRunText(cve, *body.Template, firstNonEmptyStr(currentUsername(c), "dashboard"))
		if status != 0 {
			c.JSON(status, gin.H{"error": why})
			return
		}
		audit(c, "pocday.approve", cve, fmt.Sprintf("run now: %s template %s sha256:%s", run.TemplateSource, run.TemplateID, run.ApprovedSHA[:12]))
		c.JSON(http.StatusAccepted, gin.H{"queued": queued, "cve": cve, "note": pocdayApprovedNote(queued)})
		return
	}
	queued := pocdayEnqueue(cve, "manual run by "+firstNonEmptyStr(currentUsername(c), "dashboard"), true)
	audit(c, "pocday.run", cve, "")
	c.JSON(http.StatusAccepted, gin.H{"queued": queued, "cve": cve,
		"note": map[bool]string{true: "queued at the front", false: "already queued or running"}[queued]})
}
