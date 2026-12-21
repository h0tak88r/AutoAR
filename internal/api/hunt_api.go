package api

// HTTP API for the autonomous Hunt Run engine: create a run from a Bug-Bunny-
// style onboarding payload (instructions + scope + goals + files/creds/connector
// inputs), start/stop it, and read its run-graph (the exploration view). Launch
// and control are admin-only — a Hunt Run drives live, authorized testing; reads
// are open to any authenticated user.

import (
	"encoding/json"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/hunt"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// huntSvc is the process-wide background run manager.
var huntSvc = hunt.NewService(huntConcurrency())

// Wire the operator take-over signal: when a run pauses because it hit a
// bot-challenge/CAPTCHA it must not solve, surface it to the operator (a
// dashboard notification + the Discord monitoring channel) so they can solve it
// manually and resume. Best-effort; never solves the challenge itself.
func init() {
	huntSvc.OnOperatorNeeded = huntOnOperatorNeeded
	huntSvc.Logf = func(format string, args ...any) {
		utils.GetLogger().Infof("[hunt-engine] "+format, args...)
	}
	huntSvc.OnDone = func(runID, status string, err error) {
		if err != nil {
			utils.GetLogger().Errorf("[hunt-engine] run %s finished: status=%s err=%v", runID, status, err)
		} else {
			utils.GetLogger().Infof("[hunt-engine] run %s finished: status=%s", runID, status)
		}
	}
}

func huntOnOperatorNeeded(runID, message string) {
	_ = db.CreateNotification(db.Notification{
		Kind:  "hunt_operator",
		Title: "Hunt run needs you: solve a bot-challenge",
		Body:  message,
		Link:  "/ui/hunt?run=" + runID,
	})
	go utils.SendMonitorWebhook("**Hunt run needs operator take-over**\n" + message + "\nRun: " + runID + " - solve the challenge in a browser, then resume the run from the Hunt page.")
}

// huntConcurrency reads AUTOAR_HUNT_CONCURRENCY (default 2, min 1).
func huntConcurrency() int {
	if v := os.Getenv("AUTOAR_HUNT_CONCURRENCY"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return 2
}

// huntCreateReq is the onboarding payload for a new run.
type huntCreateReq struct {
	Target          string            `json:"target"`
	Program         string            `json:"program"`
	Platform        string            `json:"platform"`
	Instructions    string            `json:"instructions"`
	Scope           string            `json:"scope"`
	BudgetToolCalls int64             `json:"budget_tool_calls"`
	Goals           []string          `json:"goals"`  // optional seed goal titles
	Inputs          []db.HuntRunInput `json:"inputs"` // optional files/creds/connectors/notes
	Start           bool              `json:"start"`  // launch immediately
}

// apiHuntCreateRun creates a run, seeds goals + onboarding inputs, and optionally
// starts it. Admin-only.
func apiHuntCreateRun(c *gin.Context) {
	_ = db.Init()
	var req huntCreateReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	run, err := db.CreateRun(db.HuntRun{
		Target:          req.Target,
		Program:         req.Program,
		Platform:        req.Platform,
		Instructions:    req.Instructions,
		Scope:           req.Scope,
		BudgetToolCalls: req.BudgetToolCalls,
	})
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	for _, g := range req.Goals {
		if g == "" {
			continue
		}
		if _, err := db.AddNode(db.HuntNode{RunID: run.ID, Kind: db.NodeGoal, Title: g}); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
	}
	for _, in := range req.Inputs {
		in.RunID = run.ID
		if _, err := db.AddRunInput(in); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
	}
	audit(c, "hunt.run.create", run.ID, run.Target)
	if req.Start {
		if err := huntSvc.Start(run.ID); err != nil {
			c.JSON(http.StatusOK, gin.H{"status": "created", "run": run, "start_error": err.Error()})
			return
		}
		audit(c, "hunt.run.start", run.ID, "")
		c.JSON(http.StatusOK, gin.H{"status": "started", "run": run})
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "created", "run": run})
}

// apiHuntCapabilities lists the connector catalog so the onboarding UI can
// render the toggles, marking which are sensitive / need a secret / are live.
func apiHuntCapabilities(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"capabilities": hunt.Capabilities()})
}

// apiHuntListRuns lists recent runs, each flagged with whether it is in flight.
// Supports optional query params: status, program, since (unix epoch), limit.
func apiHuntListRuns(c *gin.Context) {
	_ = db.Init()
	f := db.HuntRunFilter{Limit: 100}
	if v := c.Query("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			f.Limit = n
		}
	}
	f.Status = c.Query("status")
	f.Program = c.Query("program")
	if v := c.Query("since"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			f.Since = n
		}
	}
	runs, err := db.ListRunsFiltered(f)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	type row struct {
		*db.HuntRun
		Live bool `json:"live"`
	}
	out := make([]row, 0, len(runs))
	for _, r := range runs {
		out = append(out, row{HuntRun: r, Live: huntSvc.IsRunning(r.ID)})
	}
	c.JSON(http.StatusOK, gin.H{"runs": out})
}

// apiHuntGetRun returns one run with its onboarding inputs and node counts.
func apiHuntGetRun(c *gin.Context) {
	_ = db.Init()
	run, err := db.GetRun(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if run == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "run not found"})
		return
	}
	inputs, _ := db.ListRunInputs(run.ID, "")
	nodes, _ := db.ListNodes(db.HuntNodeFilter{RunID: run.ID, Limit: 5000})
	counts := map[string]int{}
	for _, n := range nodes {
		counts[n.Kind]++
	}
	c.JSON(http.StatusOK, gin.H{
		"run":    run,
		"live":   huntSvc.IsRunning(run.ID),
		"inputs": inputs,
		"counts": counts,
	})
}

// apiHuntRunGraph returns the full run-graph (nodes + edges) — the exploration
// view (goals → intents → facts → findings).
func apiHuntRunGraph(c *gin.Context) {
	_ = db.Init()
	nodes, edges, err := db.RunGraph(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"nodes": nodes, "edges": edges})
}

// apiHuntRunFindings returns the REAL findings linked to this run — the same
// rows the global Findings tab shows, fetched by the finding_id the validator
// stamped on each confirmed finding node (no copy). Member-open like the other
// hunt reads.
func apiHuntRunFindings(c *gin.Context) {
	_ = db.Init()
	nodes, err := db.ListNodes(db.HuntNodeFilter{RunID: c.Param("id"), Kind: db.NodeFinding, Limit: 5000})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	seen := map[int64]bool{}
	rows := make([]*db.Finding, 0)
	type candidate struct {
		ID       string `json:"id"`
		Title    string `json:"title"`
		Host     string `json:"host"`
		Class    string `json:"class"`
		Severity string `json:"severity"`
		Status   string `json:"status"`
		Body     string `json:"body"`
		Model    string `json:"model,omitempty"`
	}
	candidates := make([]candidate, 0)
	for _, n := range nodes {
		if n.FindingID == 0 {
			candidates = append(candidates, candidate{
				ID: n.ID, Title: n.Title, Host: n.Host,
				Class: n.Class, Severity: n.Severity,
				Status: n.Status, Body: n.Body, Model: n.Model,
			})
			continue
		}
		if seen[n.FindingID] {
			continue
		}
		seen[n.FindingID] = true
		f, err := db.GetFinding(n.FindingID)
		if err != nil || f == nil {
			continue
		}
		rows = append(rows, f)
	}
	attachValidations(rows...)
	attachProgramURLs(rows...)
	attachCommentCounts(rows...)
	attachCollabs(rows...)
	c.JSON(http.StatusOK, gin.H{"findings": rows, "candidates": candidates, "total": len(rows) + len(candidates)})
}

// apiHuntRunCoverage returns the coverage cells in this run's scope (the run's
// target host and everything under it) — the Checks tab. One source of truth:
// these are the real hunt_coverage rows, the same the coverage map reads.
func apiHuntRunCoverage(c *gin.Context) {
	_ = db.Init()
	run, err := db.GetRun(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if run == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "run not found"})
		return
	}
	limit := 500
	if v := c.Query("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	}
	rows, total, err := db.ListHuntCoverage(db.HuntCoverageFilter{Target: run.Target, Limit: limit})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if rows == nil {
		rows = []*db.HuntCoverage{}
	}
	c.JSON(http.StatusOK, gin.H{"coverage": rows, "total": total})
}

// apiHuntStartRun launches an existing run. Admin-only.
func apiHuntStartRun(c *gin.Context) {
	_ = db.Init()
	id := c.Param("id")
	run, err := db.GetRun(id)
	if err != nil || run == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "run not found"})
		return
	}
	if err := huntSvc.Start(id); err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		return
	}
	audit(c, "hunt.run.start", id, "")
	c.JSON(http.StatusOK, gin.H{"status": "started"})
}

// apiHuntStopRun pauses a running run (resumable). Admin-only.
func apiHuntStopRun(c *gin.Context) {
	_ = db.Init()
	id := c.Param("id")
	if !huntSvc.Stop(id) {
		c.JSON(http.StatusOK, gin.H{"status": "not running"})
		return
	}
	audit(c, "hunt.run.stop", id, "")
	c.JSON(http.StatusOK, gin.H{"status": "stopping"})
}

// apiHuntResumeRun resumes a run that paused for operator take-over (it hit a
// bot-challenge the engine would not solve) — or any paused/stopped run. The
// operator calls this AFTER solving the challenge by hand; the engine picks the
// re-queued work back up. Launching is the same background start; this is a
// separate endpoint so the "operator solved it, continue" action audits clearly.
func apiHuntResumeRun(c *gin.Context) {
	_ = db.Init()
	id := c.Param("id")
	run, err := db.GetRun(id)
	if err != nil || run == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "run not found"})
		return
	}
	if err := huntSvc.Start(id); err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		return
	}
	audit(c, "hunt.run.resume", id, run.Status)
	c.JSON(http.StatusOK, gin.H{"status": "resumed"})
}

// apiHuntAddInput attaches one onboarding input to a run. Admin-only.
func apiHuntAddInput(c *gin.Context) {
	_ = db.Init()
	var in db.HuntRunInput
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	in.RunID = c.Param("id")
	saved, err := db.AddRunInput(in)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	audit(c, "hunt.input.add", in.RunID, saved.Kind+":"+saved.Name)
	c.JSON(http.StatusOK, gin.H{"status": "added", "input": saved})
}

// apiHuntSetInput enables/disables one input (e.g. turning a connector on).
// Admin-only.
func apiHuntSetInput(c *gin.Context) {
	_ = db.Init()
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	if err := db.SetRunInputEnabled(c.Param("iid"), req.Enabled); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	audit(c, "hunt.input.toggle", c.Param("iid"), strconv.FormatBool(req.Enabled))
	c.JSON(http.StatusOK, gin.H{"status": "updated"})
}

// apiHuntDeleteInput removes one onboarding input. Admin-only.
func apiHuntDeleteInput(c *gin.Context) {
	_ = db.Init()
	if err := db.DeleteRunInput(c.Param("iid")); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	audit(c, "hunt.input.delete", c.Param("iid"), "")
	c.JSON(http.StatusOK, gin.H{"status": "deleted"})
}

// ── Hunt connector configuration ──

const connectorSettingPrefix = "hunt_conn_"

type ConnectorConfig struct {
	ID          string            `json:"id"`
	Label       string            `json:"label"`
	Kind        string            `json:"kind"`
	Endpoint    string            `json:"endpoint,omitempty"`
	AuthToken   string            `json:"auth_token,omitempty"`
	Extra       map[string]string `json:"extra,omitempty"`
	Enabled     bool              `json:"enabled"`
	Description string            `json:"description,omitempty"`
}

func apiHuntListConnectors(c *gin.Context) {
	all, err := db.GetAllSettings()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	var out []ConnectorConfig
	for k, v := range all {
		if !strings.HasPrefix(k, connectorSettingPrefix) {
			continue
		}
		var cc ConnectorConfig
		if json.Unmarshal([]byte(v), &cc) == nil {
			out = append(out, cc)
		}
	}
	caps := hunt.Capabilities()
	c.JSON(http.StatusOK, gin.H{"connectors": out, "capabilities": caps})
}

func apiHuntSaveConnector(c *gin.Context) {
	var cc ConnectorConfig
	if err := c.ShouldBindJSON(&cc); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	cc.ID = strings.TrimSpace(cc.ID)
	if cc.ID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "id is required"})
		return
	}
	raw, _ := json.Marshal(cc)
	if err := db.SetSetting(connectorSettingPrefix+cc.ID, string(raw)); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	audit(c, "hunt.connector.save", cc.ID, cc.Kind)
	c.JSON(http.StatusOK, gin.H{"status": "saved", "connector": cc})
}

func apiHuntDeleteConnector(c *gin.Context) {
	id := strings.TrimSpace(c.Param("id"))
	if id == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "id required"})
		return
	}
	if err := db.SetSetting(connectorSettingPrefix+id, ""); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	audit(c, "hunt.connector.delete", id, "")
	c.JSON(http.StatusOK, gin.H{"status": "deleted"})
}
