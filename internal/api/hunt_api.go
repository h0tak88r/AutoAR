package api

// HTTP API for the autonomous Hunt Run engine: create a run from a Bug-Bunny-
// style onboarding payload (instructions + scope + goals + files/creds/connector
// inputs), start/stop it, and read its run-graph (the exploration view). Open to
// every signed-in user; secrets in a run's text are hidden from members.

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/hunt"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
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

// huntRunView is a run as the API shows it: tokens and passwords typed into its
// text are hidden unless full is set. The engine reads the original.
func huntRunView(run *db.HuntRun, full bool) *db.HuntRun {
	if run == nil || full {
		return run
	}
	out := *run
	out.Instructions = hunt.MaskSecrets(run.Instructions)
	out.Scope = hunt.MaskSecrets(run.Scope)
	return &out
}

// huntNodesView is huntRunView for graph nodes: goals are typed by people, and
// a worker's notes can quote the token it was given.
func huntNodesView(nodes []*db.HuntNode, full bool) []*db.HuntNode {
	if full {
		return nodes
	}
	out := make([]*db.HuntNode, len(nodes))
	for i, n := range nodes {
		m := *n
		m.Title, m.Body = hunt.MaskSecrets(n.Title), hunt.MaskSecrets(n.Body)
		out[i] = &m
	}
	return out
}

func huntInputView(in *db.HuntRunInput, full bool) *db.HuntRunInput {
	if in == nil || full {
		return in
	}
	m := *in
	m.Name, m.Ref, m.Detail = hunt.MaskSecrets(in.Name), hunt.MaskSecrets(in.Ref), hunt.MaskSecrets(in.Detail)
	return &m
}

func huntInputsView(inputs []*db.HuntRunInput, full bool) []*db.HuntRunInput {
	out := make([]*db.HuntRunInput, len(inputs))
	for i, in := range inputs {
		out[i] = huntInputView(in, full)
	}
	return out
}

// huntSecretWarning is shown when a new run's text holds what looks like a
// token or password.
const huntSecretWarning = "The run's text contains what looks like a token or password. Save it as a test account for the target instead: the run uses those by itself."

// huntRunModels counts a run's nodes by the model that wrote them.
func huntRunModels(nodes []*db.HuntNode) map[string]int {
	out := map[string]int{}
	for _, n := range nodes {
		label := n.Model
		if label == db.ModelNone {
			continue
		}
		if n.ModelNote != "" {
			label += " (" + n.ModelNote + ")"
		}
		out[label]++
	}
	return out
}

// startHuntRun launches a run because a person asked for it.
func startHuntRun(id string) error {
	if err := huntSvc.Start(id); err != nil {
		return err
	}
	return db.ResetAutoResumes(id)
}

// stopHuntRun pauses a run. It also works on a run that is only marked as
// running, or that waits to continue by itself after a restart. It returns
// "stopping", "paused" or "not running".
func stopHuntRun(id string) (string, error) {
	if huntSvc.Stop(id) {
		return "stopping", nil
	}
	released := false
	idle, err := huntSvc.WhileIdle(id, func() (err error) {
		released, err = db.ReleaseRun(id)
		return err
	})
	switch {
	case err != nil:
		return "", err
	case !idle: // started this moment
		huntSvc.Stop(id)
		return "stopping", nil
	case released:
		return "paused", nil
	}
	return "not running", nil
}

// apiHuntCreateRun creates a run, seeds goals + onboarding inputs, and optionally
// starts it.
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
		if _, err := db.AddNode(db.HuntNode{RunID: run.ID, Kind: db.NodeGoal, Title: g, Model: db.ModelNone}); err != nil {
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
	resp := gin.H{"status": "created", "run": huntRunView(run, requestIsAdmin(c))}
	if hunt.HasSecrets(req.Instructions) || hunt.HasSecrets(req.Scope) || hunt.HasSecrets(strings.Join(req.Goals, "\n")) {
		resp["warning"] = huntSecretWarning
	}
	if req.Start {
		if err := startHuntRun(run.ID); err != nil {
			resp["start_error"] = err.Error()
			c.JSON(http.StatusOK, resp)
			return
		}
		audit(c, "hunt.run.start", run.ID, "")
		resp["status"] = "started"
	}
	c.JSON(http.StatusOK, resp)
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
		// Hidden for admins too: a list is on screen without anyone asking for the text.
		out = append(out, row{HuntRun: huntRunView(r, false), Live: huntSvc.IsRunning(r.ID)})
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
		"run":    huntRunView(run, requestIsAdmin(c)),
		"live":   huntSvc.IsRunning(run.ID),
		"inputs": huntInputsView(inputs, requestIsAdmin(c)),
		"counts": counts,
		"models": huntRunModels(nodes),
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
	c.JSON(http.StatusOK, gin.H{"nodes": huntNodesView(nodes, requestIsAdmin(c)), "edges": edges})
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
		// ModelNote and ValidatorModel are as on db.HuntNode.
		ModelNote      string `json:"model_note,omitempty"`
		ValidatorModel string `json:"validator_model,omitempty"`
	}
	candidates := make([]candidate, 0)
	for _, n := range huntNodesView(nodes, requestIsAdmin(c)) {
		if n.FindingID == 0 {
			candidates = append(candidates, candidate{
				ID: n.ID, Title: n.Title, Host: n.Host,
				Class: n.Class, Severity: n.Severity,
				Status: n.Status, Body: n.Body, Model: n.Model,
				ModelNote: n.ModelNote, ValidatorModel: n.ValidatorModel,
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

// huntCheckRow is one coverage cell on the Checks tab. A finding cell names the
// finding it became, or the candidate that still waits for the validator.
type huntCheckRow struct {
	*db.HuntCoverage
	FindingID   int64  `json:"finding_id,omitempty"`
	CandidateID string `json:"candidate_id,omitempty"`
}

// apiHuntRunCoverage is the Checks tab: the coverage cells this run recorded,
// or with view=all every cell known about its target, whoever recorded it and
// whenever. The rows are the real hunt_coverage rows, as on the coverage map.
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
	view := c.DefaultQuery("view", "run")
	f := db.HuntCoverageFilter{RunID: run.ID, Limit: limit}
	switch view {
	case "run":
	case "all":
		f = db.HuntCoverageFilter{Target: run.Target, Limit: limit}
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "view must be run or all"})
		return
	}
	rows, total, err := db.ListHuntCoverage(f)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	full := requestIsAdmin(c)
	out := make([]huntCheckRow, 0, len(rows))
	runFindings := map[string][]*db.HuntNode{} // run id → its finding nodes
	exists := map[int64]bool{}
	stillThere := func(id int64) bool {
		ok, known := exists[id]
		if !known {
			f, err := db.GetFinding(id)
			ok = err == nil && f != nil
			exists[id] = ok
		}
		return ok
	}
	for _, r := range rows {
		row := huntCheckRow{HuntCoverage: r}
		if r.Result == db.CoverageFinding && r.RunID != "" {
			nodes, ok := runFindings[r.RunID]
			if !ok {
				nodes, _ = db.ListNodes(db.HuntNodeFilter{RunID: r.RunID, Kind: db.NodeFinding, Limit: 5000})
				runFindings[r.RunID] = nodes
			}
			if n := huntCellFinding(r, nodes); n != nil {
				switch {
				case n.FindingID != 0 && stillThere(n.FindingID):
					row.FindingID = n.FindingID
				case n.FindingID == 0 && r.RunID == run.ID:
					row.CandidateID = n.ID
				}
			}
		}
		if !full {
			r.Area, r.Detail = hunt.MaskSecrets(r.Area), hunt.MaskSecrets(r.Detail)
		}
		out = append(out, row)
	}
	c.JSON(http.StatusOK, gin.H{"coverage": out, "total": total, "view": view})
}

// huntCellFinding is the finding node a cell stands for, or nil when that is
// not certain: nodes are the finding nodes of the run that recorded the cell.
func huntCellFinding(cell *db.HuntCoverage, nodes []*db.HuntNode) *db.HuntNode {
	var same, named []*db.HuntNode
	for _, n := range nodes {
		if n.Host != cell.Host || n.Class != cell.Class {
			continue
		}
		if n.Title == cell.Area { // the validator names its cell after the candidate
			return n
		}
		same = append(same, n)
		if hunt.MentionsArea(n.Title+"\n"+n.Body, cell.Area) {
			named = append(named, n)
		}
	}
	switch {
	case len(named) == 1:
		return named[0]
	case len(named) == 0 && len(same) == 1:
		return same[0]
	}
	return nil
}

// apiHuntStartRun launches an existing run.
func apiHuntStartRun(c *gin.Context) {
	_ = db.Init()
	id := c.Param("id")
	run, err := db.GetRun(id)
	if err != nil || run == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "run not found"})
		return
	}
	if err := startHuntRun(id); err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		return
	}
	audit(c, "hunt.run.start", id, "")
	c.JSON(http.StatusOK, gin.H{"status": "started"})
}

// apiHuntStopRun pauses a run (resumable), also one nobody is executing.
func apiHuntStopRun(c *gin.Context) {
	_ = db.Init()
	id := c.Param("id")
	status, err := stopHuntRun(id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if status != "not running" {
		audit(c, "hunt.run.stop", id, "")
	}
	c.JSON(http.StatusOK, gin.H{"status": status})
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
	if err := startHuntRun(id); err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		return
	}
	audit(c, "hunt.run.resume", id, run.Status)
	c.JSON(http.StatusOK, gin.H{"status": "resumed"})
}

// apiHuntAddInput attaches one onboarding input to a run.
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
	c.JSON(http.StatusOK, gin.H{"status": "added", "input": huntInputView(saved, requestIsAdmin(c))})
}

// apiHuntSetInput enables/disables one input (e.g. turning a connector on).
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

// apiHuntDeleteInput removes one onboarding input.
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

const (
	connectorSettingPrefix = "hunt_conn_"
	huntBadEndpoint        = "the endpoint must be an http:// or https:// address, or stdio: and a command"
)

type ConnectorConfig struct {
	ID        string            `json:"id"`
	Label     string            `json:"label"`
	Kind      string            `json:"kind"`
	Endpoint  string            `json:"endpoint,omitempty"`
	AuthToken string            `json:"auth_token,omitempty"`
	Extra     map[string]string `json:"extra,omitempty"`
	Enabled   bool              `json:"enabled"`
	// Sensitive: it reaches phone numbers, mailboxes, account creation or payments.
	// The engine gets it only with AUTOAR_HUNT_ALLOW_SENSITIVE=1, and a person
	// approves every call.
	Sensitive   bool   `json:"sensitive,omitempty"`
	Description string `json:"description,omitempty"`
}

// hideSecrets leaves the page what it needs to know: that a token is saved, and
// the names of the other headers.
func (cc *ConnectorConfig) hideSecrets() {
	if cc.AuthToken != "" {
		cc.AuthToken = "[hidden]"
	}
	for k := range cc.Extra {
		cc.Extra[k] = "[hidden]"
	}
}

// huntFillSavedConnector completes a connector that is saved or tested again without
// a token: the saved secrets stay, but never go to another address. It returns the
// saved connector.
func huntFillSavedConnector(cc *ConnectorConfig) (ConnectorConfig, error) {
	var old ConnectorConfig
	saved, err := db.GetSetting(connectorSettingPrefix + cc.ID)
	if err != nil {
		return old, err
	}
	if json.Unmarshal([]byte(saved), &old) != nil || old.Endpoint != cc.Endpoint {
		return old, nil
	}
	if cc.AuthToken == "" {
		cc.AuthToken = old.AuthToken
	}
	if cc.Extra == nil {
		cc.Extra = old.Extra
	}
	return old, nil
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
			cc.hideSecrets()
			out = append(out, cc)
		}
	}
	caps := hunt.Capabilities()
	c.JSON(http.StatusOK, gin.H{"connectors": out, "capabilities": caps, "sensitive_allowed": huntSensitiveAllowed()})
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
	if cc.Kind == "mcp_server" {
		if _, ok := huntConnectorMCP(cc); !ok {
			c.JSON(http.StatusBadRequest, gin.H{"error": huntBadEndpoint})
			return
		}
	}
	if _, err := huntFillSavedConnector(&cc); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	raw, _ := json.Marshal(cc)
	if err := db.SetSetting(connectorSettingPrefix+cc.ID, string(raw)); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	audit(c, "hunt.connector.save", cc.ID, cc.Kind)
	cc.hideSecrets()
	c.JSON(http.StatusOK, gin.H{"status": "saved", "connector": cc})
}

// apiHuntTestConnector asks the hunt engine to connect to an MCP server as a hunt
// does, so the engine's address rules apply. The body is a connector as the form has
// it, or only the id of a saved one.
func apiHuntTestConnector(c *gin.Context) {
	var cc ConnectorConfig
	if err := c.ShouldBindJSON(&cc); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	cc.ID, cc.Kind = strings.TrimSpace(cc.ID), "mcp_server"
	var err error
	if cc.Endpoint = strings.TrimSpace(cc.Endpoint); cc.Endpoint != "" {
		_, err = huntFillSavedConnector(&cc)
	} else {
		cc, err = huntFillSavedConnector(&ConnectorConfig{ID: cc.ID})
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if cc.ID == "" {
		cc.ID = "test"
	}
	w, ok := huntConnectorMCP(cc)
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{"error": huntBadEndpoint})
		return
	}
	cl, err := huntengine.NewClient()
	if err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": "The hunt engine is off, so there is nothing to test the connector with."})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 15*time.Second)
	defer cancel()
	var result struct {
		OK    bool   `json:"ok"`
		Tools int    `json:"tools"`
		Error string `json:"error,omitempty"`
	}
	if err := cl.JSON(ctx, http.MethodPost, "/api/mcp/test", map[string]any{"name": w.name, "transport": w.transport, "url": w.url,
		"command": w.command, "args": json.RawMessage(w.argsJSON()), "env": w.env()}, &result); err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": "The hunt engine did not answer, so the connector was not tested."})
		return
	}
	audit(c, "hunt.connector.test", cc.ID, "")
	c.JSON(http.StatusOK, result)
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
