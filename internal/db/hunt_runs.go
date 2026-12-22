package db

// Hunt run-graph: the durable "blackboard" a Hunt Run coordinates on.
//
// A Hunt Run is one autonomous audit of one target. The engine does not have
// agents message each other — they read and write ONE shared graph, and the
// graph is both the work queue and the memory (the model Bug Bunny's Board and
// ARTEX's exploration graph both use). A planner reads the graph and writes
// intents (scoped checks); worker agents claim queued intents, run them, and
// write back facts and candidate findings; a validator proves candidates. Every
// step is a typed node; how one step led to another is a typed edge.
//
//	nodes:  goal → intent → fact → finding  (+ hint, summary)
//	edges:  spawns, derived_from, yields, proves
//
// This file is only the store (the graph + the frontier-queue claim). The
// planner/worker/validator loop that drives it lives in the hunt engine and
// talks to the target through the existing scoped tools; nothing here makes a
// network request or calls a model.

import (
	crand "crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Run statuses. pending: created, not started. running: the loop is working it.
// paused: the operator held it (resumable). operator_needed: the loop hit a
// bot-challenge/CAPTCHA and paused itself to wait for a human operator to solve
// it and resume (resumable, same as paused — the engine never solves it). done:
// goals closed or budget spent. failed: the loop errored out. stopped: the
// operator ended it.
const (
	RunPending        = "pending"
	RunRunning        = "running"
	RunPaused         = "paused"
	RunOperatorNeeded = "operator_needed"
	RunDone           = "done"
	RunFailed         = "failed"
	RunStopped        = "stopped"
)

// Reasons a run is paused after a restart (HuntRun.StatusReason).
const (
	RunReasonRestart        = "stopped by a restart"
	RunReasonRestartResumes = "stopped by a restart; it continues by itself, one run after the other"
	RunReasonRestartGivenUp = "stopped by a restart; it was resumed 3 times without getting further, so start it by hand"
)

// maxRunAutoResumes is how often in a row a run is resumed after restarts
// without having finished a single check in between.
const maxRunAutoResumes = 3

// runAutoResumeWithin is how recently a run must have worked to continue by
// itself. AutoAR before 7.0 left a run marked running for good when its process
// ended, and nobody expects a hunt from weeks ago to start again.
const runAutoResumeWithin = 6 * time.Hour

var runStatuses = []string{RunPending, RunRunning, RunPaused, RunOperatorNeeded, RunDone, RunFailed, RunStopped}

// Node kinds. goal: an objective (one per vuln class, "…with a live PoC").
// intent: a scoped check a worker runs. fact: an observation (including a
// negative one — "blocked, 403"). finding: a candidate bug, proven or not.
// hint: a lead the planner should follow. summary: a compaction of earlier
// nodes (context control).
const (
	NodeGoal    = "goal"
	NodeIntent  = "intent"
	NodeFact    = "fact"
	NodeFinding = "finding"
	NodeHint    = "hint"
	NodeSummary = "summary"
)

var nodeKinds = []string{NodeGoal, NodeIntent, NodeFact, NodeFinding, NodeHint, NodeSummary}

// Node statuses. queued: waiting in the frontier (intents and candidate
// findings). running: a worker claimed it. done: finished (facts, summaries, a
// check that ran). verified / rejected: a finding the validator proved / ruled
// out. blocked: could not run (needs an account, a WAF, out of budget).
const (
	NodeQueued   = "queued"
	NodeRunning  = "running"
	NodeDone     = "done"
	NodeVerified = "verified"
	NodeRejected = "rejected"
	NodeBlocked  = "blocked"
)

var nodeStatuses = []string{NodeQueued, NodeRunning, NodeDone, NodeVerified, NodeRejected, NodeBlocked}

// Edge kinds. spawns: this node created that one (a finding spawns escalation
// intents). derived_from: that node is the evidence this one rests on. yields:
// a check yielded a fact or finding. proves: a fact/PoC proves a finding.
const (
	EdgeSpawns      = "spawns"
	EdgeDerivedFrom = "derived_from"
	EdgeYields      = "yields"
	EdgeProves      = "proves"
)

var edgeKinds = []string{EdgeSpawns, EdgeDerivedFrom, EdgeYields, EdgeProves}

func inSet(set []string, v string) bool {
	for _, s := range set {
		if s == v {
			return true
		}
	}
	return false
}

// HuntRun is one autonomous audit.
type HuntRun struct {
	ID           string `json:"id"` // the run id, also the primary key
	Target       string `json:"target"`
	Program      string `json:"program,omitempty"`
	Platform     string `json:"platform,omitempty"`
	Instructions string `json:"instructions,omitempty"`
	Scope        string `json:"scope,omitempty"`
	Status       string `json:"status"`
	// StatusReason says why the run is in this status, when it is not obvious.
	StatusReason string `json:"status_reason,omitempty"`
	// BudgetToolCalls caps how much work the run may do (0 = unbounded). The
	// loop stops when UsedToolCalls reaches it: a hunt is bounded by effort,
	// not by a wall-clock timer.
	BudgetToolCalls int64  `json:"budget_tool_calls"`
	UsedToolCalls   int64  `json:"used_tool_calls"`
	Session         string `json:"session,omitempty"`
	CreatedAt       int64  `json:"created_at"`
	UpdatedAt       int64  `json:"updated_at"`
}

// HuntNode is one typed step on the graph.
type HuntNode struct {
	ID       string `json:"id"`
	RunID    string `json:"run_id"`
	Kind     string `json:"kind"`
	Status   string `json:"status"`
	Title    string `json:"title"`
	Body     string `json:"body,omitempty"`
	Host     string `json:"host,omitempty"`
	Class    string `json:"class,omitempty"`    // vuln class, as in hunt_coverage
	Severity string `json:"severity,omitempty"` // for a finding node
	Worker   string `json:"worker,omitempty"`   // which worker claimed it
	// Model is the provider/model that wrote this node, ModelUnknown when it was
	// not recorded, or ModelNone when no model wrote it.
	Model string `json:"model,omitempty"`
	// ModelNote is ModelNoteConfigured for a stored label that was fixed text.
	ModelNote string `json:"model_note,omitempty"`
	// ValidatorModel is the provider/model that judged a candidate finding.
	ValidatorModel string `json:"validator_model,omitempty"`
	FindingID      int64  `json:"finding_id,omitempty"`
	AssetID        string `json:"asset_id,omitempty"` // links to asset_nodes.id (dual-graph cross-layer)
	CreatedAt      int64  `json:"created_at"`
	UpdatedAt      int64  `json:"updated_at"`
}

// Values of HuntNode.Model besides a provider/model pair, and its note.
const (
	ModelUnknown        = "unknown"
	ModelNone           = "none"
	ModelNoteConfigured = "configured, not measured"
)

// configuredModelLabels are the fixed texts nodes were stored with before the
// model that answered was recorded. They say what was planned, not what ran.
var configuredModelLabels = map[string]bool{
	"subscription:claude-opus+mythos":      true,
	"deepseek-ai/DeepSeek-V4.1-Flash-1214": true,
	"claude-opus-4-6":                      true,
}

func (h *HuntNode) describeModel() {
	if h.Model == "" {
		h.Model = ModelUnknown
	}
	if configuredModelLabels[h.Model] {
		h.ModelNote = ModelNoteConfigured
	}
}

// HuntEdge is one typed relation between two nodes.
type HuntEdge struct {
	ID        string `json:"id"`
	RunID     string `json:"run_id"`
	FromID    string `json:"from_id"`
	ToID      string `json:"to_id"`
	Kind      string `json:"kind"`
	CreatedAt int64  `json:"created_at"`
}

var huntRunsSchemaPG = []string{
	`CREATE TABLE IF NOT EXISTS hunt_runs (
		id TEXT PRIMARY KEY,
		target TEXT NOT NULL DEFAULT '',
		program TEXT NOT NULL DEFAULT '',
		platform TEXT NOT NULL DEFAULT '',
		instructions TEXT NOT NULL DEFAULT '',
		scope TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL DEFAULT 'pending',
		budget_tool_calls BIGINT NOT NULL DEFAULT 0,
		used_tool_calls BIGINT NOT NULL DEFAULT 0,
		session TEXT NOT NULL DEFAULT '',
		created_at BIGINT NOT NULL DEFAULT 0,
		updated_at BIGINT NOT NULL DEFAULT 0
	)`,
	`CREATE INDEX IF NOT EXISTS idx_hunt_runs_status ON hunt_runs(status)`,
	`CREATE INDEX IF NOT EXISTS idx_hunt_runs_updated ON hunt_runs(updated_at)`,
	`CREATE TABLE IF NOT EXISTS hunt_nodes (
		id TEXT PRIMARY KEY,
		run_id TEXT NOT NULL DEFAULT '',
		kind TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL DEFAULT '',
		title TEXT NOT NULL DEFAULT '',
		body TEXT NOT NULL DEFAULT '',
		host TEXT NOT NULL DEFAULT '',
		vclass TEXT NOT NULL DEFAULT '',
		severity TEXT NOT NULL DEFAULT '',
		worker TEXT NOT NULL DEFAULT '',
		model TEXT NOT NULL DEFAULT '',
		finding_id BIGINT NOT NULL DEFAULT 0,
		asset_id TEXT NOT NULL DEFAULT '',
		created_at BIGINT NOT NULL DEFAULT 0,
		updated_at BIGINT NOT NULL DEFAULT 0
	)`,
	`ALTER TABLE hunt_nodes ADD COLUMN IF NOT EXISTS model TEXT NOT NULL DEFAULT ''`,
	`CREATE INDEX IF NOT EXISTS idx_hunt_nodes_run ON hunt_nodes(run_id)`,
	`CREATE INDEX IF NOT EXISTS idx_hunt_nodes_queue ON hunt_nodes(run_id, kind, status, created_at)`,
	`CREATE INDEX IF NOT EXISTS idx_hunt_nodes_asset ON hunt_nodes(asset_id)`,
	`CREATE TABLE IF NOT EXISTS hunt_edges (
		id TEXT PRIMARY KEY,
		run_id TEXT NOT NULL DEFAULT '',
		from_id TEXT NOT NULL DEFAULT '',
		to_id TEXT NOT NULL DEFAULT '',
		kind TEXT NOT NULL DEFAULT '',
		created_at BIGINT NOT NULL DEFAULT 0
	)`,
	`CREATE INDEX IF NOT EXISTS idx_hunt_edges_run ON hunt_edges(run_id)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_hunt_edges_uniq ON hunt_edges(from_id, to_id, kind)`,
	`CREATE TABLE IF NOT EXISTS hunt_run_inputs (
		id TEXT PRIMARY KEY,
		run_id TEXT NOT NULL DEFAULT '',
		kind TEXT NOT NULL DEFAULT '',
		name TEXT NOT NULL DEFAULT '',
		ref TEXT NOT NULL DEFAULT '',
		detail TEXT NOT NULL DEFAULT '',
		enabled BIGINT NOT NULL DEFAULT 0,
		created_at BIGINT NOT NULL DEFAULT 0
	)`,
	`CREATE INDEX IF NOT EXISTS idx_hunt_run_inputs_run ON hunt_run_inputs(run_id, kind)`,
	`CREATE TABLE IF NOT EXISTS mcp_servers (
		id TEXT PRIMARY KEY,
		name TEXT NOT NULL DEFAULT '',
		transport TEXT NOT NULL DEFAULT 'local',
		command TEXT NOT NULL DEFAULT '',
		env TEXT NOT NULL DEFAULT '',
		url TEXT NOT NULL DEFAULT '',
		headers TEXT NOT NULL DEFAULT '',
		enabled BIGINT NOT NULL DEFAULT 0,
		created_at BIGINT NOT NULL DEFAULT 0,
		updated_at BIGINT NOT NULL DEFAULT 0
	)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_mcp_servers_name ON mcp_servers(name)`,
}

var huntRunsSchemaSQLite = []string{
	`CREATE TABLE IF NOT EXISTS hunt_runs (
		id TEXT PRIMARY KEY,
		target TEXT NOT NULL DEFAULT '',
		program TEXT NOT NULL DEFAULT '',
		platform TEXT NOT NULL DEFAULT '',
		instructions TEXT NOT NULL DEFAULT '',
		scope TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL DEFAULT 'pending',
		budget_tool_calls INTEGER NOT NULL DEFAULT 0,
		used_tool_calls INTEGER NOT NULL DEFAULT 0,
		session TEXT NOT NULL DEFAULT '',
		created_at INTEGER NOT NULL DEFAULT 0,
		updated_at INTEGER NOT NULL DEFAULT 0
	)`,
	`CREATE INDEX IF NOT EXISTS idx_hunt_runs_status ON hunt_runs(status)`,
	`CREATE INDEX IF NOT EXISTS idx_hunt_runs_updated ON hunt_runs(updated_at)`,
	`CREATE TABLE IF NOT EXISTS hunt_nodes (
		id TEXT PRIMARY KEY,
		run_id TEXT NOT NULL DEFAULT '',
		kind TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL DEFAULT '',
		title TEXT NOT NULL DEFAULT '',
		body TEXT NOT NULL DEFAULT '',
		host TEXT NOT NULL DEFAULT '',
		vclass TEXT NOT NULL DEFAULT '',
		severity TEXT NOT NULL DEFAULT '',
		worker TEXT NOT NULL DEFAULT '',
		model TEXT NOT NULL DEFAULT '',
		finding_id INTEGER NOT NULL DEFAULT 0,
		asset_id TEXT NOT NULL DEFAULT '',
		created_at INTEGER NOT NULL DEFAULT 0,
		updated_at INTEGER NOT NULL DEFAULT 0
	)`,
	`CREATE INDEX IF NOT EXISTS idx_hunt_nodes_run ON hunt_nodes(run_id)`,
	`CREATE INDEX IF NOT EXISTS idx_hunt_nodes_queue ON hunt_nodes(run_id, kind, status, created_at)`,
	`CREATE INDEX IF NOT EXISTS idx_hunt_nodes_asset ON hunt_nodes(asset_id)`,
	`CREATE TABLE IF NOT EXISTS hunt_edges (
		id TEXT PRIMARY KEY,
		run_id TEXT NOT NULL DEFAULT '',
		from_id TEXT NOT NULL DEFAULT '',
		to_id TEXT NOT NULL DEFAULT '',
		kind TEXT NOT NULL DEFAULT '',
		created_at INTEGER NOT NULL DEFAULT 0
	)`,
	`CREATE INDEX IF NOT EXISTS idx_hunt_edges_run ON hunt_edges(run_id)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_hunt_edges_uniq ON hunt_edges(from_id, to_id, kind)`,
	`CREATE TABLE IF NOT EXISTS hunt_run_inputs (
		id TEXT PRIMARY KEY,
		run_id TEXT NOT NULL DEFAULT '',
		kind TEXT NOT NULL DEFAULT '',
		name TEXT NOT NULL DEFAULT '',
		ref TEXT NOT NULL DEFAULT '',
		detail TEXT NOT NULL DEFAULT '',
		enabled INTEGER NOT NULL DEFAULT 0,
		created_at INTEGER NOT NULL DEFAULT 0
	)`,
	`CREATE INDEX IF NOT EXISTS idx_hunt_run_inputs_run ON hunt_run_inputs(run_id, kind)`,
	`CREATE TABLE IF NOT EXISTS mcp_servers (
		id TEXT PRIMARY KEY,
		name TEXT NOT NULL DEFAULT '',
		transport TEXT NOT NULL DEFAULT 'local',
		command TEXT NOT NULL DEFAULT '',
		env TEXT NOT NULL DEFAULT '',
		url TEXT NOT NULL DEFAULT '',
		headers TEXT NOT NULL DEFAULT '',
		enabled INTEGER NOT NULL DEFAULT 0,
		created_at INTEGER NOT NULL DEFAULT 0,
		updated_at INTEGER NOT NULL DEFAULT 0
	)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_mcp_servers_name ON mcp_servers(name)`,
}

var (
	huntRunsMu      sync.Mutex
	huntRunsReadyOn DB
)

func huntRunsDB() (triageConn, error) {
	if err := Init(); err != nil {
		return nil, err
	}
	var c triageConn
	schema := huntRunsSchemaPG
	switch d := dbInstance.(type) {
	case *PostgresDB:
		c = pgTriage{p: d}
	case *SQLiteDB:
		c, schema = sqliteTriage{s: d}, huntRunsSchemaSQLite
	default:
		return nil, errors.New("hunt runs: unsupported backend")
	}
	huntRunsMu.Lock()
	defer huntRunsMu.Unlock()
	if huntRunsReadyOn != dbInstance {
		// Migration: add asset_id column BEFORE schema loop runs the index
		// on it. The ALTER is a no-op once the column exists.
		_ = c.exec(`ALTER TABLE hunt_nodes ADD COLUMN asset_id TEXT NOT NULL DEFAULT ''`)
		for _, q := range schema {
			if err := c.exec(q); err != nil {
				return nil, fmt.Errorf("hunt runs schema: %w", err)
			}
		}
		// Added after the tables shipped; each fails harmlessly once its column
		// is there.
		for _, col := range []string{
			`hunt_nodes ADD COLUMN validator_model TEXT NOT NULL DEFAULT ''`,
			`hunt_runs ADD COLUMN status_reason TEXT NOT NULL DEFAULT ''`,
			`hunt_runs ADD COLUMN auto_resumes BIGINT NOT NULL DEFAULT 0`,
			`hunt_runs ADD COLUMN auto_resume_mark BIGINT NOT NULL DEFAULT 0`,
		} {
			_ = c.exec(`ALTER TABLE ` + col)
		}
		huntRunsReadyOn = dbInstance
	}
	return c, nil
}

// idSeq strictly orders ids created within the same nanosecond in one process,
// so the frontier is FIFO even when the clock does not advance between inserts.
var idSeq uint64

// randID returns an id that is both unique and time-ordered: a kind prefix, the
// creation time in nanoseconds (big-endian hex, so lexical order == time order),
// a per-process sequence (breaks nanosecond ties), then random bytes. Generated
// client-side so inserts need no RETURNING / last-insert-id (the two backends
// differ there), and sortable so "oldest queued intent first" is deterministic
// — ORDER BY id is insertion order, which random ids could not give.
func randID(prefix string) string {
	var ns, seq [8]byte
	binary.BigEndian.PutUint64(ns[:], uint64(time.Now().UnixNano()))
	binary.BigEndian.PutUint64(seq[:], atomic.AddUint64(&idSeq, 1))
	var r [3]byte
	_, _ = crand.Read(r[:]) // best-effort entropy; the ns+seq prefix already makes it unique
	return prefix + hex.EncodeToString(ns[:]) + hex.EncodeToString(seq[:]) + hex.EncodeToString(r[:])
}

const huntRunCols = `id, target, program, platform, instructions, scope, status, budget_tool_calls, used_tool_calls, session, created_at, updated_at, status_reason`

func scanRun(r rowScanner, h *HuntRun) error {
	return r.Scan(&h.ID, &h.Target, &h.Program, &h.Platform, &h.Instructions, &h.Scope,
		&h.Status, &h.BudgetToolCalls, &h.UsedToolCalls, &h.Session, &h.CreatedAt, &h.UpdatedAt, &h.StatusReason)
}

const huntNodeCols = `id, run_id, kind, status, title, body, host, vclass, severity, worker, model, finding_id, asset_id, created_at, updated_at, validator_model`

func scanNode(r rowScanner, h *HuntNode) error {
	err := r.Scan(&h.ID, &h.RunID, &h.Kind, &h.Status, &h.Title, &h.Body, &h.Host, &h.Class,
		&h.Severity, &h.Worker, &h.Model, &h.FindingID, &h.AssetID, &h.CreatedAt, &h.UpdatedAt, &h.ValidatorModel)
	h.describeModel()
	return err
}

const huntEdgeCols = `id, run_id, from_id, to_id, kind, created_at`

func scanEdge(r rowScanner, h *HuntEdge) error {
	return r.Scan(&h.ID, &h.RunID, &h.FromID, &h.ToID, &h.Kind, &h.CreatedAt)
}

// CreateRun starts a new Hunt Run. A target is required; the id is generated
// when the caller leaves it blank.
func CreateRun(in HuntRun) (*HuntRun, error) {
	in.Target = HostOf(in.Target)
	if in.Target == "" {
		// Not every target is a bare host (an API base path, say); keep the raw
		// value when HostOf can't reduce it.
		in.Target = strings.TrimSpace(in.Target)
	}
	if in.Target == "" {
		return nil, errors.New("hunt run: target is required")
	}
	if in.ID = strings.TrimSpace(in.ID); in.ID == "" {
		in.ID = randID("run_")
	}
	if in.Status = strings.ToLower(strings.TrimSpace(in.Status)); in.Status == "" {
		in.Status = RunPending
	}
	if !inSet(runStatuses, in.Status) {
		return nil, fmt.Errorf("hunt run: status %q is not one of %s", in.Status, strings.Join(runStatuses, "/"))
	}
	if in.BudgetToolCalls < 0 {
		in.BudgetToolCalls = 0
	}
	in.Instructions = truncateRunes(strings.TrimSpace(in.Instructions), 8000)
	in.Scope = truncateRunes(strings.TrimSpace(in.Scope), 8000)
	c, err := huntRunsDB()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC().Unix()
	in.CreatedAt, in.UpdatedAt = now, now
	err = c.exec(`INSERT INTO hunt_runs (`+huntRunCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		in.ID, in.Target, in.Program, in.Platform, in.Instructions, in.Scope, in.Status,
		in.BudgetToolCalls, in.UsedToolCalls, in.Session, in.CreatedAt, in.UpdatedAt, in.StatusReason)
	if err != nil {
		return nil, err
	}
	return &in, nil
}

// GetRun returns one run, or (nil, nil) when it does not exist.
func GetRun(id string) (*HuntRun, error) {
	c, err := huntRunsDB()
	if err != nil {
		return nil, err
	}
	var out *HuntRun
	err = c.query(`SELECT `+huntRunCols+` FROM hunt_runs WHERE id = ?`, func(r rowScanner) error {
		var h HuntRun
		if err := scanRun(r, &h); err != nil {
			return err
		}
		out = &h
		return nil
	}, id)
	return out, err
}

// HuntRunFilter constrains which runs ListRuns returns.
type HuntRunFilter struct {
	Status  string // exact match (empty = any)
	Program string // substring match, case-insensitive (empty = any)
	Since   int64  // only runs updated at or after this unix epoch (0 = any)
	Limit   int
}

// ListRuns returns runs, most recently updated first, filtered by f.
func ListRuns(limit int) ([]*HuntRun, error) {
	return ListRunsFiltered(HuntRunFilter{Limit: limit})
}

// ListRunsFiltered returns runs matching the filter, newest first.
func ListRunsFiltered(f HuntRunFilter) ([]*HuntRun, error) {
	c, err := huntRunsDB()
	if err != nil {
		return nil, err
	}
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 100
	}
	var clauses []string
	var args []any
	if f.Status != "" {
		clauses = append(clauses, "status = ?")
		args = append(args, f.Status)
	}
	if f.Program != "" {
		clauses = append(clauses, "LOWER(program) LIKE ?")
		args = append(args, "%"+strings.ToLower(f.Program)+"%")
	}
	if f.Since > 0 {
		clauses = append(clauses, "updated_at >= ?")
		args = append(args, f.Since)
	}
	where := ""
	if len(clauses) > 0 {
		where = " WHERE " + strings.Join(clauses, " AND ")
	}
	args = append(args, f.Limit)
	var out []*HuntRun
	err = c.query(`SELECT `+huntRunCols+` FROM hunt_runs`+where+` ORDER BY updated_at DESC, id DESC LIMIT ?`,
		func(r rowScanner) error {
			var h HuntRun
			if err := scanRun(r, &h); err != nil {
				return err
			}
			out = append(out, &h)
			return nil
		}, args...)
	return out, err
}

// SetRunStatus moves a run to a new status and clears its reason.
func SetRunStatus(id, status string) error { return SetRunStatusReason(id, status, "") }

// SetRunStatusReason moves a run to a new status and says why.
func SetRunStatusReason(id, status, reason string) error {
	status = strings.ToLower(strings.TrimSpace(status))
	if !inSet(runStatuses, status) {
		return fmt.Errorf("hunt run: status %q is not one of %s", status, strings.Join(runStatuses, "/"))
	}
	c, err := huntRunsDB()
	if err != nil {
		return err
	}
	return c.exec(`UPDATE hunt_runs SET status = ?, status_reason = ?, updated_at = ? WHERE id = ?`, status, reason, time.Now().UTC().Unix(), id)
}

// releaseIntents puts intents nobody works on any more back in the queue: those
// of one run, or of every run when runID is empty.
func releaseIntents(c triageConn, runID string) error {
	q := `UPDATE hunt_nodes SET status = ?, worker = '', updated_at = ? WHERE kind = ? AND status = ?`
	args := []any{NodeQueued, time.Now().UTC().Unix(), NodeIntent, NodeRunning}
	if runID != "" {
		q += ` AND run_id = ?`
		args = append(args, runID)
	}
	return c.exec(q, args...)
}

// ReleaseRun pauses a run that is marked running although nobody executes it,
// or that waits to continue by itself after a restart, and puts its intents
// back in the queue. It reports whether there was anything to stop. The caller
// makes sure no engine is working on the run.
func ReleaseRun(id string) (bool, error) {
	run, err := GetRun(id)
	if err != nil || run == nil {
		return false, err
	}
	c, err := huntRunsDB()
	if err != nil {
		return false, err
	}
	if err := releaseIntents(c, id); err != nil {
		return false, err
	}
	if run.Status != RunRunning && run.StatusReason != RunReasonRestartResumes {
		return false, nil
	}
	return true, SetRunStatus(id, RunPaused)
}

// RecoverInterruptedRuns gives the runs a dead process left behind a truthful
// status: their intents go back to the queue and runs still marked running are
// paused. Call it once at boot, before anything starts a run. With resume set
// it marks those that worked within runAutoResumeWithin to continue by
// themselves and returns them, oldest first, together with any an earlier boot
// marked but did not get to.
func RecoverInterruptedRuns(resume bool) (interrupted int, toResume []*HuntRun, err error) {
	c, err := huntRunsDB()
	if err != nil {
		return 0, nil, err
	}
	var runs []*HuntRun
	err = c.query(`SELECT `+huntRunCols+` FROM hunt_runs WHERE status = ? OR (status = ? AND status_reason = ?) ORDER BY created_at ASC, id ASC`,
		func(r rowScanner) error {
			var h HuntRun
			if err := scanRun(r, &h); err != nil {
				return err
			}
			runs = append(runs, &h)
			return nil
		}, RunRunning, RunPaused, RunReasonRestartResumes)
	if err != nil {
		return 0, nil, err
	}
	recent := map[string]bool{} // read before the intents below get a new time
	for _, run := range runs {
		last := run.UpdatedAt
		if err := c.query(`SELECT COALESCE(MAX(updated_at), 0) FROM hunt_nodes WHERE run_id = ?`, func(r rowScanner) error {
			var at int64
			err := r.Scan(&at)
			last = max(last, at)
			return err
		}, run.ID); err != nil {
			return 0, nil, err
		}
		recent[run.ID] = time.Since(time.Unix(last, 0)) < runAutoResumeWithin
	}
	if err := releaseIntents(c, ""); err != nil {
		return 0, nil, err
	}
	for _, run := range runs {
		reason, resume := RunReasonRestart, resume && recent[run.ID]
		if resume {
			reason = RunReasonRestartResumes
		}
		if run.Status == RunRunning {
			interrupted++
		}
		if err := SetRunStatusReason(run.ID, RunPaused, reason); err != nil {
			return interrupted, toResume, err
		}
		run.Status, run.StatusReason = RunPaused, reason
		if resume {
			toResume = append(toResume, run)
		}
	}
	return interrupted, toResume, nil
}

// ClaimAutoResume counts one automatic resume of a run that waits for it, and
// reports whether it may go ahead. It may not when someone started, stopped or
// deleted the run in the meantime, or when the run was already resumed
// maxRunAutoResumes times without finishing a check or judging a finding since
// (new intents are not progress: a run that crashes AutoAR plans them again
// every time).
func ClaimAutoResume(id string) (bool, error) {
	run, err := GetRun(id)
	if err != nil || run == nil || run.Status != RunPaused || run.StatusReason != RunReasonRestartResumes {
		return false, err
	}
	c, err := huntRunsDB()
	if err != nil {
		return false, err
	}
	var tries, mark, progress int64
	if err := c.query(`SELECT auto_resumes, auto_resume_mark FROM hunt_runs WHERE id = ?`, func(r rowScanner) error {
		return r.Scan(&tries, &mark)
	}, id); err != nil {
		return false, err
	}
	if err := c.query(`SELECT COUNT(*) FROM hunt_nodes WHERE run_id = ? AND kind IN (?, ?) AND status NOT IN (?, ?)`, func(r rowScanner) error {
		return r.Scan(&progress)
	}, id, NodeIntent, NodeFinding, NodeQueued, NodeRunning); err != nil {
		return false, err
	}
	if progress > mark {
		tries = 0
	}
	if tries >= maxRunAutoResumes {
		return false, SetRunStatusReason(id, RunPaused, RunReasonRestartGivenUp)
	}
	return true, c.exec(`UPDATE hunt_runs SET auto_resumes = ?, auto_resume_mark = ? WHERE id = ?`, tries+1, progress, id)
}

// ResetAutoResumes forgets a run's automatic resumes: a person started it.
func ResetAutoResumes(id string) error {
	c, err := huntRunsDB()
	if err != nil {
		return err
	}
	return c.exec(`UPDATE hunt_runs SET auto_resumes = 0, auto_resume_mark = 0 WHERE id = ?`, id)
}

// AddRunToolCalls charges n tool calls against a run's budget and returns the
// new total and whether the budget is now spent (BudgetToolCalls > 0 and
// reached). The loop calls this after each worker step to decide when to stop.
func AddRunToolCalls(id string, n int) (used int64, exhausted bool, err error) {
	if n < 0 {
		n = 0
	}
	c, err := huntRunsDB()
	if err != nil {
		return 0, false, err
	}
	if err = c.exec(`UPDATE hunt_runs SET used_tool_calls = used_tool_calls + ?, updated_at = ? WHERE id = ?`,
		int64(n), time.Now().UTC().Unix(), id); err != nil {
		return 0, false, err
	}
	run, err := GetRun(id)
	if err != nil || run == nil {
		return 0, false, err
	}
	return run.UsedToolCalls, run.BudgetToolCalls > 0 && run.UsedToolCalls >= run.BudgetToolCalls, nil
}

// defaultNodeStatus is where a node of the given kind starts when the caller
// gives none: work-to-do kinds queue, everything already-observed is done.
func defaultNodeStatus(kind string) string {
	switch kind {
	case NodeIntent, NodeFinding:
		return NodeQueued
	default:
		return NodeDone
	}
}

// AddNode writes one node to the graph. Kind is required; Status defaults by
// kind (an intent or a candidate finding starts queued, a fact starts done).
func AddNode(in HuntNode) (*HuntNode, error) {
	in.RunID = strings.TrimSpace(in.RunID)
	in.Kind = strings.ToLower(strings.TrimSpace(in.Kind))
	if in.RunID == "" {
		return nil, errors.New("hunt node: run_id is required")
	}
	if !inSet(nodeKinds, in.Kind) {
		return nil, fmt.Errorf("hunt node: kind %q is not one of %s", in.Kind, strings.Join(nodeKinds, "/"))
	}
	if in.Status = strings.ToLower(strings.TrimSpace(in.Status)); in.Status == "" {
		in.Status = defaultNodeStatus(in.Kind)
	}
	if !inSet(nodeStatuses, in.Status) {
		return nil, fmt.Errorf("hunt node: status %q is not one of %s", in.Status, strings.Join(nodeStatuses, "/"))
	}
	in.Title = truncateRunes(strings.TrimSpace(in.Title), 500)
	in.Body = truncateRunes(strings.TrimSpace(in.Body), 20000)
	in.Host = HostOf(in.Host)
	in.Class = NormalizeCoverageClass(in.Class)
	in.Severity = strings.ToLower(strings.TrimSpace(in.Severity))
	in.AssetID = strings.TrimSpace(in.AssetID)
	if in.ID = strings.TrimSpace(in.ID); in.ID == "" {
		in.ID = randID("n_")
	}
	c, err := huntRunsDB()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC().Unix()
	in.CreatedAt, in.UpdatedAt = now, now
	err = c.exec(`INSERT INTO hunt_nodes (`+huntNodeCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		in.ID, in.RunID, in.Kind, in.Status, in.Title, in.Body, in.Host, in.Class, in.Severity,
		in.Worker, in.Model, in.FindingID, in.AssetID, in.CreatedAt, in.UpdatedAt, in.ValidatorModel)
	if err != nil {
		return nil, err
	}
	in.describeModel()
	return &in, nil
}

// GetNode returns one node, or (nil, nil).
func GetNode(id string) (*HuntNode, error) {
	c, err := huntRunsDB()
	if err != nil {
		return nil, err
	}
	var out *HuntNode
	err = c.query(`SELECT `+huntNodeCols+` FROM hunt_nodes WHERE id = ?`, func(r rowScanner) error {
		var h HuntNode
		if err := scanNode(r, &h); err != nil {
			return err
		}
		out = &h
		return nil
	}, id)
	return out, err
}

// HuntNodeEdit changes a node in place; only the non-nil fields are written.
type HuntNodeEdit struct {
	Status    *string
	Body      *string
	Severity  *string
	Worker    *string
	Model     *string
	FindingID *int64
	AssetID   *string
	// ValidatorModel is set with the verdict on a candidate finding.
	ValidatorModel *string
}

// UpdateNode applies an edit. Supplying nothing is an error, as is an unknown
// status.
func UpdateNode(id string, e HuntNodeEdit) error {
	sets := []string{}
	var args []any
	if e.Status != nil {
		s := strings.ToLower(strings.TrimSpace(*e.Status))
		if !inSet(nodeStatuses, s) {
			return fmt.Errorf("hunt node: status %q is not one of %s", s, strings.Join(nodeStatuses, "/"))
		}
		sets = append(sets, "status = ?")
		args = append(args, s)
	}
	if e.Body != nil {
		sets = append(sets, "body = ?")
		args = append(args, truncateRunes(strings.TrimSpace(*e.Body), 20000))
	}
	if e.Severity != nil {
		sets = append(sets, "severity = ?")
		args = append(args, strings.ToLower(strings.TrimSpace(*e.Severity)))
	}
	if e.Worker != nil {
		sets = append(sets, "worker = ?")
		args = append(args, strings.TrimSpace(*e.Worker))
	}
	if e.Model != nil {
		sets = append(sets, "model = ?")
		args = append(args, strings.TrimSpace(*e.Model))
	}
	if e.ValidatorModel != nil {
		sets = append(sets, "validator_model = ?")
		args = append(args, strings.TrimSpace(*e.ValidatorModel))
	}
	if e.FindingID != nil {
		sets = append(sets, "finding_id = ?")
		args = append(args, *e.FindingID)
	}
	if e.AssetID != nil {
		sets = append(sets, "asset_id = ?")
		args = append(args, strings.TrimSpace(*e.AssetID))
	}
	if len(sets) == 0 {
		return errors.New("hunt node: nothing to update")
	}
	c, err := huntRunsDB()
	if err != nil {
		return err
	}
	sets = append(sets, "updated_at = ?")
	args = append(args, time.Now().UTC().Unix(), id)
	return c.exec(`UPDATE hunt_nodes SET `+strings.Join(sets, ", ")+` WHERE id = ?`, args...)
}

// HuntNodeFilter narrows ListNodes.
type HuntNodeFilter struct {
	RunID  string
	Kind   string
	Status string
	Limit  int
	Offset int
}

// ListNodes returns matching nodes, oldest first (graph/exploration order).
func ListNodes(f HuntNodeFilter) ([]*HuntNode, error) {
	c, err := huntRunsDB()
	if err != nil {
		return nil, err
	}
	if f.Limit <= 0 || f.Limit > 5000 {
		f.Limit = 1000
	}
	if f.Offset < 0 {
		f.Offset = 0
	}
	where := []string{"1=1"}
	var args []any
	if r := strings.TrimSpace(f.RunID); r != "" {
		where = append(where, "run_id = ?")
		args = append(args, r)
	}
	if k := strings.ToLower(strings.TrimSpace(f.Kind)); k != "" {
		where = append(where, "kind = ?")
		args = append(args, k)
	}
	if s := strings.ToLower(strings.TrimSpace(f.Status)); s != "" {
		where = append(where, "status = ?")
		args = append(args, s)
	}
	wsql := strings.Join(where, " AND ")
	var out []*HuntNode
	err = c.query(`SELECT `+huntNodeCols+` FROM hunt_nodes WHERE `+wsql+` ORDER BY created_at ASC, id ASC LIMIT ? OFFSET ?`,
		func(r rowScanner) error {
			var h HuntNode
			if err := scanNode(r, &h); err != nil {
				return err
			}
			out = append(out, &h)
			return nil
		}, append(args, f.Limit, f.Offset)...)
	return out, err
}

// ClaimNextIntent atomically takes the oldest queued intent of a run for a
// worker: it flips exactly one queued intent to running and stamps the worker,
// then returns it. It returns (nil, nil) when the frontier is empty. Safe for
// concurrent workers: the guarded UPDATE (WHERE status = queued) lets only one
// worker win a given intent; a loser re-reads and tries the next.
func ClaimNextIntent(runID, worker string) (*HuntNode, error) {
	runID = strings.TrimSpace(runID)
	worker = strings.TrimSpace(worker)
	if runID == "" {
		return nil, errors.New("hunt claim: run_id is required")
	}
	if worker == "" {
		worker = "worker"
	}
	c, err := huntRunsDB()
	if err != nil {
		return nil, err
	}
	for attempt := 0; attempt < 100; attempt++ {
		var candID string
		if err := c.query(`SELECT id FROM hunt_nodes WHERE run_id = ? AND kind = ? AND status = ? ORDER BY created_at ASC, id ASC LIMIT 1`,
			func(r rowScanner) error { return r.Scan(&candID) }, runID, NodeIntent, NodeQueued); err != nil {
			return nil, err
		}
		if candID == "" {
			return nil, nil // frontier empty
		}
		now := time.Now().UTC().Unix()
		if err := c.exec(`UPDATE hunt_nodes SET status = ?, worker = ?, updated_at = ? WHERE id = ? AND status = ?`,
			NodeRunning, worker, now, candID, NodeQueued); err != nil {
			return nil, err
		}
		node, err := GetNode(candID)
		if err != nil {
			return nil, err
		}
		if node != nil && node.Status == NodeRunning && node.Worker == worker {
			return node, nil // we won it
		}
		// Another worker claimed this one first; try the next queued intent.
	}
	return nil, errors.New("hunt claim: too much contention")
}

// AddEdge records a typed relation between two nodes. It is idempotent on
// (from, to, kind): re-adding the same edge is a no-op.
func AddEdge(runID, fromID, toID, kind string) (*HuntEdge, error) {
	runID = strings.TrimSpace(runID)
	fromID = strings.TrimSpace(fromID)
	toID = strings.TrimSpace(toID)
	kind = strings.ToLower(strings.TrimSpace(kind))
	if fromID == "" || toID == "" {
		return nil, errors.New("hunt edge: from and to node ids are required")
	}
	if fromID == toID {
		return nil, errors.New("hunt edge: a node cannot link to itself")
	}
	if !inSet(edgeKinds, kind) {
		return nil, fmt.Errorf("hunt edge: kind %q is not one of %s", kind, strings.Join(edgeKinds, "/"))
	}
	c, err := huntRunsDB()
	if err != nil {
		return nil, err
	}
	e := HuntEdge{ID: randID("e_"), RunID: runID, FromID: fromID, ToID: toID, Kind: kind, CreatedAt: time.Now().UTC().Unix()}
	err = c.exec(`INSERT INTO hunt_edges (`+huntEdgeCols+`) VALUES (?,?,?,?,?,?) ON CONFLICT DO NOTHING`,
		e.ID, e.RunID, e.FromID, e.ToID, e.Kind, e.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &e, nil
}

// ListEdges returns a run's edges, oldest first.
func ListEdges(runID string) ([]*HuntEdge, error) {
	c, err := huntRunsDB()
	if err != nil {
		return nil, err
	}
	var out []*HuntEdge
	err = c.query(`SELECT `+huntEdgeCols+` FROM hunt_edges WHERE run_id = ? ORDER BY created_at ASC, id ASC`,
		func(r rowScanner) error {
			var h HuntEdge
			if err := scanEdge(r, &h); err != nil {
				return err
			}
			out = append(out, &h)
			return nil
		}, runID)
	return out, err
}

// RunGraph returns a run's whole graph (nodes then edges) — what the
// exploration view renders and what a summary/compaction step reads.
func RunGraph(runID string) ([]*HuntNode, []*HuntEdge, error) {
	nodes, err := ListNodes(HuntNodeFilter{RunID: runID, Limit: 5000})
	if err != nil {
		return nil, nil, err
	}
	edges, err := ListEdges(runID)
	if err != nil {
		return nil, nil, err
	}
	return nodes, edges, nil
}
