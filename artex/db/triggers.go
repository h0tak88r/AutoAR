package db

import (
	"database/sql"
	"encoding/json"
	"time"
)

// AgentTrigger is one P3 trigger attached to a custom agent. Six trigger
// conditions can be on at once: interval / on_finding / on_goal_met /
// on_task_timeout / on_tool_call / on_task_create. ToolNames scopes the tool-call
// trigger to a non-empty set of tool keys (empty is rejected at the API layer for
// on_tool_call).
type AgentTrigger struct {
	ID                 int64      `json:"id"`
	AgentKey           string     `json:"agent_key"`
	Enabled            bool       `json:"enabled"`
	IntervalSec        int        `json:"interval_sec"`
	OnFinding          bool       `json:"on_finding"`
	OnGoalMet          bool       `json:"on_goal_met"`
	OnTaskTimeout      bool       `json:"on_task_timeout"`
	OnToolCall         bool       `json:"on_tool_call"`
	OnTaskCreate       bool       `json:"on_task_create"`
	IntervalMessage    string     `json:"interval_message"` // independent user message per trigger condition
	FindingMessage     string     `json:"finding_message"`
	GoalMessage        string     `json:"goal_message"`
	TaskTimeoutMessage string     `json:"task_timeout_message"`
	ToolCallMessage    string     `json:"tool_call_message"`
	TaskCreateMessage  string     `json:"task_create_message"`
	ToolNames          []string   `json:"tool_names"` // selected tool key list (stored as JSON text in the DB)
	LastFire           *time.Time `json:"last_fire,omitempty"`
	// Per-condition activation stamps: when each event condition last became
	// active on an enabled trigger. The scheduler only fires a condition for
	// events at or after its stamp, so an event from just before activation
	// is not picked up on the next cycle. Nil means the condition was already
	// active before stamps existed, so it has no lower bound.
	FindingEnabledAt     *time.Time `json:"finding_enabled_at,omitempty"`
	GoalEnabledAt        *time.Time `json:"goal_enabled_at,omitempty"`
	TaskTimeoutEnabledAt *time.Time `json:"task_timeout_enabled_at,omitempty"`
	ToolCallEnabledAt    *time.Time `json:"tool_call_enabled_at,omitempty"`
	TaskCreateEnabledAt  *time.Time `json:"task_create_enabled_at,omitempty"`
}

const triggerCols = `id, agent_key, enabled, interval_sec, on_finding, on_goal_met, on_task_timeout, on_tool_call, on_task_create, interval_message, finding_message, goal_message, task_timeout_message, tool_call_message, task_create_message, tool_names, last_fire, finding_enabled_at, goal_enabled_at, task_timeout_enabled_at, tool_call_enabled_at, task_create_enabled_at`

// marshalToolNames encodes the tool-key list as JSON text for the tool_names column.
// A nil/empty list stores "" (not "null"/"[]") so the column default stays clean.
func marshalToolNames(names []string) string {
	if len(names) == 0 {
		return ""
	}
	b, err := json.Marshal(names)
	if err != nil {
		return ""
	}
	return string(b)
}

func scanTrigger(sc interface{ Scan(...any) error }) (*AgentTrigger, error) {
	var t AgentTrigger
	var lf, findingAt, goalAt, timeoutAt, toolAt, taskCreateAt sql.NullTime
	var toolNames string
	if err := sc.Scan(&t.ID, &t.AgentKey, &t.Enabled, &t.IntervalSec, &t.OnFinding, &t.OnGoalMet, &t.OnTaskTimeout, &t.OnToolCall, &t.OnTaskCreate,
		&t.IntervalMessage, &t.FindingMessage, &t.GoalMessage, &t.TaskTimeoutMessage, &t.ToolCallMessage, &t.TaskCreateMessage, &toolNames, &lf,
		&findingAt, &goalAt, &timeoutAt, &toolAt, &taskCreateAt); err != nil {
		return nil, err
	}
	t.ToolNames = []string{}
	if toolNames != "" {
		_ = json.Unmarshal([]byte(toolNames), &t.ToolNames)
	}
	if lf.Valid {
		t.LastFire = &lf.Time
	}
	for _, pair := range []struct {
		src sql.NullTime
		dst **time.Time
	}{
		{findingAt, &t.FindingEnabledAt},
		{goalAt, &t.GoalEnabledAt},
		{timeoutAt, &t.TaskTimeoutEnabledAt},
		{toolAt, &t.ToolCallEnabledAt},
		{taskCreateAt, &t.TaskCreateEnabledAt},
	} {
		if pair.src.Valid {
			at := pair.src.Time
			*pair.dst = &at
		}
	}
	return &t, nil
}

// CreateTrigger inserts a trigger for agentKey and returns it. Each event
// condition that starts active on an enabled trigger is stamped with the
// activation time, so the scheduler excludes events from before it. The
// stamp is clock_timestamp() at insert time, not now(): now() is fixed at
// transaction start and would also cover events from before the trigger
// row existed.
func (d *DB) CreateTrigger(t *AgentTrigger) (*AgentTrigger, error) {
	row := d.QueryRow(`
INSERT INTO agent_triggers(agent_key, enabled, interval_sec, on_finding, on_goal_met, on_task_timeout, on_tool_call, on_task_create, interval_message, finding_message, goal_message, task_timeout_message, tool_call_message, task_create_message, tool_names, finding_enabled_at, goal_enabled_at, task_timeout_enabled_at, tool_call_enabled_at, task_create_enabled_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,
CASE WHEN $2 AND $4 THEN clock_timestamp() END,
CASE WHEN $2 AND $5 THEN clock_timestamp() END,
CASE WHEN $2 AND $6 THEN clock_timestamp() END,
CASE WHEN $2 AND $7 THEN clock_timestamp() END,
CASE WHEN $2 AND $8 THEN clock_timestamp() END) RETURNING `+triggerCols,
		t.AgentKey, t.Enabled, t.IntervalSec, t.OnFinding, t.OnGoalMet, t.OnTaskTimeout, t.OnToolCall, t.OnTaskCreate,
		t.IntervalMessage, t.FindingMessage, t.GoalMessage, t.TaskTimeoutMessage, t.ToolCallMessage, t.TaskCreateMessage, marshalToolNames(t.ToolNames))
	return scanTrigger(row)
}

// UpdateTrigger updates a trigger's fields (not last_fire). A condition's
// activation stamp is set when the condition becomes active (the trigger is
// enabled with it on, or it is switched on while enabled), cleared when the
// condition or the trigger is switched off, and kept across other edits. A
// tool-name change also restamps the tool-call condition, since the newly
// selected tools were not active before the edit. Column names on the right
// side of each CASE read the pre-update row.
//
// The row is locked before the activation timestamp is captured, and that
// one timestamp is shared by every condition the update activates. now()
// cannot be used for the stamp: it is fixed at transaction start, so an
// update that waits on the row lock would stamp activation from before the
// wait, and an event created and committed during the wait, while the
// trigger was still disabled, would compare at or after the stamp and fire
// once the update lands. clock_timestamp() read after the lock is held is
// later than any such event, so the scheduler's at-or-after eligibility
// check excludes it.
func (d *DB) UpdateTrigger(t *AgentTrigger) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var lockedID int64
	err = tx.QueryRow(`SELECT id FROM agent_triggers WHERE id=$1 FOR UPDATE`, t.ID).Scan(&lockedID)
	if err == sql.ErrNoRows {
		// Preserve the previous behaviour for a missing trigger: the bare
		// UPDATE matched no rows and reported success.
		return nil
	}
	if err != nil {
		return err
	}

	var activatedAt time.Time
	if err := tx.QueryRow(`SELECT clock_timestamp()`).Scan(&activatedAt); err != nil {
		return err
	}

	if _, err := tx.Exec(`UPDATE agent_triggers SET enabled=$2, interval_sec=$3, on_finding=$4, on_goal_met=$5, on_task_timeout=$6, on_tool_call=$7, on_task_create=$8, interval_message=$9, finding_message=$10, goal_message=$11, task_timeout_message=$12, tool_call_message=$13, task_create_message=$14, tool_names=$15,
finding_enabled_at = CASE WHEN NOT $2 OR NOT $4 THEN NULL WHEN NOT enabled OR NOT on_finding THEN $16 ELSE finding_enabled_at END,
goal_enabled_at = CASE WHEN NOT $2 OR NOT $5 THEN NULL WHEN NOT enabled OR NOT on_goal_met THEN $16 ELSE goal_enabled_at END,
task_timeout_enabled_at = CASE WHEN NOT $2 OR NOT $6 THEN NULL WHEN NOT enabled OR NOT on_task_timeout THEN $16 ELSE task_timeout_enabled_at END,
tool_call_enabled_at = CASE WHEN NOT $2 OR NOT $7 THEN NULL WHEN NOT enabled OR NOT on_tool_call OR tool_names <> $15 THEN $16 ELSE tool_call_enabled_at END,
task_create_enabled_at = CASE WHEN NOT $2 OR NOT $8 THEN NULL WHEN NOT enabled OR NOT on_task_create THEN $16 ELSE task_create_enabled_at END
WHERE id=$1`,
		t.ID, t.Enabled, t.IntervalSec, t.OnFinding, t.OnGoalMet, t.OnTaskTimeout, t.OnToolCall, t.OnTaskCreate,
		t.IntervalMessage, t.FindingMessage, t.GoalMessage, t.TaskTimeoutMessage, t.ToolCallMessage, t.TaskCreateMessage, marshalToolNames(t.ToolNames), activatedAt); err != nil {
		return err
	}
	return tx.Commit()
}

// DeleteTrigger removes a trigger.
func (d *DB) DeleteTrigger(id int64) error {
	_, err := d.Exec(`DELETE FROM agent_triggers WHERE id=$1`, id)
	return err
}

// ListTriggersFor returns an agent's triggers.
func (d *DB) ListTriggersFor(agentKey string) ([]*AgentTrigger, error) {
	return d.queryTriggers(`SELECT `+triggerCols+` FROM agent_triggers WHERE agent_key=$1 ORDER BY id`, agentKey)
}

// ListEnabledTriggers returns all enabled triggers (for the scheduler).
func (d *DB) ListEnabledTriggers() ([]*AgentTrigger, error) {
	return d.queryTriggers(`SELECT ` + triggerCols + ` FROM agent_triggers WHERE enabled ORDER BY id`)
}

func (d *DB) queryTriggers(q string, args ...any) ([]*AgentTrigger, error) {
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*AgentTrigger{}
	for rows.Next() {
		t, err := scanTrigger(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// TouchTriggerFire records an interval trigger's fire time (now).
func (d *DB) TouchTriggerFire(id int64) error {
	_, err := d.Exec(`UPDATE agent_triggers SET last_fire=now() WHERE id=$1`, id)
	return err
}

// DeleteTriggersForAgent removes all triggers of an agent (custom agent delete).
func (d *DB) DeleteTriggersForAgent(agentKey string) error {
	_, err := d.Exec(`DELETE FROM agent_triggers WHERE agent_key=$1`, agentKey)
	return err
}

// ---------- scheduler_state (kv watermarks) ----------

func (d *DB) GetSchedState(key string) (string, error) {
	var v string
	err := d.QueryRow(`SELECT value FROM scheduler_state WHERE key=$1`, key).Scan(&v)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return v, err
}

func (d *DB) SetSchedState(key, value string) error {
	_, err := d.Exec(`INSERT INTO scheduler_state(key,value) VALUES ($1,$2)
ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value`, key, value)
	return err
}

// ---------- event queries (cross-exploration, for the scheduler) ----------

// TaskEvent is a finding/goal event carrying the owning task's info, used to
// compose the trigger message context.
type TaskEvent struct {
	NodeID     int64  `json:"node_id"`
	TaskID     int64  `json:"task_id"`
	TaskDesc   string `json:"task_description"`
	TaskGoal   string `json:"task_goal"`
	Summary    string `json:"summary"`     // finding summary / goal text
	VulnClass  string `json:"vulnclass"`   // finding only
	Severity   string `json:"severity"`    // finding only
	Tool       string `json:"tool"`        // tool-call only: tool name
	ToolInput  string `json:"tool_input"`  // tool-call only: input args (JSON text)
	ToolOutput string `json:"tool_output"` // tool-call only: returned content
	ToolIsErr  bool   `json:"tool_is_err"` // tool-call only: whether the tool returned an error
	// OccurredAt is when the event happened on the database clock: finding
	// node, task, or tool-result creation, the goal node's last update (the
	// met transition), or the task's terminal stamp for a timeout. The
	// scheduler compares it against each trigger's activation stamp.
	OccurredAt time.Time `json:"occurred_at"`
}

// NewFindingsSince returns findings with node id > lastID across all live tasks,
// ordered by id (monotonic watermark → no double-fire).
func (d *DB) NewFindingsSince(lastID int64) ([]TaskEvent, error) {
	return queryList(d, func(rows *sql.Rows) (TaskEvent, error) {
		var e TaskEvent
		var payload []byte
		if err := rows.Scan(&e.NodeID, &e.TaskID, &e.TaskDesc, &e.TaskGoal, &payload, &e.OccurredAt); err != nil {
			return e, err
		}
		var p struct{ Summary, Vulnclass, Severity string }
		_ = json.Unmarshal(payload, &p)
		e.Summary, e.VulnClass, e.Severity = p.Summary, p.Vulnclass, p.Severity
		return e, nil
	}, `
SELECT n.id, t.id, t.description, t.goal, n.payload, n.created_at
FROM exploration_nodes n JOIN tasks t ON t.exploration_id = n.exploration_id
WHERE n.kind='finding' AND n.id > $1 AND t.deleted_at IS NULL
ORDER BY n.id`, lastID)
}

// TimedOutTasks returns all live tasks in status='timeout', ordered by id. Tasks
// time out in deadline order, not id order, so the scheduler filters out the
// ones it already fired for via its persisted fired-set, not an id watermark.
func (d *DB) TimedOutTasks() ([]TaskEvent, error) {
	return queryList(d, scanTaskRowEvent, `
SELECT id, description, goal, COALESCE(completed_at, updated_at) FROM tasks
WHERE status='timeout' AND deleted_at IS NULL
ORDER BY id`)
}

// NewTasksSince returns tasks created with id > lastID (excluding deleted),
// ordered by id (monotonic watermark → no double-fire across restarts). Triggered
// agent runs are conversations, not tasks, so this never fires on its own output.
func (d *DB) NewTasksSince(lastID int64) ([]TaskEvent, error) {
	return queryList(d, scanTaskRowEvent, `
SELECT id, description, goal, created_at FROM tasks
WHERE deleted_at IS NULL AND id > $1
ORDER BY id`, lastID)
}

// scanTaskRowEvent reads an (id, description, goal, occurred_at) task row. The
// task id doubles as NodeID for the scheduler's watermark and fired-set.
func scanTaskRowEvent(rows *sql.Rows) (TaskEvent, error) {
	var e TaskEvent
	if err := rows.Scan(&e.NodeID, &e.TaskDesc, &e.TaskGoal, &e.OccurredAt); err != nil {
		return e, err
	}
	e.TaskID = e.NodeID
	e.Summary = e.TaskGoal
	return e, nil
}

// NewToolCallsSince returns completed tool calls (a tool_result row) with activity
// id > lastID across all live tasks, ordered by id (monotonic watermark → no
// double-fire). It is driven by tool_result rows (the tool finished, so both input
// and output are available) and joins back to the paired tool_use row for the input.
// Only task-execution activity is scanned — triggered agent runs are conversations
// (conversation_activities), so a tool-call trigger never fires on its own output.
func (d *DB) NewToolCallsSince(lastID int64) ([]TaskEvent, error) {
	return queryList(d, func(rows *sql.Rows) (TaskEvent, error) {
		var e TaskEvent
		err := rows.Scan(&e.NodeID, &e.TaskID, &e.TaskDesc, &e.TaskGoal, &e.Tool, &e.ToolInput, &e.ToolOutput, &e.ToolIsErr, &e.OccurredAt)
		return e, err
	}, `
SELECT r.id, t.id, t.description, t.goal, r.tool, COALESCE(u.detail,''), COALESCE(r.detail,''), r.is_error, r.created_at
FROM activity r
JOIN tasks t ON t.exploration_id = r.exploration_id
LEFT JOIN activity u ON u.exploration_id = r.exploration_id AND u.tool_use_id = r.tool_use_id AND u.kind='tool_use'
WHERE r.kind='tool_result' AND r.id > $1 AND r.tool <> '' AND t.deleted_at IS NULL
ORDER BY r.id`, lastID)
}

// MetGoals returns all met goals across live tasks (the scheduler filters out the
// ones it already fired for via the persisted fired-set).
func (d *DB) MetGoals() ([]TaskEvent, error) {
	return queryList(d, func(rows *sql.Rows) (TaskEvent, error) {
		var e TaskEvent
		var payload []byte
		if err := rows.Scan(&e.NodeID, &e.TaskID, &e.TaskDesc, &e.TaskGoal, &payload, &e.OccurredAt); err != nil {
			return e, err
		}
		var p struct{ Text, Summary string }
		_ = json.Unmarshal(payload, &p)
		if p.Text != "" {
			e.Summary = p.Text
		} else {
			e.Summary = p.Summary
		}
		return e, nil
	}, `
SELECT n.id, t.id, t.description, t.goal, n.payload, n.updated_at
FROM exploration_nodes n JOIN tasks t ON t.exploration_id = n.exploration_id
WHERE n.kind='goal' AND n.state='met' AND t.deleted_at IS NULL
ORDER BY n.id`)
}
