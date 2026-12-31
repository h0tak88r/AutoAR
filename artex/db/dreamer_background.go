package db

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

const DreamerDailyPassLimit = 48

// Graph replay, record writes and coordination can echo prior Dreamer output.
const dreamerReplayToolNames = `'graph_overview','list_facts','node_detail','list_findings','list_goals','get_worker_output','get_worker_trace','list_worker_traces','search_all_worker_traces','list_planning_continuations','task_brief','get_intent_context','expand_digest','record_fact','add_intent','lease_status','wait_for_lease'`

// DreamerEligibleActivitySQL returns the SQL predicate for activity rows that
// may be used as Dreamer input or trigger a pass. Keep it shared by the
// snapshot and due/claim queries so every path excludes the same feedback.
func DreamerEligibleActivitySQL(alias string) string {
	return dreamerEligibleActivitySQL(alias, "exploration_nodes")
}

// DreamerEligibleActivityByIDSQL is the same predicate for a query that looks
// up single activities. PostgreSQL expects one row of a task that its
// statistics do not know yet, and could look for the node of an activity by
// reading the whole task. It moves no condition into a sub-select with OFFSET 0,
// so only the id is left to find the node. A query over many activities keeps
// the predicate above, which PostgreSQL can turn into a hash join.
func DreamerEligibleActivityByIDSQL(alias string) string {
	return dreamerEligibleActivitySQL(alias, "(SELECT * FROM exploration_nodes WHERE id="+alias+".node_id OFFSET 0)")
}

func dreamerEligibleActivitySQL(alias, nodes string) string {
	// Older wrappers lack a reliable inner name. Leave them in the trace but
	// exclude them from consolidation rather than guessing from result text.
	tool := "CASE WHEN " + alias + ".tool='ExecuteExtraTool' THEN NULLIF(" + alias + ".metadata->>'inner_tool','') ELSE COALESCE(" + alias + ".tool,'') END"
	return "COALESCE(" + alias + ".kind,'') NOT IN ('thinking','usage')" +
		" AND COALESCE(" + alias + ".worker,'') NOT IN ('dreamer','token-ledger')" +
		" AND " + tool + " NOT IN (" + dreamerReplayToolNames + ")" +
		" AND COALESCE(" + alias + ".metadata->>'coordination_error','')<>'true'" +
		" AND NOT EXISTS(SELECT 1 FROM " + nodes + " n WHERE n.id=" + alias + ".node_id AND n.exploration_id=" + alias + ".exploration_id AND n.origin='dreamer')"
}

func normalizeDreamerIntentSummary(summary string) string {
	return strings.Join(strings.Fields(summary), " ")
}

type DreamerState struct {
	Enabled      bool       `json:"enabled"`
	Revision     int64      `json:"revision,string"`
	Cursor       int64      `json:"-"`
	PassesToday  int        `json:"passes_today"`
	InputTokens  int64      `json:"input_tokens"`
	OutputTokens int64      `json:"output_tokens"`
	LastError    string     `json:"last_error,omitempty"`
	LastRunAt    *time.Time `json:"last_run_at,omitempty"`
}

type DreamerClaim struct {
	TaskID        int64
	Revision      int64
	Cursor        int64
	Token         string
	ActivityIDs   []int64
	InputTokens   int
	OutputTokens  int
	Model         *LLMProfile
	ModelRevision int64

	// LockPublication, when set, guards COMMIT against local settlement.
	// It must not block. A nil unlock function vetoes publication.
	LockPublication func() func() `json:"-"`
}

// DreamerProfile is the name of the profile AutoAR keeps for the Dreamer. It comes
// before the task's own model.
const DreamerProfile = "AutoAR brainstorm"

const dreamerProfileID = `COALESCE((SELECT id FROM llm_profiles WHERE name='` + DreamerProfile + `'),t.active_llm_profile_id,t.llm_profile_id,(SELECT id FROM llm_profiles WHERE is_default LIMIT 1))`

// DreamerModel reads a concrete stored profile only for an active or completed
// task. All reads honor the pass deadline and never start or repair a task chain.
func (d *DB) DreamerModel(ctx context.Context, taskID int64) (*LLMProfile, int64, error) {
	var id sql.NullInt64
	var revision int64
	err := d.QueryRowContext(ctx, `SELECT `+dreamerProfileID+`,t.llm_chain_revision FROM tasks t
WHERE t.id=$1 AND t.status IN ('created','running','done') AND NOT t.paused AND NOT t.queued
AND t.deleted_at IS NULL AND t.archived_at IS NULL
AND NOT EXISTS(SELECT 1 FROM task_archives ta WHERE ta.task_id=t.id AND ta.state IN ('archive_queued','archiving'))
AND (NOT EXISTS(SELECT 1 FROM task_llm_profiles c WHERE c.task_id=t.id)
OR EXISTS(SELECT 1 FROM task_llm_profiles c WHERE c.task_id=t.id AND c.profile_id=t.active_llm_profile_id AND c.status='ready'))`, taskID).Scan(&id, &revision)
	if err != nil || !id.Valid {
		return nil, revision, err
	}
	var p LLMProfile
	err = scanProfile(d.QueryRowContext(ctx, `SELECT `+profileColsKey+` FROM llm_profiles WHERE id=$1`, id.Int64), &p.APIKey, &p)
	return &p, revision, err
}

const dreamerSettingsSQL = `SELECT COALESCE(s.enabled,false),COALESCE(s.revision,0),COALESCE(s.cursor_id,0),
CASE WHEN s.budget_day=CURRENT_DATE THEN s.passes_today ELSE 0 END,
COALESCE(s.input_tokens,0),COALESCE(s.output_tokens,0),COALESCE(s.last_error,''),s.last_run_at
FROM tasks t LEFT JOIN task_dreamer_state s ON s.task_id=t.id
WHERE t.id=$1 AND t.deleted_at IS NULL AND t.archived_at IS NULL`

func scanDreamerSettings(row *sql.Row) (DreamerState, error) {
	var s DreamerState
	err := row.Scan(&s.Enabled, &s.Revision, &s.Cursor, &s.PassesToday, &s.InputTokens, &s.OutputTokens, &s.LastError, &s.LastRunAt)
	return s, err
}

func (d *DB) DreamerSettings(ctx context.Context, taskID int64) (DreamerState, error) {
	return scanDreamerSettings(d.QueryRowContext(ctx, dreamerSettingsSQL, taskID))
}

func (d *DB) SetDreamerEnabled(ctx context.Context, taskID int64, enabled bool) error {
	_, err := d.SaveDreamerSettings(ctx, taskID, enabled, nil)
	return err
}

var ErrDreamerSettingsConflict = errors.New("Dreamer settings changed")

// Read the response before commit. An identical PUT must leave the lease,
// budget and last error untouched, including when retrying a lost response.
func (d *DB) SaveDreamerSettings(ctx context.Context, taskID int64, enabled bool, expected *int64) (DreamerState, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return DreamerState{}, err
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `INSERT INTO task_dreamer_state(task_id,enabled)
SELECT id,$2 FROM tasks WHERE id=$1 AND deleted_at IS NULL AND archived_at IS NULL
AND (COALESCE($3::bigint,0)=0 OR EXISTS (SELECT 1 FROM task_dreamer_state WHERE task_id=$1)) FOR UPDATE
ON CONFLICT(task_id) DO UPDATE SET enabled=EXCLUDED.enabled,revision=task_dreamer_state.revision+1,
lease_token='',lease_until=NULL,last_error=''
WHERE task_dreamer_state.enabled IS DISTINCT FROM EXCLUDED.enabled
AND ($3 IS NULL OR task_dreamer_state.revision=$3)`, taskID, enabled, expected)
	if err != nil {
		return DreamerState{}, err
	}
	state, err := scanDreamerSettings(tx.QueryRowContext(ctx, dreamerSettingsSQL, taskID))
	if err != nil {
		return DreamerState{}, err
	}
	if state.Enabled != enabled {
		return DreamerState{}, ErrDreamerSettingsConflict
	}
	return state, tx.Commit()
}

// DreamerDueTaskIDs returns enabled active or completed tasks that are due for
// a pass and still have eligible activity. Active means stored status created
// or running (ordinary tasks keep created while active). ClaimDreamerPass
// rechecks the same conditions under a row lock before charging an attempt.
func (d *DB) DreamerDueTaskIDs(ctx context.Context) ([]int64, error) {
	rows, err := d.QueryContext(ctx, `SELECT s.task_id FROM task_dreamer_state s JOIN tasks t ON t.id=s.task_id
WHERE s.enabled AND t.status IN ('created','running','done') AND NOT t.paused AND NOT t.queued
AND t.deleted_at IS NULL AND t.archived_at IS NULL
AND NOT EXISTS(SELECT 1 FROM task_archives ta WHERE ta.task_id=t.id AND ta.state IN ('archive_queued','archiving'))
AND s.next_at<=now() AND (s.lease_until IS NULL OR s.lease_until<=now())
AND (s.budget_day<>CURRENT_DATE OR s.passes_today<$1)
AND EXISTS(SELECT 1 FROM activity a WHERE a.exploration_id=t.exploration_id
AND `+DreamerEligibleActivitySQL("a")+`
AND NOT EXISTS(SELECT 1 FROM task_dreamer_activity seen WHERE seen.task_id=t.id AND seen.activity_id=a.id))
ORDER BY s.task_id`, DreamerDailyPassLimit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := make([]int64, 0)
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// lockDreamerTask returns a transaction holding the eligible task, or nil
// when the task is ineligible. QueueTaskArchive takes the same lock but
// writes a separate table. Check that table in the next READ COMMITTED
// statement so it sees requests committed while we waited for the lock.
func (d *DB) lockDreamerTask(ctx context.Context, taskID int64) (*sql.Tx, int64, error) {
	tx, err := d.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, 0, err
	}
	var expID int64
	err = tx.QueryRowContext(ctx, `SELECT exploration_id FROM tasks
WHERE id=$1 AND status IN ('created','running','done') AND NOT paused AND NOT queued
AND deleted_at IS NULL AND archived_at IS NULL FOR UPDATE`, taskID).Scan(&expID)
	if err != nil {
		tx.Rollback()
		if errors.Is(err, sql.ErrNoRows) {
			return nil, 0, nil
		}
		return nil, 0, err
	}
	return tx, expID, nil
}

// ClaimDreamerPass fences concurrent servers, bounds retry cadence and charges
// the attempt before a model call. A crashed process cannot bypass the budget.
func (d *DB) ClaimDreamerPass(ctx context.Context, taskID int64) (*DreamerClaim, error) {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, err
	}
	c := &DreamerClaim{TaskID: taskID, Token: hex.EncodeToString(random[:])}
	tx, expID, err := d.lockDreamerTask(ctx, taskID)
	if tx == nil {
		return nil, err
	}
	defer tx.Rollback()
	err = tx.QueryRowContext(ctx, `UPDATE task_dreamer_state s
SET lease_token=$2,lease_until=tick.ts+interval '3 minutes',next_at=tick.ts+interval '5 minutes',
passes_today=CASE WHEN budget_day=tick.ts::date THEN passes_today+1 ELSE 1 END,budget_day=tick.ts::date
FROM (SELECT statement_timestamp() AS ts) tick
WHERE s.task_id=$1 AND s.enabled
AND NOT EXISTS(SELECT 1 FROM task_archives ta WHERE ta.task_id=s.task_id AND ta.state IN ('archive_queued','archiving'))
AND s.next_at<=tick.ts AND (s.lease_until IS NULL OR s.lease_until<=tick.ts)
AND (s.budget_day<>tick.ts::date OR s.passes_today<$3)
AND EXISTS(SELECT 1 FROM activity a WHERE a.exploration_id=$4
AND `+DreamerEligibleActivitySQL("a")+`
AND NOT EXISTS(SELECT 1 FROM task_dreamer_activity seen WHERE seen.task_id=s.task_id AND seen.activity_id=a.id))
RETURNING s.revision,s.cursor_id`, taskID, c.Token, DreamerDailyPassLimit, expID).Scan(&c.Revision, &c.Cursor)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return c, nil
}

// DreamerWriteback is one published candidate promoted into the task's
// exploration graph: a fact node or an open intent node. The caller routes
// each candidate; publication inserts it only when the batch row was newly
// inserted, so a repeated input window cannot duplicate nodes.
type DreamerWriteback struct {
	Kind    string // KindFact or KindIntent
	Payload map[string]any
	// Relates holds the two facts of a relation. Publication links them to the
	// new fact with derived_from, as a capability is linked to its proofs.
	Relates []int64
	// NodeID is set by publication when it inserted the node. It is valid only
	// after a confirmed commit.
	NodeID int64
}

func validateDreamerWritebacks(payload json.RawMessage, writebacks []DreamerWriteback) error {
	var batch struct {
		Proposals []struct {
			Text string `json:"text"`
		} `json:"proposals"`
	}
	if json.Unmarshal(payload, &batch) != nil || len(batch.Proposals) != len(writebacks) {
		return errors.New("Dreamer records do not match the candidate batch")
	}
	for i, wb := range writebacks {
		text, ok := wb.Payload["summary"].(string)
		if (wb.Kind != KindFact && wb.Kind != KindIntent) || !ok || text == "" || text != batch.Proposals[i].Text {
			return errors.New("invalid Dreamer record attribution")
		}
	}
	return nil
}

func loadDreamerIntentSummaries(ctx context.Context, tx *sql.Tx, expID int64) (map[string]struct{}, error) {
	rows, err := tx.QueryContext(ctx, `SELECT COALESCE(payload->>'summary','') FROM exploration_nodes WHERE exploration_id=$1 AND kind=$2`, expID, KindIntent)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	summaries := make(map[string]struct{})
	for rows.Next() {
		var summary string
		if err := rows.Scan(&summary); err != nil {
			return nil, err
		}
		summaries[normalizeDreamerIntentSummary(summary)] = struct{}{}
	}
	return summaries, rows.Err()
}

// insertDreamerWritebacks promotes published candidates into the task graph
// inside the publication transaction. Facts are confirmed; intents open and
// trace to the task's origin fact, mirroring the planner's top-level lineage.
// Priority 5 mirrors the record_fact and add_intent defaults.
func insertDreamerWritebacks(ctx context.Context, tx *sql.Tx, expID int64, writebacks []DreamerWriteback, recordIDs []int64) error {
	origin, originLookedUp := int64(0), false
	var existingSummaries map[string]struct{}
	for i, wb := range writebacks {
		normalized := ""
		if wb.Kind == KindIntent {
			summary, _ := wb.Payload["summary"].(string)
			normalized = normalizeDreamerIntentSummary(summary)
			// Deduplicate in Go with the same Unicode whitespace normalization on
			// both sides. Best-effort: this is not serialized against a concurrent
			// planner add_intent transaction, which can still race with a pass.
			if existingSummaries == nil {
				var err error
				existingSummaries, err = loadDreamerIntentSummaries(ctx, tx, expID)
				if err != nil {
					return err
				}
			}
			if _, exists := existingSummaries[normalized]; exists {
				continue
			}
		}
		raw, err := json.Marshal(wb.Payload)
		if err != nil {
			return err
		}
		state := "open"
		if wb.Kind == KindFact {
			state = "confirmed"
		}
		var node int64
		if err := tx.QueryRowContext(ctx, `INSERT INTO exploration_nodes(exploration_id,kind,payload,priority,state,origin)
VALUES($1,$2,$3,$4,$5,'dreamer') RETURNING id`, expID, wb.Kind, string(raw), 5, state).Scan(&node); err != nil {
			return err
		}
		recordIDs[i] = node
		writebacks[i].NodeID = node
		if len(wb.Relates) > 0 {
			// Foreign keys do not check the exploration, so the facts are read
			// here. One deleted since the snapshot gives no edge. SKIP LOCKED
			// treats one that is being deleted the same way: waiting for it could
			// deadlock with the deletion or fail the whole pass.
			if _, err := tx.ExecContext(ctx, `INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id)
SELECT exploration_id,id,$2,$3 FROM exploration_nodes
WHERE exploration_id=$1 AND kind='fact' AND id=ANY($4)
FOR KEY SHARE SKIP LOCKED`, expID, RelDerivedFrom, node, wb.Relates); err != nil {
				return err
			}
		}
		if wb.Kind != KindIntent {
			continue
		}
		existingSummaries[normalized] = struct{}{}
		if !originLookedUp {
			originLookedUp = true
			err := tx.QueryRowContext(ctx, `SELECT id FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND state='origin' ORDER BY id LIMIT 1`, expID).Scan(&origin)
			if errors.Is(err, sql.ErrNoRows) {
				origin = 0
			} else if err != nil {
				return err
			}
		}
		if origin > 0 {
			if _, err := tx.ExecContext(ctx, `INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id)
VALUES($1,$2,$3,$4) ON CONFLICT (exploration_id,src_id,rel,dst_id) DO NOTHING`, expID, origin, RelDerivedFrom, node); err != nil {
				return err
			}
		}
	}
	return nil
}

// DreamerPublishResult separates a commit attempt from a confirmed insert.
type DreamerPublishResult struct {
	Committed bool // COMMIT was attempted. An error leaves the outcome unknown.
	Inserted  bool // A new batch was inserted and the commit succeeded.
}

// PublishDreamerPass atomically stores display artifacts, promotes each
// candidate of a newly stored batch into the task graph and advances the
// input cursor. The task and opt-in rows are locked against pause/delete/disable.
// The boolean indicates that COMMIT was attempted. A commit error may leave
// the outcome unknown, so accounting must check the lease before charging.
func (d *DB) PublishDreamerPass(ctx context.Context, c DreamerClaim, next int64, hash string, payload json.RawMessage, writebacks []DreamerWriteback) (bool, error) {
	res, err := d.PublishDreamerPassResult(ctx, c, next, hash, payload, writebacks)
	return res.Committed, err
}

// PublishDreamerPassResult is PublishDreamerPass plus whether this call
// inserted a new candidate batch (false for a deduplicated input window).
func (d *DB) PublishDreamerPassResult(ctx context.Context, c DreamerClaim, next int64, hash string, payload json.RawMessage, writebacks []DreamerWriteback) (DreamerPublishResult, error) {
	var result DreamerPublishResult
	if len(payload) > 0 || len(writebacks) > 0 {
		if err := validateDreamerBatch(c.TaskID, hash, payload); err != nil {
			return result, err
		}
		if err := validateDreamerWritebacks(payload, writebacks); err != nil {
			return result, err
		}
	}
	tx, expID, err := d.lockDreamerTask(ctx, c.TaskID)
	if tx == nil {
		return result, err
	}
	defer tx.Rollback()
	var id int64
	err = tx.QueryRowContext(ctx, `SELECT s.task_id FROM task_dreamer_state s
WHERE s.task_id=$1 AND s.enabled AND s.revision=$2 AND s.lease_token=$3 AND s.lease_until>clock_timestamp()
AND NOT EXISTS(SELECT 1 FROM task_archives ta WHERE ta.task_id=s.task_id AND ta.state IN ('archive_queued','archiving'))
FOR UPDATE`, c.TaskID, c.Revision, c.Token).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return result, nil
	}
	if err != nil {
		return result, err
	}
	if c.Model != nil {
		var profileID sql.NullInt64
		var revision int64
		if err := tx.QueryRowContext(ctx, `SELECT `+dreamerProfileID+`,t.llm_chain_revision FROM tasks t WHERE t.id=$1`, c.TaskID).Scan(&profileID, &revision); err != nil {
			return result, err
		}
		if !profileID.Valid || profileID.Int64 != c.Model.ID || revision != c.ModelRevision {
			return result, nil
		}
		var current LLMProfile
		if err := scanProfile(tx.QueryRowContext(ctx, `SELECT `+profileColsKey+` FROM llm_profiles WHERE id=$1 FOR SHARE`, profileID.Int64), &current.APIKey, &current); err != nil {
			return result, err
		}
		if current != *c.Model {
			return result, nil
		}
	}
	var inserted bool
	if len(payload) > 0 {
		res, err := tx.ExecContext(ctx, `INSERT INTO task_dreamer_batches(task_id,input_hash,payload) VALUES($1,$2,$3)
ON CONFLICT(task_id,input_hash) DO NOTHING`, c.TaskID, hash, string(payload))
		if err != nil {
			return result, err
		}
		// A repeated input window keeps the nodes written with its first
		// publication: write back only when this batch row was newly inserted.
		n, err := res.RowsAffected()
		if err != nil {
			return result, err
		}
		inserted = n == 1
		if inserted && len(writebacks) > 0 {
			// Keep the audit trail on the immutable batch in proposal order.
			// Never infer the source of a record by matching free text.
			ids := make([]int64, len(writebacks))
			if err := insertDreamerWritebacks(ctx, tx, expID, writebacks, ids); err != nil {
				return result, err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE task_dreamer_batches SET record_ids=$3
WHERE task_id=$1 AND input_hash=$2`, c.TaskID, hash, ids); err != nil {
				return result, err
			}
		}
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO task_dreamer_activity(task_id,activity_id)
SELECT $1,unnest($2::bigint[]) ON CONFLICT DO NOTHING`, c.TaskID, c.ActivityIDs); err != nil {
		return result, err
	}
	// Profile and artifact locks can also take us past the deadline.
	err = tx.QueryRowContext(ctx, `UPDATE task_dreamer_state SET cursor_id=GREATEST(cursor_id,$2),
input_tokens=input_tokens+$3,output_tokens=output_tokens+$4,
lease_token='',lease_until=NULL,last_error='',last_run_at=clock_timestamp()
WHERE task_id=$1 AND lease_until>clock_timestamp() RETURNING task_id`, c.TaskID, next, max(c.InputTokens, 0), max(c.OutputTokens, 0)).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return result, nil
	}
	if err != nil {
		return result, err
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	if c.LockPublication != nil {
		unlock := c.LockPublication()
		if unlock == nil {
			return result, nil
		}
		defer unlock()
	}
	result.Committed = true
	if err := tx.Commit(); err != nil {
		return result, err
	}
	result.Inserted = inserted
	return result, nil
}

// FinishDreamerAttempt accounts for rejected or canceled completions only.
// A successful completion already recorded its usage in the commit above.
func (d *DB) FinishDreamerAttempt(ctx context.Context, c DreamerClaim, code string) error {
	// If COMMIT lost its response, only charge a lease that is still held.
	// A committed transaction already cleared it and included the charge.
	res, err := d.ExecContext(ctx, `UPDATE task_dreamer_state SET input_tokens=input_tokens+$2,output_tokens=output_tokens+$3,
lease_until=CASE WHEN lease_token=$4 THEN NULL ELSE lease_until END,
last_error=CASE WHEN lease_token=$4 THEN $5 ELSE last_error END,
lease_token=CASE WHEN lease_token=$4 THEN '' ELSE lease_token END
WHERE task_id=$1 AND ($5<>'commit_unknown' OR lease_token=$4)`, c.TaskID, max(c.InputTokens, 0), max(c.OutputTokens, 0), c.Token, code)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		if code == "commit_unknown" || (c.InputTokens <= 0 && c.OutputTokens <= 0) {
			return sql.ErrNoRows
		}
		return d.recordLateDreamerUsage(ctx, c.TaskID, max(c.InputTokens, 0), max(c.OutputTokens, 0))
	}
	return nil
}
