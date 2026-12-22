package db

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"
)

const DreamerDailyPassLimit = 48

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
}

// An agent row with the key "dreamer" (EnsureDreamerAgent) and a bound profile
// comes before the task's own model.
const dreamerProfileID = `COALESCE((SELECT llm_profile_id FROM agents WHERE key='dreamer'),t.active_llm_profile_id,t.llm_profile_id,(SELECT id FROM llm_profiles WHERE is_default LIMIT 1))`

// DreamerModel reads a concrete stored profile only for a currently active task.
// All reads honor the pass deadline; it never starts or repairs a task chain.
func (d *DB) DreamerModel(ctx context.Context, taskID int64) (*LLMProfile, int64, error) {
	var id sql.NullInt64
	var revision int64
	err := d.QueryRowContext(ctx, `SELECT `+dreamerProfileID+`,t.llm_chain_revision FROM tasks t
WHERE t.id=$1 AND t.status='running' AND NOT t.paused AND NOT t.queued
AND t.deleted_at IS NULL AND t.archived_at IS NULL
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

// ClaimDreamerPass fences concurrent servers, bounds retry cadence and charges
// the attempt before a model call. A crashed process cannot bypass the budget.
func (d *DB) ClaimDreamerPass(ctx context.Context, taskID int64) (*DreamerClaim, error) {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, err
	}
	c := &DreamerClaim{TaskID: taskID, Token: hex.EncodeToString(random[:])}
	err := d.QueryRowContext(ctx, `UPDATE task_dreamer_state s SET lease_token=$2,lease_until=now()+interval '3 minutes',
next_at=now()+interval '5 minutes',passes_today=CASE WHEN budget_day=CURRENT_DATE THEN passes_today+1 ELSE 1 END,budget_day=CURRENT_DATE
FROM tasks t WHERE s.task_id=$1 AND t.id=s.task_id AND s.enabled AND t.status='running' AND NOT t.paused AND NOT t.queued
AND t.deleted_at IS NULL AND t.archived_at IS NULL AND s.next_at<=now() AND (s.lease_until IS NULL OR s.lease_until<=now())
AND (s.budget_day<>CURRENT_DATE OR s.passes_today<$3)
AND EXISTS(SELECT 1 FROM activity a WHERE a.exploration_id=t.exploration_id
AND COALESCE(a.kind,'') NOT IN ('thinking','usage') AND COALESCE(a.worker,'')<>'dreamer'
AND NOT EXISTS(SELECT 1 FROM task_dreamer_activity seen WHERE seen.task_id=t.id AND seen.activity_id=a.id))
RETURNING s.revision,s.cursor_id`, taskID, c.Token, DreamerDailyPassLimit).Scan(&c.Revision, &c.Cursor)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return c, err
}

// DreamerWriteback is one published candidate promoted into the task's
// exploration graph: a fact node or an open intent node. The caller routes
// each candidate; publication inserts it only when the batch row was newly
// inserted, so a repeated input window cannot duplicate nodes.
type DreamerWriteback struct {
	Kind    string // KindFact, KindIntent or KindHint
	Payload map[string]any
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
		if (wb.Kind != KindFact && wb.Kind != KindIntent && wb.Kind != KindHint) || !ok || text == "" || text != batch.Proposals[i].Text {
			return errors.New("invalid Dreamer record attribution")
		}
	}
	return nil
}

// insertDreamerWritebacks promotes published candidates into the task graph
// inside the publication transaction. Facts are confirmed; intents open and
// trace to the task's origin fact, mirroring the planner's top-level lineage.
// Priority 5 mirrors the record_fact and add_intent defaults.
func insertDreamerWritebacks(ctx context.Context, tx *sql.Tx, expID int64, writebacks []DreamerWriteback, recordIDs []int64) error {
	origin, originLookedUp := int64(0), false
	for i, wb := range writebacks {
		raw, err := json.Marshal(wb.Payload)
		if err != nil {
			return err
		}
		state := "open"
		switch wb.Kind {
		case KindFact:
			state = "confirmed"
		case KindHint:
			state = "active"
			if i == 0 {
				// The planner was told about the last pass's ideas when they came.
				if _, err := tx.ExecContext(ctx, `UPDATE exploration_nodes SET state='consumed'
WHERE exploration_id=$1 AND kind='hint' AND origin='dreamer' AND state='active'`, expID); err != nil {
					return err
				}
			}
		}
		var node int64
		if err := tx.QueryRowContext(ctx, `INSERT INTO exploration_nodes(exploration_id,kind,payload,priority,state,origin)
VALUES($1,$2,$3,$4,$5,'dreamer') RETURNING id`, expID, wb.Kind, string(raw), 5, state).Scan(&node); err != nil {
			return err
		}
		recordIDs[i] = node
		if wb.Kind != KindIntent {
			continue
		}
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

// PublishDreamerPass atomically stores display artifacts, promotes each
// candidate of a newly stored batch into the task graph and advances the
// input cursor. The task and opt-in rows are locked against pause/delete/disable.
// The boolean indicates that COMMIT was attempted. A commit error may leave
// the outcome unknown, so accounting must check the lease before charging.
func (d *DB) PublishDreamerPass(ctx context.Context, c DreamerClaim, next int64, hash string, payload json.RawMessage, writebacks []DreamerWriteback) (bool, error) {
	if len(payload) > 0 || len(writebacks) > 0 {
		if err := validateDreamerBatch(c.TaskID, hash, payload); err != nil {
			return false, err
		}
		if err := validateDreamerWritebacks(payload, writebacks); err != nil {
			return false, err
		}
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var id, expID int64
	err = tx.QueryRowContext(ctx, `SELECT s.task_id,t.exploration_id FROM tasks t JOIN task_dreamer_state s ON s.task_id=t.id
WHERE t.id=$1 AND s.enabled AND s.revision=$2 AND s.lease_token=$3 AND s.lease_until>now()
AND t.status='running' AND NOT t.paused AND NOT t.queued AND t.deleted_at IS NULL AND t.archived_at IS NULL
FOR UPDATE OF t,s`, c.TaskID, c.Revision, c.Token).Scan(&id, &expID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if c.Model != nil {
		var profileID sql.NullInt64
		var revision int64
		if err := tx.QueryRowContext(ctx, `SELECT `+dreamerProfileID+`,t.llm_chain_revision FROM tasks t WHERE t.id=$1`, c.TaskID).Scan(&profileID, &revision); err != nil {
			return false, err
		}
		if !profileID.Valid || profileID.Int64 != c.Model.ID || revision != c.ModelRevision {
			return false, nil
		}
		var current LLMProfile
		if err := scanProfile(tx.QueryRowContext(ctx, `SELECT `+profileColsKey+` FROM llm_profiles WHERE id=$1 FOR SHARE`, profileID.Int64), &current.APIKey, &current); err != nil {
			return false, err
		}
		if current != *c.Model {
			return false, nil
		}
	}
	if len(payload) > 0 {
		res, err := tx.ExecContext(ctx, `INSERT INTO task_dreamer_batches(task_id,input_hash,payload) VALUES($1,$2,$3)
ON CONFLICT(task_id,input_hash) DO NOTHING`, c.TaskID, hash, string(payload))
		if err != nil {
			return false, err
		}
		// A repeated input window keeps the nodes written with its first
		// publication: write back only when this batch row was newly inserted.
		n, err := res.RowsAffected()
		if err != nil {
			return false, err
		}
		if n == 1 && len(writebacks) > 0 {
			// Keep the audit trail on the immutable batch in proposal order.
			// Never infer the source of a record by matching free text.
			ids := make([]int64, len(writebacks))
			if err := insertDreamerWritebacks(ctx, tx, expID, writebacks, ids); err != nil {
				return false, err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE task_dreamer_batches SET record_ids=$3
WHERE task_id=$1 AND input_hash=$2`, c.TaskID, hash, ids); err != nil {
				return false, err
			}
		}
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO task_dreamer_activity(task_id,activity_id)
SELECT $1,unnest($2::bigint[]) ON CONFLICT DO NOTHING`, c.TaskID, c.ActivityIDs); err != nil {
		return false, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE task_dreamer_state SET cursor_id=GREATEST(cursor_id,$2),
input_tokens=input_tokens+$3,output_tokens=output_tokens+$4,
lease_token='',lease_until=NULL,last_error='',last_run_at=now() WHERE task_id=$1`, c.TaskID, next, max(c.InputTokens, 0), max(c.OutputTokens, 0)); err != nil {
		return false, err
	}
	if err = ctx.Err(); err != nil {
		return false, err
	}
	return true, tx.Commit()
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

// BrainstormNode is one record of a hunt as the brainstormer reads it.
type BrainstormNode struct {
	ID        int64
	Label     string // what it is: "goal", "fact", "finding", "work done", "idea already given", …
	Text      string
	CreatedAt time.Time
}

// BrainstormNodes returns the goals, findings, newest facts, work and earlier
// ideas of a hunt, or nothing when no worker recorded a fact or finding since the
// last pass.
func (d *DB) BrainstormNodes(ctx context.Context, taskID, expID int64) ([]BrainstormNode, error) {
	return queryListContext(ctx, d, func(rows *sql.Rows) (BrainstormNode, error) {
		var n BrainstormNode
		err := rows.Scan(&n.ID, &n.Label, &n.Text, &n.CreatedAt)
		return n, err
	}, `WITH n AS (
 SELECT id,kind,state,created_at,COALESCE(payload->>'summary','') summary,COALESCE(payload->>'text','') txt,
  COALESCE(payload->>'name','') name,COALESCE(payload->>'detail','') detail,
  row_number() OVER (PARTITION BY kind ORDER BY id DESC) nr
 FROM exploration_nodes WHERE exploration_id=$1 AND kind IN ('goal','fact','finding','intent','hint')
  AND NOT (kind='fact' AND COALESCE(origin,'')='dreamer') AND state<>'dismissed')
SELECT id,
 CASE kind WHEN 'intent' THEN 'work '||state WHEN 'hint' THEN 'idea already given' ELSE kind END,
 CASE kind WHEN 'fact' THEN concat_ws(E'\n',summary,detail) WHEN 'finding' THEN left(concat_ws(E'\n',name,summary),300)
  WHEN 'intent' THEN left(summary,260) ELSE left(COALESCE(NULLIF(txt,''),summary),400) END, created_at
FROM n WHERE nr<=CASE kind WHEN 'fact' THEN 20 WHEN 'intent' THEN 20 WHEN 'hint' THEN 8 ELSE 12 END
 AND EXISTS (SELECT 1 FROM exploration_nodes w WHERE w.exploration_id=$1 AND w.kind IN ('fact','finding') AND w.origin LIKE 'work#%'
  AND w.created_at>COALESCE((SELECT max(created_at) FROM task_dreamer_batches WHERE task_id=$2),'-infinity'))
ORDER BY CASE kind WHEN 'goal' THEN 0 WHEN 'finding' THEN 1 WHEN 'hint' THEN 2 WHEN 'intent' THEN 3 ELSE 4 END, id DESC`, expID, taskID)
}

// UnseenDreamerActivity returns the activity records no pass has marked as read.
func (d *DB) UnseenDreamerActivity(ctx context.Context, taskID, expID int64) ([]int64, error) {
	return queryListContext(ctx, d, func(rows *sql.Rows) (int64, error) {
		var id int64
		err := rows.Scan(&id)
		return id, err
	}, `SELECT id FROM activity a WHERE exploration_id=$1 AND COALESCE(kind,'') NOT IN ('thinking','usage')
AND COALESCE(worker,'')<>'dreamer' AND NOT EXISTS(SELECT 1 FROM task_dreamer_activity s WHERE s.task_id=$2 AND s.activity_id=a.id)
ORDER BY id`, expID, taskID)
}
