package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/landlock"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/jackc/pgx/v5/pgconn"
)

var (
	ErrPathScopeBusy         = errors.New("path grant in use")
	ErrPathScopeInvalid      = errors.New("invalid path scope")
	ErrPathScopeTaskNotFound = errors.New("path scope task not found")
)

// Path decision actors. Empty means pending: an agent request is only a
// proposal until an automatic LLM review or an operator settles it.
const (
	PathDecidedByHuman = "human"
	PathDecidedByModel = "model"
)

// PathDecisionAudit records the automatic review behind a path decision. It is
// deliberately separate from the request note and the operator's decision note.
type PathDecisionAudit struct {
	Action           string          `json:"action,omitempty"`
	Message          string          `json:"message,omitempty"`
	ProfileID        int64           `json:"profile_id,omitempty"`
	ConfigDigest     string          `json:"config_digest,omitempty"`
	ModelInput       json.RawMessage `json:"model_input,omitempty"`
	ModelInputDigest string          `json:"model_input_digest,omitempty"`
	ModelFallback    bool            `json:"model_fallback,omitempty"`
	JudgeAnswers     []JudgeAnswer   `json:"judge_answers,omitempty"`
}

// TaskPathScope is one filesystem directory in a task's worker policy. An agent
// request (source='agent') is only a proposal: artex-runner forwards a grant to
// the worker policy once the request is approved, either automatically by the
// LLM review (decided_by='model') or by an operator (approved_by_operator).
type TaskPathScope struct {
	ID                 int64              `json:"id"`
	TaskID             int64              `json:"task_id"`
	Path               string             `json:"path"`
	Access             string             `json:"access"` // read | write
	Source             string             `json:"source"` // agent | manual
	Reason             string             `json:"reason,omitempty"`
	RequestReason      *string            `json:"request_reason,omitempty"`
	ApprovedByOperator bool               `json:"approved_by_operator"`
	DecidedBy          string             `json:"decided_by,omitempty"`
	DecisionReason     string             `json:"decision_reason,omitempty"`
	DecisionAudit      *PathDecisionAudit `json:"decision_audit,omitempty"`
}

// Approved reports whether this row is a grant the runner may enforce: an
// operator approval or an automatic model approval.
func (ts TaskPathScope) Approved() bool {
	return ts.ApprovedByOperator || ts.DecidedBy == PathDecidedByHuman || ts.DecidedBy == PathDecidedByModel
}

// Reason remains the note for the displayed source. A non-nil RequestReason
// also records that a request was made, even if it had no note.
const pathScopeColumns = `id, task_id, path, access, source,
COALESCE(CASE WHEN source = 'manual' THEN reason ELSE request_reason END, reason, ''),
request_reason, approved_by_operator, decided_by, COALESCE(decision_reason, ''),
COALESCE(decision_audit::text, '')`

// Path grant access modes, kept next to landlock's rights.
const (
	PathGrantRead  = "read"
	PathGrantWrite = "write"
)

func normalizePathScope(taskID int64, path, access, reason string) (string, string, error) {
	if strings.IndexByte(reason, 0) >= 0 {
		return "", "", fmt.Errorf("%w: reason contains NUL", ErrPathScopeInvalid)
	}
	clean, err := landlock.ValidateGrantPath(path)
	if err != nil {
		return "", "", fmt.Errorf("%w: %v", ErrPathScopeInvalid, err)
	}
	access = strings.ToLower(strings.TrimSpace(access))
	if access != PathGrantRead && access != PathGrantWrite {
		return "", "", fmt.Errorf("%w: invalid access %q (want read or write)", ErrPathScopeInvalid, access)
	}
	if taskID <= 0 {
		return "", "", fmt.Errorf("%w: task_id is required", ErrPathScopeInvalid)
	}
	return clean, access, nil
}

func decodePathAudit(raw string, ts *TaskPathScope) error {
	if raw == "" || raw == "null" {
		return nil
	}
	var audit PathDecisionAudit
	if err := json.Unmarshal([]byte(raw), &audit); err != nil {
		return err
	}
	ts.DecisionAudit = &audit
	return nil
}

func encodePathAudit(audit *PathDecisionAudit) (any, error) {
	if audit == nil {
		return nil, nil
	}
	b, err := json.Marshal(audit)
	if err != nil {
		return nil, err
	}
	return string(jsonbClean(b)), nil
}

func scanTaskPathScope(row interface{ Scan(...any) error }) (TaskPathScope, error) {
	var ts TaskPathScope
	var auditRaw string
	err := row.Scan(&ts.ID, &ts.TaskID, &ts.Path, &ts.Access, &ts.Source, &ts.Reason,
		&ts.RequestReason, &ts.ApprovedByOperator, &ts.DecidedBy, &ts.DecisionReason, &auditRaw)
	if err != nil {
		return TaskPathScope{}, err
	}
	if err := decodePathAudit(auditRaw, &ts); err != nil {
		return TaskPathScope{}, err
	}
	return ts, nil
}

// scanTaskPathScopeReviewState also reads the internal review lock state.
func scanTaskPathScopeReviewState(row interface{ Scan(...any) error }) (ts TaskPathScope, claim string, claimActive, reviewed bool, err error) {
	var auditRaw string
	err = row.Scan(&ts.ID, &ts.TaskID, &ts.Path, &ts.Access, &ts.Source, &ts.Reason,
		&ts.RequestReason, &ts.ApprovedByOperator, &ts.DecidedBy, &ts.DecisionReason, &auditRaw,
		&claim, &claimActive, &reviewed)
	if err != nil {
		return TaskPathScope{}, "", false, false, err
	}
	if err := decodePathAudit(auditRaw, &ts); err != nil {
		return TaskPathScope{}, "", false, false, err
	}
	return ts, claim, claimActive, reviewed, nil
}

func lockTaskForPathScope(ctx context.Context, tx *sql.Tx, taskID int64) error {
	var id int64
	err := tx.QueryRowContext(ctx, `SELECT id FROM tasks WHERE id=$1 AND deleted_at IS NULL FOR UPDATE`, taskID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrPathScopeTaskNotFound
	}
	return err
}

func (s *AssetStore) withPathScopeTx(ctx context.Context, taskID int64, fn func(*sql.Tx) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.tx != nil {
		if err := lockTaskForPathScope(ctx, s.tx, taskID); err != nil {
			return err
		}
		return fn(s.tx)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := lockTaskForPathScope(ctx, tx, taskID); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// AddAgentPathScope records an agent's request for an extra directory. It is not
// a grant: ApprovedByOperator stays false and DecidedBy stays empty until an
// automatic review or an operator approves it.
func (s *AssetStore) AddAgentPathScope(taskID int64, path, access, reason string) (TaskPathScope, error) {
	return s.AddAgentPathScopeContext(context.Background(), taskID, path, access, reason)
}

func (s *AssetStore) AddAgentPathScopeContext(ctx context.Context, taskID int64, path, access, reason string) (TaskPathScope, error) {
	clean, access, err := normalizePathScope(taskID, path, access, reason)
	if err != nil {
		return TaskPathScope{}, err
	}
	var out TaskPathScope
	err = s.withPathScopeTx(ctx, taskID, func(tx *sql.Tx) error {
		q := `INSERT INTO task_path_scope (task_id, path, access, source, reason, request_reason, approved_by_operator, decided_by)
VALUES ($1, $2, $3, 'agent', NULL, NULLIF($4, ''), FALSE, '')
ON CONFLICT (task_id, path, access) DO UPDATE
SET source = CASE WHEN task_path_scope.approved_by_operator THEN 'manual' ELSE task_path_scope.source END,
    request_reason = COALESCE(NULLIF(EXCLUDED.request_reason, ''), task_path_scope.request_reason, EXCLUDED.request_reason),
    decided_by = CASE WHEN task_path_scope.approved_by_operator THEN 'human' ELSE task_path_scope.decided_by END
RETURNING ` + pathScopeColumns
		row, err := scanTaskPathScope(tx.QueryRowContext(ctx, q, taskID, clean, access, strings.TrimSpace(reason)))
		if err != nil {
			return err
		}
		out = row
		return nil
	})
	return out, err
}

// ClaimAgentPathScopeReview atomically creates or claims a pending row for one
// automatic review. claimed is false when the row is already approved, already
// reviewed into pending, or another review currently holds a live claim; the
// returned row is then the current state the caller should report.
func (s *AssetStore) ClaimAgentPathScopeReview(ctx context.Context, taskID int64, path, access, reason, token string) (TaskPathScope, bool, error) {
	clean, access, err := normalizePathScope(taskID, path, access, reason)
	if err != nil {
		return TaskPathScope{}, false, err
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return TaskPathScope{}, false, fmt.Errorf("review token is required")
	}
	var out TaskPathScope
	claimed := false
	err = s.withPathScopeTx(ctx, taskID, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO task_path_scope (task_id, path, access, source, reason, request_reason, approved_by_operator, decided_by)
VALUES ($1, $2, $3, 'agent', NULL, NULLIF($4, ''), FALSE, '')
ON CONFLICT (task_id, path, access) DO NOTHING`, taskID, clean, access, strings.TrimSpace(reason)); err != nil {
			return err
		}
		q := `SELECT ` + pathScopeColumns + `, review_claim,
(review_claimed_at IS NOT NULL AND review_claimed_at > clock_timestamp() - INTERVAL '5 minutes'),
(reviewed_at IS NOT NULL)
FROM task_path_scope WHERE task_id=$1 AND path=$2 AND access=$3 FOR UPDATE`
		row, claim, claimActive, reviewed, err := scanTaskPathScopeReviewState(tx.QueryRowContext(ctx, q, taskID, clean, access))
		if err != nil {
			return err
		}
		if row.Approved() || reviewed || (claim != "" && claimActive) {
			out = row
			return nil
		}
		upd := `UPDATE task_path_scope
SET review_claim=$4, review_claimed_at=clock_timestamp(),
    request_reason=COALESCE(NULLIF($5, ''), request_reason)
WHERE task_id=$1 AND path=$2 AND access=$3 AND decided_by='' AND approved_by_operator=FALSE AND reviewed_at IS NULL
RETURNING ` + pathScopeColumns
		updated, err := scanTaskPathScope(tx.QueryRowContext(ctx, upd, taskID, clean, access, token, strings.TrimSpace(reason)))
		if err != nil {
			return err
		}
		out = updated
		claimed = true
		return nil
	})
	return out, claimed, err
}

// FinishAgentPathScopeReview conditionally settles a claimed review. It never
// overwrites an operator decision or a lost claim; the returned row is the
// current database state and callers report the status from it. A model allow
// is capped at the runner's MaxPathGrants and verified by allowCheck inside the
// settlement transaction while the task lock is held.
func (s *AssetStore) FinishAgentPathScopeReview(ctx context.Context, taskID int64, path, access, token string, allow bool, decisionReason string, audit *PathDecisionAudit, allowCheck func(*sql.Tx) (bool, error)) (TaskPathScope, error) {
	// Normalize model output for PostgreSQL without relaxing request validation.
	decisionReason = utf8Clean(decisionReason)
	clean, access, err := normalizePathScope(taskID, path, access, decisionReason)
	if err != nil {
		return TaskPathScope{}, err
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return TaskPathScope{}, fmt.Errorf("review token is required")
	}
	auditArg, err := encodePathAudit(audit)
	if err != nil {
		return TaskPathScope{}, err
	}
	decisionReason = strings.TrimSpace(decisionReason)
	var out TaskPathScope
	err = s.withPathScopeTx(ctx, taskID, func(tx *sql.Tx) error {
		q := `SELECT ` + pathScopeColumns + `, review_claim,
(review_claimed_at IS NOT NULL AND review_claimed_at > clock_timestamp() - INTERVAL '5 minutes'),
(reviewed_at IS NOT NULL)
FROM task_path_scope WHERE task_id=$1 AND path=$2 AND access=$3 FOR UPDATE`
		row, claim, claimActive, _, err := scanTaskPathScopeReviewState(tx.QueryRowContext(ctx, q, taskID, clean, access))
		if err != nil {
			return err
		}
		if row.Approved() || claim != token {
			out = row
			return nil
		}
		// clearClaim drops the caller's claim without settling the row, used
		// when the claim expires between the select and the conditional update.
		clearClaim := func() (TaskPathScope, error) {
			upd := `UPDATE task_path_scope SET review_claim='', review_claimed_at=NULL
WHERE task_id=$1 AND path=$2 AND access=$3 AND review_claim=$4
  AND decided_by='' AND approved_by_operator=FALSE AND reviewed_at IS NULL
RETURNING ` + pathScopeColumns
			updated, err := scanTaskPathScope(tx.QueryRowContext(ctx, upd, taskID, clean, access, token))
			if errors.Is(err, sql.ErrNoRows) {
				return row, nil
			}
			return updated, err
		}
		if !claimActive {
			// The claim expired before settlement: it may not approve. Clear
			// the stale claim so a fresh request can be reviewed.
			updated, err := clearClaim()
			if err != nil {
				return err
			}
			out = updated
			return nil
		}
		if allow {
			// Verify the judge configuration+profile revision inside this same
			// transaction (which locks those rows), so a concurrent disable or
			// change either commits before the check and is rejected, or waits
			// until this settlement commits.
			checked := false
			if allowCheck != nil {
				ok, err := allowCheck(tx)
				if err != nil {
					return err
				}
				checked = ok
			}
			if !checked {
				allow = false
				decisionReason = "automatic approval declined: judge configuration changed or is unavailable before settlement; operator approval required"
			}
		}
		if allow {
			var approvedCount int
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM task_path_scope
WHERE task_id=$1 AND (approved_by_operator OR decided_by IN ('human','model'))`, taskID).Scan(&approvedCount); err != nil {
				return err
			}
			if approvedCount >= sandbox.MaxPathGrants {
				limitReason := fmt.Sprintf("automatic approval declined: task already has %d approved path grants (max %d); an operator must remove one before approving another", approvedCount, sandbox.MaxPathGrants)
				upd := `UPDATE task_path_scope
SET review_claim='', review_claimed_at=NULL, reviewed_at=clock_timestamp(),
    decision_reason=$4, decision_audit=COALESCE($5::jsonb, decision_audit)
WHERE task_id=$1 AND path=$2 AND access=$3 AND review_claim=$6
  AND decided_by='' AND approved_by_operator=FALSE
  AND review_claimed_at > clock_timestamp() - INTERVAL '5 minutes'
RETURNING ` + pathScopeColumns
				updated, err := scanTaskPathScope(tx.QueryRowContext(ctx, upd, taskID, clean, access, limitReason, auditArg, token))
				if errors.Is(err, sql.ErrNoRows) {
					updated, err = clearClaim()
				}
				if err != nil {
					return err
				}
				out = updated
				return nil
			}
			upd := `UPDATE task_path_scope
SET decided_by='model', approved_by_operator=FALSE,
    decision_reason=COALESCE(NULLIF($4, ''), decision_reason),
    decision_audit=COALESCE($5::jsonb, decision_audit),
    review_claim='', review_claimed_at=NULL, reviewed_at=clock_timestamp()
WHERE task_id=$1 AND path=$2 AND access=$3 AND review_claim=$6
  AND decided_by='' AND approved_by_operator=FALSE
  AND review_claimed_at > clock_timestamp() - INTERVAL '5 minutes'
RETURNING ` + pathScopeColumns
			updated, err := scanTaskPathScope(tx.QueryRowContext(ctx, upd, taskID, clean, access, decisionReason, auditArg, token))
			if errors.Is(err, sql.ErrNoRows) {
				updated, err = clearClaim()
			}
			if err != nil {
				return err
			}
			out = updated
			return nil
		}
		upd := `UPDATE task_path_scope
SET review_claim='', review_claimed_at=NULL, reviewed_at=clock_timestamp(),
    decision_reason=COALESCE(NULLIF($4, ''), decision_reason),
    decision_audit=COALESCE($5::jsonb, decision_audit)
WHERE task_id=$1 AND path=$2 AND access=$3 AND review_claim=$6
  AND decided_by='' AND approved_by_operator=FALSE
  AND review_claimed_at > clock_timestamp() - INTERVAL '5 minutes'
RETURNING ` + pathScopeColumns
		updated, err := scanTaskPathScope(tx.QueryRowContext(ctx, upd, taskID, clean, access, decisionReason, auditArg, token))
		if errors.Is(err, sql.ErrNoRows) {
			updated, err = clearClaim()
		}
		if err != nil {
			return err
		}
		out = updated
		return nil
	})
	return out, err
}

// ReleaseAgentPathScopeReview drops a claim without deciding the request, used
// when the task context was cancelled after the model returned.
func (s *AssetStore) ReleaseAgentPathScopeReview(ctx context.Context, taskID int64, path, access, token string) error {
	clean, access, err := normalizePathScope(taskID, path, access, "")
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	q := `UPDATE task_path_scope SET review_claim='', review_claimed_at=NULL
WHERE task_id=$1 AND path=$2 AND access=$3 AND review_claim=$4
  AND decided_by='' AND approved_by_operator=FALSE AND reviewed_at IS NULL`
	if s.tx != nil {
		_, err = s.tx.ExecContext(ctx, q, taskID, clean, access, token)
	} else {
		_, err = s.db.ExecContext(ctx, q, taskID, clean, access, token)
	}
	return err
}

// AddOperatorPathScope records and approves an extra directory for a task.
func (s *AssetStore) AddOperatorPathScope(taskID int64, path, access, reason string) (TaskPathScope, error) {
	return s.AddOperatorPathScopeContext(context.Background(), taskID, path, access, reason)
}

func (s *AssetStore) AddOperatorPathScopeContext(ctx context.Context, taskID int64, path, access, reason string) (TaskPathScope, error) {
	clean, access, err := normalizePathScope(taskID, path, access, reason)
	if err != nil {
		return TaskPathScope{}, err
	}
	reason = strings.TrimSpace(reason)
	var out TaskPathScope
	err = s.withPathScopeTx(ctx, taskID, func(tx *sql.Tx) error {
		// Never wait on a pinned grant while holding the parent task row.
		var approvedByOperator bool
		var decidedBy string
		err := tx.QueryRowContext(ctx, `SELECT approved_by_operator, decided_by FROM task_path_scope
WHERE task_id=$1 AND path=$2 AND access=$3 FOR UPDATE NOWAIT`, taskID, clean, access).Scan(&approvedByOperator, &decidedBy)
		exists := err == nil
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return pathScopeLockError(err)
		}
		alreadyApproved := exists && (approvedByOperator || decidedBy == PathDecidedByHuman || decidedBy == PathDecidedByModel)
		if !alreadyApproved {
			var approvedCount int
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM task_path_scope
WHERE task_id=$1 AND (approved_by_operator OR decided_by IN ('human','model'))`, taskID).Scan(&approvedCount); err != nil {
				return err
			}
			if approvedCount >= sandbox.MaxPathGrants {
				return fmt.Errorf("%w: task already has %d approved path grants (max %d); remove one before approving another", ErrPathScopeInvalid, approvedCount, sandbox.MaxPathGrants)
			}
		}
		q := `INSERT INTO task_path_scope (task_id, path, access, source, reason, request_reason, approved_by_operator, decided_by)
VALUES ($1, $2, $3, 'manual', NULLIF($4, ''), NULL, TRUE, 'human')
ON CONFLICT (task_id, path, access) DO UPDATE
SET source='manual',
    reason=COALESCE(NULLIF(EXCLUDED.reason, ''), task_path_scope.reason),
    approved_by_operator=TRUE,
    decided_by='human',
    review_claim='', review_claimed_at=NULL,
    reviewed_at=COALESCE(task_path_scope.reviewed_at, NOW())
RETURNING ` + pathScopeColumns
		row, err := scanTaskPathScope(tx.QueryRowContext(ctx, q, taskID, clean, access, reason))
		if err != nil {
			return err
		}
		out = row
		return nil
	})
	return out, err
}

const approvedPathQuery = `SELECT ` + pathScopeColumns + `
FROM task_path_scope WHERE task_id = $1 AND (approved_by_operator OR decided_by IN ('human','model')) ORDER BY path, access`

// Keep long-lived locks on a minority of the pool. No-grant calls release
// their connection before dispatch, even when all these slots are in use.
var pathGrantSlots = make(chan struct{}, maxOpenConns/4)

// PinTaskPathGrants holds a shared lock on the exact approvals being used.
// A concurrent DELETE either wins before this read or reports a busy grant.
// The caller must release the locks as soon as the runner call returns.
func (d *DB) PinTaskPathGrants(ctx context.Context, taskID int64) ([]sandbox.PathGrant, func(), error) {
	// No locks or slots for the common case. This check can only omit
	// rights. The locked query below decides what can actually be used.
	var anyApproved bool
	if err := d.QueryRowContext(ctx, "SELECT EXISTS ("+approvedPathQuery+")", taskID).Scan(&anyApproved); err != nil || !anyApproved {
		return nil, nil, err
	}
	select {
	case pathGrantSlots <- struct{}{}:
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	}
	conn, err := d.Conn(ctx)
	if err != nil {
		<-pathGrantSlots
		return nil, nil, err
	}
	// Cancellation can precede the runner's return. Keep the lock until
	// dispatch unwinds, while still allowing the policy query to be cancelled.
	tx, err := conn.BeginTx(context.WithoutCancel(ctx), nil)
	if err != nil {
		_ = conn.Close()
		<-pathGrantSlots
		return nil, nil, err
	}
	release := func() {
		_ = tx.Rollback()
		_ = conn.Close()
		<-pathGrantSlots
	}
	store := d.Assets()
	store.tx = tx
	rows, err := store.queryPathScope(ctx, approvedPathQuery+" FOR SHARE", taskID)
	if err != nil || len(rows) == 0 {
		release()
		return nil, nil, err
	}
	grants := make([]sandbox.PathGrant, len(rows))
	for i, r := range rows {
		grants[i] = sandbox.PathGrant{Path: r.Path, Access: r.Access}
	}
	return grants, release, nil
}

// ApprovedTaskPathScope returns the grants artex-runner may enforce for a task:
// operator-approved rows and rows approved by the automatic model review.
func (s *AssetStore) ApprovedTaskPathScope(taskID int64) ([]TaskPathScope, error) {
	return s.ApprovedTaskPathScopeContext(context.Background(), taskID)
}

func (s *AssetStore) ApprovedTaskPathScopeContext(ctx context.Context, taskID int64) ([]TaskPathScope, error) {
	return s.queryPathScope(ctx, approvedPathQuery, taskID)
}

// ListTaskPathScope returns every row, requested or approved, for the operator.
func (s *AssetStore) ListTaskPathScope(taskID int64) ([]TaskPathScope, error) {
	return s.ListTaskPathScopeContext(context.Background(), taskID)
}

func (s *AssetStore) ListTaskPathScopeContext(ctx context.Context, taskID int64) ([]TaskPathScope, error) {
	return s.queryPathScope(ctx, `SELECT `+pathScopeColumns+`
FROM task_path_scope WHERE task_id = $1 ORDER BY (approved_by_operator OR decided_by IN ('human','model')) DESC, path, access`, taskID)
}

// DeleteTaskPathScope removes one row and reports whether it existed.
func (s *AssetStore) DeleteTaskPathScope(taskID, id int64) (bool, error) {
	return s.DeleteTaskPathScopeContext(context.Background(), taskID, id)
}

func (s *AssetStore) DeleteTaskPathScopeContext(ctx context.Context, taskID, id int64) (bool, error) {
	// Avoid holding an operator request and a second pool connection
	// behind a long-running dispatch. Never report an in-use grant deleted.
	const q = `DELETE FROM task_path_scope WHERE id = (
    SELECT id FROM task_path_scope WHERE task_id = $1 AND id = $2 FOR UPDATE NOWAIT
)`
	var res sql.Result
	var err error
	if s.tx != nil {
		res, err = s.tx.ExecContext(ctx, q, taskID, id)
	} else {
		res, err = s.db.ExecContext(ctx, q, taskID, id)
	}
	if err != nil {
		return false, pathScopeLockError(err)
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func pathScopeLockError(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "55P03" {
		return ErrPathScopeBusy
	}
	return err
}

func (s *AssetStore) queryPathScope(ctx context.Context, q string, taskID int64) ([]TaskPathScope, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var rows *sql.Rows
	var err error
	if s.tx != nil {
		rows, err = s.tx.QueryContext(ctx, q, taskID)
	} else {
		rows, err = s.db.QueryContext(ctx, q, taskID)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskPathScope{}
	for rows.Next() {
		ts, err := scanTaskPathScope(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, ts)
	}
	return out, rows.Err()
}
