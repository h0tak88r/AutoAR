package db

import (
	"context"
	"time"
)

// FinishedHunt is a hunt that ended, with the text of its findings.
type FinishedHunt struct {
	TaskID, ExpID int64
	EndedAt       time.Time
	Findings      string
}

// HuntsFinishedBetween lists the hunts that ended after from and up to to, oldest first.
func (d *DB) HuntsFinishedBetween(ctx context.Context, from, to time.Time) ([]FinishedHunt, error) {
	rows, err := d.QueryContext(ctx, `
SELECT t.id, t.exploration_id, t.completed_at,
  COALESCE((SELECT string_agg(to_jsonb(f)::text, ' ') FROM findings f WHERE f.task_id=t.id),'')
FROM tasks t WHERE t.status IN ('done','failed','timeout') AND t.completed_at>$1 AND t.completed_at<=$2
  AND t.deleted_at IS NULL AND t.archived_at IS NULL
ORDER BY t.completed_at LIMIT 200`, from, to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FinishedHunt
	for rows.Next() {
		var h FinishedHunt
		if err := rows.Scan(&h.TaskID, &h.ExpID, &h.EndedAt, &h.Findings); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// HuntIsOver reports whether a hunt is finished right now.
func (d *DB) HuntIsOver(ctx context.Context, taskID int64) (over bool, err error) {
	err = d.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM tasks WHERE id=$1 AND status IN ('done','failed','timeout'))`, taskID).Scan(&over)
	return over, err
}

// TrimHunt drops what only a running hunt needs: the copies of the agents'
// conversations and, in a hunt without findings, the long outputs of its activity.
func (d *DB) TrimHunt(ctx context.Context, h FinishedHunt) error {
	if _, err := d.ExecContext(ctx, `DELETE FROM side_question_sessions s WHERE s.task_id=$1
  AND NOT EXISTS (SELECT 1 FROM side_question_requests r WHERE r.session_key=s.session_key)`, h.TaskID); err != nil {
		return err
	}
	if h.Findings != "" {
		return nil
	}
	_, err := d.ExecContext(ctx, `UPDATE activity SET detail=left(detail,2000)||E'\n[shortened: the hunt ended long ago]'
WHERE exploration_id=$1 AND length(detail)>2100`, h.ExpID)
	return err
}

// DeleteOldLogs drops the log lines and the per-call sizes from before cutoff.
func (d *DB) DeleteOldLogs(ctx context.Context, cutoff time.Time) error {
	if _, err := d.ExecContext(ctx, `DELETE FROM server_logs WHERE created_at<$1`, cutoff); err != nil {
		return err
	}
	_, err := d.ExecContext(ctx, `DELETE FROM llm_context WHERE ts<$1`, cutoff)
	return err
}
