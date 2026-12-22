package db

import (
	"context"
	"database/sql"
	"time"
)

// RecordAutoResume notes that a restart is about to resume a task. It returns
// false, and notes nothing, when that already happened limit times within
// window and the task has no fact, finding or finished intent since then.
func (d *DB) RecordAutoResume(ctx context.Context, taskID int64, limit int, window time.Duration) (bool, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	// Lock the row so the count and the note belong together.
	var expID int64
	if err := tx.QueryRowContext(ctx, `SELECT exploration_id FROM tasks WHERE id=$1 AND deleted_at IS NULL FOR UPDATE`, taskID).Scan(&expID); err != nil {
		return false, err
	}
	var count int
	if err := tx.QueryRowContext(ctx, `
WITH progress AS (
    SELECT max(at) AS at FROM (
        SELECT max(created_at) AS at FROM exploration_nodes
        WHERE exploration_id=$2 AND kind IN ('fact','finding') AND state<>'origin'
        UNION ALL
        SELECT max(completed_at) FROM exploration_nodes
        WHERE exploration_id=$2 AND kind='intent' AND state IN ('done','exhausted')
        UNION ALL
        SELECT max(created_at) FROM findings WHERE task_id=$1
    ) seen
), kept AS (
    SELECT resumed FROM tasks, unnest(auto_resumes) AS resumed, progress
    WHERE tasks.id=$1 AND resumed > now()-make_interval(secs => $3)
      AND (progress.at IS NULL OR resumed > progress.at)
), saved AS (
    UPDATE tasks SET auto_resumes=COALESCE((SELECT array_agg(resumed ORDER BY resumed) FROM kept),'{}')
        || CASE WHEN (SELECT count(*) FROM kept) < $4 THEN ARRAY[now()] ELSE '{}'::timestamptz[] END
    WHERE id=$1
)
SELECT count(*) FROM kept`, taskID, expID, window.Seconds(), limit).Scan(&count); err != nil {
		return false, err
	}
	return count < limit, tx.Commit()
}

// CallsWithoutReport returns the report_finding calls of the findings recorded since then
// that nobody closed and the report writer has not judged, in the form the scheduler
// triggers on. Calls the scheduler has yet to see are not among them.
func (d *DB) CallsWithoutReport(ctx context.Context, since time.Time) ([]TaskEvent, error) {
	return queryListContext(ctx, d, func(rows *sql.Rows) (TaskEvent, error) {
		var e TaskEvent
		err := rows.Scan(&e.NodeID, &e.TaskID, &e.TaskDesc, &e.TaskGoal, &e.Tool, &e.ToolInput, &e.ToolOutput, &e.OccurredAt)
		return e, err
	}, `
SELECT r.id, t.id, t.description, t.goal, r.tool, COALESCE(u.detail,''), r.detail, r.created_at
FROM findings f
JOIN tasks t ON t.id = f.task_id AND t.deleted_at IS NULL
JOIN activity r ON r.exploration_id = t.exploration_id AND r.kind = 'tool_result' AND r.tool = 'report_finding'
  AND NOT r.is_error AND r.detail LIKE '%{"finding_id":"' || f.id || '","finding_node_id":%'
LEFT JOIN activity u ON u.exploration_id = r.exploration_id AND u.tool_use_id = r.tool_use_id AND u.kind = 'tool_use'
WHERE f.created_at >= $1 AND f.report = '' AND f.verification_status = 'unverified' AND f.status IN ('pending','in_progress','confirmed')
  AND r.id <= COALESCE((SELECT value::bigint FROM scheduler_state WHERE key = 'last_toolcall_id'), 0)
ORDER BY r.id`, since)
}
