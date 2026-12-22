package db

import (
	"context"
	"time"
)

// EnsureDreamerAgent adds an agent row for the Dreamer, so its model can be chosen
// like any other agent's. Without the row it runs on the task's model.
func (d *DB) EnsureDreamerAgent() error {
	_, err := d.Exec(`INSERT INTO agents(key,name,description,role,builtin,enabled)
VALUES ('dreamer','Dreamer','Goes over the records of a running task in the background and adds facts and open intents that were overlooked.','planner',true,true)
ON CONFLICT (key) DO UPDATE SET name=EXCLUDED.name, description=EXCLUDED.description`)
	return err
}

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
