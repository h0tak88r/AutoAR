package db

import (
	"context"
	"encoding/json"
	"time"
)

// HuntRun is how far a hunt got since it was last stopped by a limit.
type HuntRun struct {
	Checks int // checks the planner or a person added
	Idle   int // checks that finished after the last new fact, finding or coverage cell
}

// EndNote is the metadata of the activity a limit wrote when it ended a hunt. A
// person who starts that hunt again gives it a fresh allowance.
var EndNote = json.RawMessage(`{"hunt_end":true}`)

func (s *ExplorationStore) HuntRun(ctx context.Context) (HuntRun, error) {
	var out HuntRun
	err := s.db.QueryRowContext(ctx, `
WITH since AS (
  SELECT COALESCE(max(created_at),'-infinity') AS at FROM activity WHERE exploration_id=$1 AND worker='system' AND metadata @> $2
), result AS (
  SELECT GREATEST((SELECT at FROM since),
    (SELECT max(created_at) FROM exploration_nodes WHERE exploration_id=$1 AND kind IN ('fact','finding') AND COALESCE(origin,'')<>'planner'),
    (SELECT max(first) FROM (SELECT min(h.recorded_at) AS first FROM coverage_ledger_history h JOIN tasks t ON t.id=h.task_id
       WHERE t.exploration_id=$1 GROUP BY h.surface,h.risk_area) c)) AS at
)
SELECT count(*) FILTER (WHERE created_at>(SELECT at FROM since)),
       count(*) FILTER (WHERE state IN ('done','exhausted','blocked','stopped') AND completed_at>(SELECT at FROM result))
FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent'`, s.expID, string(EndNote)).Scan(&out.Checks, &out.Idle)
	return out, err
}

// OpenPersonWork counts what of the hunt waits for a person: checks stopped for
// one and approvals nobody decided yet.
func (s *ExplorationStore) OpenPersonWork(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT
  (SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND state='paused')
+ (SELECT count(*) FROM intercept_pending p JOIN tasks t ON t.id::text=p.task_id::text WHERE t.exploration_id=$1 AND p.status='pending')`, s.expID).Scan(&n)
	return n, err
}

// LastCheckChange is when a check of the hunt was last added or finished.
func (s *ExplorationStore) LastCheckChange(ctx context.Context) (time.Time, error) {
	var at time.Time
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(max(GREATEST(created_at,completed_at)),now()) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent'`, s.expID).Scan(&at)
	return at, err
}

// RetryPlanningAt lets a hunt that gave up planning try again at next.
func (s *ExplorationStore) RetryPlanningAt(ctx context.Context, next time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE planner_progress SET state='retrying',next_check_at=$2,updated_at=now() WHERE exploration_id=$1 AND state='needs_attention'`, s.expID, next)
	return err
}
