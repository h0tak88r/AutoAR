package db

import (
	"context"
	"encoding/json"
	"time"
)

// EndNote is the metadata of the activity a limit wrote when it ended a hunt. A
// person who starts that hunt again gives it a fresh allowance.
var EndNote = json.RawMessage(`{"hunt_end":true}`)

// ChecksOfRun counts the checks that were added since a limit last ended the hunt.
func (s *ExplorationStore) ChecksOfRun(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent'
AND created_at>(SELECT COALESCE(max(created_at),'-infinity') FROM activity WHERE exploration_id=$1 AND worker='system' AND metadata @> $2)`, s.expID, string(EndNote)).Scan(&n)
	return n, err
}

// WaitForPerson records a planning round that could only wait. SaveStaticPlanningWait
// ends the checks after a few of them and the hunt "needs attention"; here it goes on
// waiting without them, so what it asks a person stays open (OperatorQuestions).
func (s *ExplorationStore) WaitForPerson(ctx context.Context, snapshot PlanningSnapshot, reason string, now time.Time) error {
	if err := s.SaveStaticPlanningWait(ctx, snapshot, reason, now); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `UPDATE planner_progress SET state='waiting' WHERE exploration_id=$1 AND state='needs_attention' AND reason=$2`, s.expID, reason)
	return err
}

// RetryPlanningAt lets a hunt that gave up planning try again at next.
func (s *ExplorationStore) RetryPlanningAt(ctx context.Context, next time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE planner_progress SET state='retrying',next_check_at=$2,updated_at=now() WHERE exploration_id=$1 AND state='needs_attention'`, s.expID, next)
	return err
}
