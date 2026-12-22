package db

import (
	"context"
	"fmt"
	"time"
)

// TargetGatePosture is a committed, database-observed view of unfinished tasks.
// ExplicitOptOutTasks is a subset of UngatedUnfinishedTasks.
// TurboUnfinishedTasks counts the unfinished tasks in Turbo mode. It is
// independent of the two gate counts: Turbo leaves the target gate as it is, so
// a Turbo task whose gate is on is neither ungated nor an opt-out.
type TargetGatePosture struct {
	UngatedUnfinishedTasks int       `json:"ungated_unfinished_tasks"`
	ExplicitOptOutTasks    int       `json:"explicit_opt_out_tasks"`
	TurboUnfinishedTasks   int       `json:"turbo_unfinished_tasks"`
	ObservedAt             time.Time `json:"observed_at"`
}

// GetTargetGatePosture reads the current counts in one PostgreSQL statement.
func (d *DB) GetTargetGatePosture(ctx context.Context) (TargetGatePosture, error) {
	var posture TargetGatePosture
	err := d.QueryRowContext(ctx, `
SELECT COUNT(*) FILTER (WHERE target_gate = false),
       COUNT(*) FILTER (WHERE target_gate = false AND target_gate_opt_out),
       COUNT(*) FILTER (WHERE turbo),
       CURRENT_TIMESTAMP
FROM tasks
WHERE deleted_at IS NULL
  AND status NOT IN ('done', 'failed', 'timeout')`).Scan(
		&posture.UngatedUnfinishedTasks,
		&posture.ExplicitOptOutTasks,
		&posture.TurboUnfinishedTasks,
		&posture.ObservedAt,
	)
	if err != nil {
		return TargetGatePosture{}, fmt.Errorf("get target-gate posture: %w", err)
	}
	return posture, nil
}
