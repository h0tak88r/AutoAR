package db

import (
	"context"
	"database/sql"
	"errors"
)

// EndReason is what was recorded last about the end of a task: the note of a limit
// that ended it (metadata "hunt_end") or, when it failed, the planner's last error.
func (s *ExplorationStore) EndReason(ctx context.Context, failed bool) (string, error) {
	var text string
	err := s.db.QueryRowContext(ctx, `SELECT summary FROM activity WHERE exploration_id=$1
  AND (worker='system' AND metadata @> '{"hunt_end":true}' OR $2 AND worker='planner' AND is_error)
ORDER BY id DESC LIMIT 1`, s.expID, failed).Scan(&text)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return text, err
}
