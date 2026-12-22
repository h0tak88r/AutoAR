package db

import (
	"context"
	"database/sql"
	"errors"
)

// EndReason is what was recorded last about the end of a task: the note of a limit
// that ended it (metadata "hunt_end") or, when it failed, the planner's last
// error. A check added later means that the hunt went on after it.
func (s *ExplorationStore) EndReason(ctx context.Context, failed bool) (string, error) {
	var text string
	err := s.db.QueryRowContext(ctx, `SELECT summary FROM activity a WHERE exploration_id=$1
  AND (worker='system' AND metadata @> '{"hunt_end":true}' OR $2 AND worker='planner' AND is_error)
  AND NOT EXISTS (SELECT 1 FROM exploration_nodes n WHERE n.exploration_id=$1 AND n.kind='intent' AND n.created_at>a.created_at)
ORDER BY id DESC LIMIT 1`, s.expID, failed).Scan(&text)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return text, err
}
