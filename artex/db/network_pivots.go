package db

import (
	"context"
	"encoding/json"
	"fmt"
)

// PivotChange is one change of the registered tunnels of a task (FactSubtypeNetworkPivot).
type PivotChange struct {
	New    map[string]any // the payload of a new tunnel, or nil
	Origin string         // who registers it
	Intent int64          // the intent that yields it, or 0
	End    []int64        // the tunnels that are gone
	Keep   []int64        // the tunnels that stay
	Routed bool           // whether the egress proxy sends connections into those in Keep
}

// ChangePivots stores all of c or nothing of it, and returns the id of the new tunnel. A tunnel
// in Keep that has the state already is not touched, so its content_version stays.
func (s *ExplorationStore) ChangePivots(ctx context.Context, c PivotChange) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var id int64
	if c.New != nil {
		raw, err := json.Marshal(c.New)
		if err != nil {
			return 0, err
		}
		if err := tx.QueryRowContext(ctx, `INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
VALUES ($1, 'fact', $2, 5, 'confirmed', $3) RETURNING id`, s.expID, string(raw), c.Origin).Scan(&id); err != nil {
			return 0, err
		}
		if c.Intent > 0 {
			res, err := tx.ExecContext(ctx, `INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id)
SELECT exploration_id, id, $1, $2 FROM exploration_nodes WHERE id=$3 AND exploration_id=$4`, RelYields, id, c.Intent, s.expID)
			if err != nil {
				return 0, err
			}
			if n, err := res.RowsAffected(); err != nil {
				return 0, err
			} else if n != 1 {
				return 0, fmt.Errorf("intent %d is not in exploration %d", c.Intent, s.expID)
			}
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE exploration_nodes SET state='dismissed', blocked_reason=NULL, content_version=content_version+1
WHERE exploration_id=$1 AND id=ANY($2::bigint[])`, s.expID, c.End); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE exploration_nodes SET payload=jsonb_set(payload, '{tunnel,routed}', to_jsonb($3::boolean)), content_version=content_version+1
WHERE exploration_id=$1 AND id=ANY($2::bigint[]) AND payload#>'{tunnel,routed}' IS DISTINCT FROM to_jsonb($3::boolean)`, s.expID, c.Keep, c.Routed); err != nil {
		return 0, err
	}
	return id, tx.Commit()
}
