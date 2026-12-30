package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
)

// AddFindingAssets links assets to a finding of the hunt and returns those it did not have.
// A goal is only proven by a finding whose traffic went to one of its assets.
func (s *ExplorationStore) AddFindingAssets(ctx context.Context, taskID, findingID int64, ids []int64) (added []int64, err error) {
	if len(ids) == 0 {
		return nil, nil
	}
	err = s.db.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		added = nil
		if err := LockFindingEvidenceTx(tx, findingID, nil); err != nil {
			return err
		}
		var node int64
		var raw []byte
		err := tx.QueryRowContext(ctx, `SELECT f.node_id, COALESCE(f.asset_ids,'[]'::jsonb) FROM findings f
JOIN exploration_nodes n ON n.id=f.node_id AND n.exploration_id=$3 WHERE f.id=$1 AND f.task_id=$2`, findingID, taskID, s.expID).Scan(&node, &raw)
		if errors.Is(err, sql.ErrNoRows) {
			return errors.New("the finding belongs to another hunt")
		} else if err != nil {
			return err
		}
		var all []int64
		if err := json.Unmarshal(raw, &all); err != nil {
			return err
		}
		for _, id := range ids {
			if id > 0 && !slices.Contains(all, id) {
				all, added = append(all, id), append(added, id)
			}
		}
		if len(added) == 0 {
			return nil
		}
		if err := checkAnchorAssetsContext(ctx, tx, added); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO exploration_anchors(node_id,asset_id) SELECT $1, unnest($2::bigint[]) ON CONFLICT DO NOTHING`, node, added); err != nil {
			return err
		}
		raw, _ = json.Marshal(all)
		_, err = tx.ExecContext(ctx, `UPDATE findings SET asset_ids=$2 WHERE id=$1`, findingID, string(raw))
		return err
	})
	if err != nil {
		return nil, err
	}
	return added, nil
}
