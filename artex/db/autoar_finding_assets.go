package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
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

const (
	alsoOn           = "\n\nAlso on: "
	routeReportRunes = 2000  // what one route adds to the evidence
	routesTotalRunes = 40000 // from here on a route is only listed
)

// AddFindingRoute notes that a finding of the hunt has its flaw on one more route: the summary
// lists it, and the report that proved it goes to the end of the evidence. A route that the
// finding has already is not added.
func (s *ExplorationStore) AddFindingRoute(ctx context.Context, taskID, findingID int64, route, report string) (added bool, err error) {
	route = truncateRunes(strings.ReplaceAll(strings.Join(strings.Fields(utf8Clean(route)), " "), ";", ","), 200)
	err = s.db.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		added = false
		if err := LockFindingEvidenceTx(tx, findingID, nil); err != nil {
			return err
		}
		var node int64
		var name, summary, evidence string
		err := tx.QueryRowContext(ctx, `SELECT f.node_id, f.name, f.summary, f.evidence FROM findings f
JOIN exploration_nodes n ON n.id=f.node_id AND n.exploration_id=$3 WHERE f.id=$1 AND f.task_id=$2`, findingID, taskID, s.expID).Scan(&node, &name, &summary, &evidence)
		if errors.Is(err, sql.ErrNoRows) {
			return errors.New("the finding belongs to another hunt")
		} else if err != nil {
			return err
		}
		_, listed, some := strings.Cut(summary, alsoOn)
		if route == "" || strings.Contains(name+" ", route+" ") || slices.Contains(strings.Split(listed, "; "), route) {
			return nil
		}
		if some {
			summary += "; " + route
		} else {
			summary = strings.TrimSpace(summary) + alsoOn + route
		}
		if utf8.RuneCountInString(evidence) < routesTotalRunes {
			evidence = strings.TrimSpace(evidence + "\n\n### Also on " + route + " (" + time.Now().UTC().Format(time.DateOnly) + ")\n\n" + truncateRunes(utf8Clean(report), routeReportRunes))
		}
		if _, err := tx.ExecContext(ctx, `UPDATE findings SET summary=$2, evidence=$3 WHERE id=$1`, findingID, summary, evidence); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE exploration_nodes SET payload=jsonb_set(CASE WHEN jsonb_typeof(payload->'evidence')='object'
	THEN jsonb_set(payload,'{evidence,poc}',to_jsonb($3::text)) ELSE payload END,'{summary}',to_jsonb($2::text)) WHERE id=$1`, node, summary, evidence); err != nil {
			return err
		}
		added = true
		return bumpEvidenceVersionTx(tx, findingID) // AutoAR copies a finding again when this moves
	})
	return added && err == nil, err
}
