package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"
)

const intentTurnsRead = 200 // intents read, the newest runs first

// IntentTurns is an intent that a worker took, with the timestamp of its latest standing
// gain (zero when it gained nothing) and the timestamps of its model turns after that gain.
type IntentTurns struct {
	Intent   *Node
	GainedAt time.Time
	UsageAt  []time.Time
}

// RecentIntentTurns returns the turns of the intents under way (including reopened open
// intents with prior usage), then of the ended ones, newest end first. Each model turn of
// a run leaves one usage row in its activity. What counts as a gain matches ranking and
// excludes findings rejected by verification. The lookups have the form of deadEndsSQL,
// for the same reasons.
func (s *ExplorationStore) RecentIntentTurns(ctx context.Context) ([]IntentTurns, error) {
	return queryListContext(ctx, s.db, func(rows *sql.Rows) (IntentTurns, error) {
		var it IntentTurns
		var gainAt sql.NullTime
		var usageJSON string
		n, err := scanNode(scanAlso{rows, []any{&gainAt, &usageJSON}})
		if err != nil {
			return IntentTurns{}, err
		}
		it.Intent = n
		if gainAt.Valid {
			it.GainedAt = gainAt.Time
		}
		if usageJSON != "" && usageJSON != "[]" {
			if err := json.Unmarshal([]byte(usageJSON), &it.UsageAt); err != nil {
				return IntentTurns{}, err
			}
		}
		return it, nil
	}, `WITH task_findings AS MATERIALIZED (
  SELECT node_id, verification_status FROM findings
  WHERE task_id=(SELECT id FROM tasks WHERE exploration_id=$1) AND node_id IS NOT NULL
)
SELECT `+nodeCols+`, gain.at, usage.times
FROM (
  SELECT * FROM exploration_nodes i
  WHERE i.exploration_id=$1 AND i.kind='intent' AND (
    i.state IN ('running','paused','done','exhausted','blocked','stopped')
    OR (i.state='open' AND EXISTS (
      SELECT 1 FROM activity a
      WHERE a.exploration_id=i.exploration_id AND a.node_id=i.id AND a.kind='usage'
      ORDER BY a.id OFFSET 0
    ))
  )
  ORDER BY i.completed_at DESC NULLS FIRST, i.id DESC LIMIT $2
) i
CROSS JOIN LATERAL (
  SELECT max(n.created_at) AS at FROM exploration_edges e
  JOIN LATERAL (SELECT * FROM exploration_nodes WHERE id=e.dst_id OFFSET 0) n ON n.exploration_id=e.exploration_id
  LEFT JOIN task_findings f ON n.kind='finding' AND f.node_id=n.id
  WHERE e.exploration_id=$1 AND e.src_id=i.id AND e.rel='yields'
    AND ((n.kind<>'finding' AND `+intentGain+`) OR (`+standingFinding+`))
) gain
CROSS JOIN LATERAL (
  SELECT COALESCE(json_agg(a.created_at ORDER BY a.id), '[]'::json)::text AS times FROM activity a
  WHERE a.exploration_id=i.exploration_id AND a.node_id=i.id AND a.kind='usage'
    AND (gain.at IS NULL OR a.created_at>gain.at)
) usage
ORDER BY i.completed_at DESC NULLS FIRST, i.id DESC`, s.expID, intentTurnsRead)
}

// scanAlso reads further columns after the ones its reader asks for.
type scanAlso struct {
	rows *sql.Rows
	more []any
}

func (s scanAlso) Scan(dest ...any) error { return s.rows.Scan(append(dest, s.more...)...) }
