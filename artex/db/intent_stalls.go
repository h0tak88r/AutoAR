package db

import (
	"context"
	"encoding/json"
)

// endedIntents lists the finished intents (done, exhausted, blocked) that say something
// about the approach, with what they gained; StalledIntents has the rules. Parameters:
// exploration, intent about to run, IntentBlockedLLMQuota, FactSubtypeAutoCheckpoint.
// The nodes are joined by id only: with the exploration as a second condition PostgreSQL
// reads every node of the task for each intent while its statistics do not know the task.
const endedIntents = `WITH ended AS (
  SELECT id, completed_at AS ended_at, state='exhausted' AND COALESCE((
    SELECT n.payload->>'subtype'=$4 AND n.payload->>'checkpoint' LIKE 'Stopped: ` + StopTaskEnding + `%'
    FROM exploration_edges e
    JOIN exploration_nodes n ON n.id=e.dst_id
    WHERE e.exploration_id=$1 AND e.src_id=i.id AND e.rel='yields' AND n.kind='fact' AND n.state='confirmed'
      AND n.payload->>'checkpoint'<>''
    ORDER BY n.id DESC LIMIT 1
  ), false) AS cut FROM exploration_nodes i
  WHERE exploration_id=$1 AND kind='intent'
    AND state IN ('done','exhausted','blocked') AND COALESCE(blocked_reason,'')<>$3
  UNION ALL
  SELECT $2::bigint, max(n.created_at), false FROM exploration_edges e
  JOIN exploration_nodes n ON n.id=e.dst_id
  WHERE e.exploration_id=$1 AND e.src_id=$2 AND e.rel='yields' AND n.kind='fact' AND n.state='confirmed'
    AND n.payload->>'subtype'=$4
    AND n.payload->>'checkpoint' NOT LIKE 'Stopped: ` + StopByPlanner + `%'
    AND n.payload->>'checkpoint' NOT LIKE 'Stopped: ` + StopNoModel + `%'
    AND n.payload->>'checkpoint' NOT LIKE 'Stopped: ` + StopTaskEnding + `%'
  HAVING count(*)>0
), scored AS (
  SELECT id, ended_at, cut, EXISTS (
    SELECT 1 FROM exploration_edges e
    JOIN exploration_nodes n ON n.id=e.dst_id
    WHERE e.exploration_id=$1 AND e.src_id=ended.id AND e.rel='yields' AND ` + intentGain + `
  ) AS gain FROM ended
)
`

// StalledIntents counts the finished intents (done, exhausted, blocked) since the last
// one that made progress (intentGain), newest first. An intent that was stopped by the
// planner or the operator, blocked because no model had quota left, or cut off because
// the task was ending says nothing about the approach and does not count.
//
// current is the intent about to run, which is not finished. When it was reopened, its
// earlier end is gone from its row, so the automatic checkpoint that end left stands for
// it.
func (s *ExplorationStore) StalledIntents(ctx context.Context, current int64) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, endedIntents+`SELECT count(*) FROM (
  SELECT cut, bool_or(gain) OVER (ORDER BY ended_at DESC NULLS LAST, id DESC) AS gained FROM scored
) s WHERE NOT gained AND NOT cut`,
		s.expID, current, IntentBlockedLLMQuota, FactSubtypeAutoCheckpoint).Scan(&n)
	return n, err
}

// EndedIntent is one finished intent as StalledIntents sees it.
type EndedIntent struct {
	Payload json.RawMessage
	Anchors []int64
	Gained  bool // it made progress (intentGain)
}

// EndedIntents returns the last 100 finished intents that count for StalledIntents,
// newest first, for a caller that counts only some of them.
func (s *ExplorationStore) EndedIntents(ctx context.Context, current int64) ([]EndedIntent, error) {
	rows, err := s.db.QueryContext(ctx, endedIntents+`SELECT n.payload, s.gain,
COALESCE((SELECT json_agg(ea.asset_id ORDER BY ea.asset_id) FROM exploration_anchors ea WHERE ea.node_id=s.id), '[]'::json)::text
FROM scored s JOIN exploration_nodes n ON n.id=s.id
WHERE s.gain OR NOT s.cut ORDER BY s.ended_at DESC NULLS LAST, s.id DESC LIMIT 100`,
		s.expID, current, IntentBlockedLLMQuota, FactSubtypeAutoCheckpoint)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EndedIntent
	for rows.Next() {
		var in EndedIntent
		var anchorsJSON string
		if err := rows.Scan(&in.Payload, &in.Gained, &anchorsJSON); err != nil {
			return nil, err
		}
		if anchorsJSON != "" && anchorsJSON != "[]" {
			if err := json.Unmarshal([]byte(anchorsJSON), &in.Anchors); err != nil {
				return nil, err
			}
		}
		out = append(out, in)
	}
	return out, rows.Err()
}
