package db

import "database/sql"

// DeadEnd is an intent that ended without a verified result, and what stopped it.
type DeadEnd struct {
	IntentID int64
	Summary  string
	State    string // exhausted | blocked
	Blocker  string // empty when only the state is known
	Unproven bool   // the blocker is a claim of the worker that cites no recorded exchange
}

// deadEndScan bounds the intents looked at. It is larger than what a prompt shows,
// so that dropping some does not hide older ones.
const deadEndScan = 50

// intentGain is the condition on a node n that an intent yielded for it to count as
// progress: a verified fact, a verified capability that is held, or a finding that
// still stands.
const intentGain = `n.state='confirmed' AND (
        (n.kind='fact' AND (n.payload->>'outcome'='verified'
          OR (n.payload->>'subtype'='` + FactSubtypeCapability + `' AND n.payload->>'verified'='true'
            AND COALESCE(n.payload->>'status','') IN ('','held'))))
        OR (n.kind='finding' AND COALESCE(n.payload->>'status','') NOT IN ('false_positive','duplicate','ignored')))`

// DeadEnds returns the newest intents that ended exhausted or blocked without progress.
// The blocker is what disproved a claim of the worker, else a negative or blocked fact,
// else why the platform stopped the run. Runs that say nothing about their approach are
// left out: an exhausted one that left neither of these nor a checkpoint (it tried
// nothing) or that was cut off because the task was ending, and a blocked one without a
// claim or fact (its model or quota failed).
func (s *ExplorationStore) DeadEnds(limit int) ([]DeadEnd, error) {
	return queryList(s.db, func(rows *sql.Rows) (DeadEnd, error) {
		var d DeadEnd
		err := rows.Scan(&d.IntentID, &d.Summary, &d.State, &d.Blocker, &d.Unproven)
		return d, err
	}, deadEndsSQL, s.expID, limit, deadEndScan, FactSubtypeAutoCheckpoint)
}

// deadEndsSQL is the query of DeadEnds. Parameters: exploration, limit, deadEndScan,
// FactSubtypeAutoCheckpoint.
//
// PostgreSQL expects one row of a task that its statistics do not know yet. Any index on
// the exploration then looks as good as the right one, and each lookup reads the whole
// task. Three things prevent this without changing the rows:
//   - OFFSET 0: PostgreSQL moves no condition into or out of such a sub-select. A node is
//     found by its id alone, and the edges are looked up intent by intent. The exploration
//     of a node is compared outside: inside, its index could be used again.
//   - ORDER BY in NOT EXISTS: a scan of all edges would need a sort, the primary key does
//     not. The scan looks cheap while the statistics date from when the task was small.
//   - The activity is compared with the exploration of the intent and not with $1:
//     PostgreSQL then counts on a task of average size and takes the index with the intent.
const deadEndsSQL = `SELECT i.id, COALESCE(i.payload->>'summary',''), i.state,
  COALESCE(claim.text, fact.text, stop.text, ''), COALESCE(claim.unproven, false)
FROM (
  SELECT id, exploration_id, payload, state, completed_at FROM exploration_nodes i
  WHERE i.exploration_id=$1 AND i.kind='intent' AND i.state IN ('exhausted','blocked')
    AND NOT EXISTS (
      SELECT 1 FROM exploration_edges e
      JOIN LATERAL (SELECT * FROM exploration_nodes WHERE id=e.dst_id OFFSET 0) n ON n.exploration_id=e.exploration_id
      WHERE e.exploration_id=$1 AND e.src_id=i.id AND e.rel='yields' AND ` + intentGain + `
      ORDER BY e.dst_id OFFSET 0)
    AND NOT ` + personHelped + `
  ORDER BY i.completed_at DESC NULLS LAST, i.id DESC LIMIT $3
) i
LEFT JOIN LATERAL (
  SELECT COALESCE(NULLIF(c.claim->>'evidence',''), 'disproved: ' || (c.claim->>'claim')) AS text,
    c.claim->'exchange_ids' IS NULL AS unproven
  FROM activity a CROSS JOIN LATERAL (SELECT a.metadata #> '{debrief,falsified_claims,0}' AS claim) c
  WHERE a.exploration_id=i.exploration_id AND a.node_id=i.id AND a.kind='result' AND c.claim->>'claim' <> ''
  ORDER BY a.id DESC LIMIT 1
) claim ON true
LEFT JOIN LATERAL (
  SELECT n.payload->>'summary' AS text FROM exploration_edges e
  JOIN LATERAL (SELECT * FROM exploration_nodes WHERE id=e.dst_id OFFSET 0) n ON n.exploration_id=e.exploration_id
  WHERE e.exploration_id=$1 AND e.src_id=i.id AND e.rel='yields' AND n.kind='fact' AND n.state='confirmed'
    AND n.payload->>'outcome' IN ('negative','blocked') AND n.payload->>'summary' <> ''
  ORDER BY n.id DESC LIMIT 1
) fact ON true
LEFT JOIN LATERAL (
  SELECT CASE WHEN n.payload->>'subtype'=$4 THEN split_part(n.payload->>'checkpoint', E'\n', 1) ELSE '' END AS text
  FROM exploration_edges e
  JOIN LATERAL (SELECT * FROM exploration_nodes WHERE id=e.dst_id OFFSET 0) n ON n.exploration_id=e.exploration_id
  WHERE e.exploration_id=$1 AND e.src_id=i.id AND e.rel='yields' AND n.kind='fact' AND n.state='confirmed'
    AND n.payload->>'checkpoint' <> ''
  ORDER BY n.id DESC LIMIT 1
) stop ON true
WHERE claim.text IS NOT NULL OR fact.text IS NOT NULL
  OR (i.state='exhausted' AND stop.text NOT LIKE 'Stopped: ` + StopTaskEnding + `%')
ORDER BY i.completed_at DESC NULLS LAST, i.id DESC LIMIT $2`
