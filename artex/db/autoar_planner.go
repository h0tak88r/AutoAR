package db

import "fmt"

// WaitingFollowUps counts the open checks with at least this priority that come from the finding.
func (s *ExplorationStore) WaitingFollowUps(findingID int64, minPriority int) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT count(*) FROM exploration_edges e
JOIN exploration_nodes n ON n.id=e.dst_id AND n.exploration_id=e.exploration_id
WHERE e.exploration_id=$1 AND e.src_id=$2 AND e.rel=$3 AND n.kind='intent' AND n.state='open' AND n.priority>=$4`,
		s.expID, findingID, RelDerivedFrom, minPriority).Scan(&n)
	return n, err
}

// WaitingAndNews counts the checks with at least this priority that a free worker can take,
// and reports whether anything was recorded after the node afterID that can change the plan:
// a finding, a hint, a goal, or a fact of a worker or a person. A fact that something is
// refused, closed or unfinished is none, since nearly every check leaves one; nor is what
// the planner and the engine note down themselves.
func (s *ExplorationStore) WaitingAndNews(minPriority int, afterID int64) (waiting int, news bool, err error) {
	err = s.db.QueryRow(fmt.Sprintf(`SELECT (SELECT count(*)%s AND priority>=$2),
EXISTS(SELECT 1 FROM exploration_nodes WHERE exploration_id=$1 AND id>$3 AND (kind IN ('finding','hint','goal') OR kind='fact'
 AND COALESCE(origin,'') NOT IN ('planner','system','dreamer')
 AND lower(COALESCE(payload->>'outcome','')) NOT IN ('negative','blocked','incomplete')
 AND COALESCE(payload->>'subtype','') NOT IN ('%s','%s','%s','%s')))`, readyIntentsSQL,
		FactSubtypeHypothesis, FactSubtypeGateConstant, FactSubtypeAutoCheckpoint, FactSubtypeDiscoveryCoverage),
		s.expID, minPriority, afterID).Scan(&waiting, &news)
	return waiting, news, err
}

// AnsweredSignal is a check about a recorded signal that came to an answer: its text
// together with what it found, and when it ended.
type AnsweredSignal struct {
	Text  string
	Ended int64 // seconds since 1970
}

// AnsweredSignals lists the newest finished checks of a task whose text names a signal of
// the traffic. One that ran out of time or was blocked has answered nothing.
func (d *DB) AnsweredSignals(taskID int64) ([]AnsweredSignal, error) {
	rows, err := d.Query(`SELECT concat_ws(' ', n.payload->>'summary', string_agg(y.payload->>'summary', ' ' ORDER BY y.id)),
 extract(epoch FROM COALESCE(n.completed_at, max(y.created_at)))::bigint
FROM tasks t
JOIN exploration_nodes n ON n.exploration_id=t.exploration_id AND n.kind='intent' AND n.state='done'
JOIN exploration_edges e ON e.exploration_id=n.exploration_id AND e.src_id=n.id AND e.rel='yields'
JOIN exploration_nodes y ON y.id=e.dst_id AND (y.kind='finding' OR y.kind='fact' AND lower(COALESCE(y.payload->>'outcome','')) NOT IN ('incomplete','blocked'))
WHERE t.id=$1 AND n.payload->>'summary' ~* 'dirty_state_mutation|causal.lead|timing'
GROUP BY n.id ORDER BY n.id DESC LIMIT 500`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AnsweredSignal
	for rows.Next() {
		var a AnsweredSignal
		if err := rows.Scan(&a.Text, &a.Ended); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
