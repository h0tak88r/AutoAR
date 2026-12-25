package db

import "fmt"

// WorkerLoad counts the intents that workers run now and those that a free worker
// can claim.
func (s *ExplorationStore) WorkerLoad() (running, ready int, err error) {
	err = s.db.QueryRow(`SELECT count(*) FILTER (WHERE state='running'),
 count(*) FILTER (WHERE state='open' AND `+intentReadySQL+`)
FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND state IN ('running','open')`,
		s.expID).Scan(&running, &ready)
	return running, ready, err
}

// LastNodeID returns the newest node id of the exploration, 0 when it has none.
func (s *ExplorationStore) LastNodeID() (int64, error) {
	var id int64
	err := s.db.QueryRow(`SELECT COALESCE(max(id),0) FROM exploration_nodes WHERE exploration_id=$1`, s.expID).Scan(&id)
	return id, err
}

// YieldedSince reports whether one of the intents recorded a finding, or a fact
// other than the platform's own checkpoint, after the node afterID.
func (s *ExplorationStore) YieldedSince(intentIDs []int64, afterID int64) (bool, error) {
	if len(intentIDs) == 0 {
		return false, nil
	}
	marks, args := inListArgs(s.expID, intentIDs)
	args = append(args, afterID, FactSubtypeAutoCheckpoint)
	var exists bool
	err := s.db.QueryRow(fmt.Sprintf(`SELECT EXISTS(SELECT 1 FROM exploration_edges e
JOIN exploration_nodes n ON n.id=e.dst_id AND n.exploration_id=e.exploration_id
WHERE e.exploration_id=$1 AND e.src_id IN (%s) AND e.rel='yields' AND n.id>$%d
AND (n.kind='finding' OR (n.kind='fact' AND COALESCE(n.payload->>'subtype','')<>$%d)))`,
		marks, len(args)-1, len(args)), args...).Scan(&exists)
	return exists, err
}
