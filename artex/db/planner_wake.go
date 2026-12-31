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

// NewResultSince reports whether the task got a confirmed fact or finding, a goal or a hint
// after the node afterID. What the planner wrote itself and the platform's own checkpoints
// are no news to it.
func (s *ExplorationStore) NewResultSince(afterID int64) (bool, error) {
	var exists bool
	err := s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM exploration_nodes
WHERE exploration_id=$1 AND id>$2 AND COALESCE(origin,'')<>'planner'
AND (kind IN ('goal','hint') OR (kind IN ('fact','finding') AND state='confirmed' AND COALESCE(payload->>'subtype','')<>$3)))`,
		s.expID, afterID, FactSubtypeAutoCheckpoint).Scan(&exists)
	return exists, err
}

// PlanMark captures what a run or operator can change on a task without a new node:
// assets that an agent recorded, proof bindings on findings, and a digest of each
// finding's id and evidence_version so replacing one proof binding with another
// changes the mark even when the binding count stays the same.
type PlanMark struct {
	Assets   int
	Proofs   int
	Evidence string
}

// PlanMark returns the counts and evidence digest of now.
func (s *ExplorationStore) PlanMark() (PlanMark, error) {
	var m PlanMark
	err := s.db.QueryRow(`SELECT
 (SELECT count(*) FROM task_asset_links l JOIN tasks t ON t.id=l.task_id WHERE t.exploration_id=$1 AND l.source='agent'),
 (SELECT count(*) FROM finding_traffic_bindings b JOIN findings f ON f.id=b.finding_id JOIN tasks t ON t.id=f.task_id
  WHERE t.exploration_id=$1 AND b.role IN ('proof','verification')),
 COALESCE((SELECT encode(sha256(convert_to(string_agg(f.id::text||':'||f.evidence_version::text,',' ORDER BY f.id),'UTF8')),'hex')
  FROM findings f JOIN tasks t ON t.id=f.task_id
  WHERE t.exploration_id=$1 AND f.evidence_version>0), '')`, s.expID).Scan(&m.Assets, &m.Proofs, &m.Evidence)
	return m, err
}
