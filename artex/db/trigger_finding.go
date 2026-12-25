package db

// LatestFindingWithSummary returns the node of the newest finding of this
// exploration that carries exactly this summary, 0 when there is none. A finding
// wake-up names its finding by summary only.
func (s *ExplorationStore) LatestFindingWithSummary(summary string) (int64, error) {
	var id int64
	err := s.db.QueryRow(`SELECT COALESCE(MAX(id),0) FROM exploration_nodes
WHERE exploration_id=$1 AND kind=$2 AND payload->>'summary'=$3`, s.expID, KindFinding, summary).Scan(&id)
	return id, err
}
