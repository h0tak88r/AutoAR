package db

// RejectedFindings returns the finding nodes of this task and its direct source
// tasks that triage marked as false positives. Duplicates and ignored findings
// are not among them: what they describe is real.
func (s *ExplorationStore) RejectedFindings() (map[int64]bool, error) {
	rows, err := s.db.Query(`
WITH scope AS (
	SELECT $1::bigint AS exploration_id
	UNION
	SELECT source.exploration_id
	FROM tasks owner
	JOIN task_relations relation ON relation.task_id=owner.id
	JOIN tasks source ON source.id=relation.source_task_id AND source.deleted_at IS NULL
	WHERE owner.exploration_id=$1 AND owner.deleted_at IS NULL
)
SELECT n.id FROM exploration_nodes n
JOIN scope sc ON sc.exploration_id=n.exploration_id
WHERE n.kind=$2 AND n.payload->>'status'=$3`, s.expID, KindFinding, FindingFalsePositive)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]bool{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}
