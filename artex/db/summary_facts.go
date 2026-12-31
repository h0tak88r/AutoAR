package db

// FactsBySummaryBefore returns the newest facts older than before whose summary matches the
// regular expression pattern, newest first.
func (s *ExplorationStore) FactsBySummaryBefore(pattern string, before int64, limit int) ([]*Node, error) {
	rows, err := s.db.Query(`SELECT `+nodeCols+` FROM exploration_nodes
WHERE exploration_id=$1 AND kind='fact' AND id < $2 AND payload->>'summary' ~ $3
ORDER BY id DESC LIMIT $4`, s.expID, before, pattern, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanNodes(rows)
}
