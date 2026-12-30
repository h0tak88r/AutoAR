package db

// RecordedFactsBefore returns the newest facts older than before that the server
// tied to recorded work or to a message of the operator, newest first. Facts that
// only relay what the target answered, inferred ones and ledger entries (any
// subtype but a project invariant or a functional gadget) are left out.
func (s *ExplorationStore) RecordedFactsBefore(before int64, limit int) ([]*Node, error) {
	rows, err := s.db.Query(`SELECT `+nodeCols+` FROM exploration_nodes
WHERE exploration_id=$1 AND kind='fact' AND id < $2
  AND payload->>'provenance' IN ('recorded_activity','operator_input')
  AND lower(btrim(COALESCE(payload->>'source',''))) <> 'target_response'
  AND lower(btrim(COALESCE(payload->>'confidence',''))) <> 'inferred'
  AND COALESCE(payload->>'subtype','') IN ('',$3,$5)
ORDER BY id DESC LIMIT $4`, s.expID, before, FactSubtypeProjectInvariant, limit, FactSubtypeFunctionalGadget)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanNodes(rows)
}
