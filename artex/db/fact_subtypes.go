package db

import "context"

// FactsBySubtype returns every fact of this exploration with the given subtype,
// newest first. The ledgers kept as facts (capabilities, hypotheses, gate
// constants, discovery coverage) are decisions that hold for the whole task:
// read among the newest N facts of any kind, they are forgotten as soon as N
// ordinary facts follow them.
func (s *ExplorationStore) FactsBySubtype(subtype string) ([]*Node, error) {
	return s.FactsBySubtypeContext(context.Background(), subtype)
}

// FactsBySubtypeContext is FactsBySubtype for a caller that does not wait longer than ctx.
func (s *ExplorationStore) FactsBySubtypeContext(ctx context.Context, subtype string) ([]*Node, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+nodeCols+` FROM exploration_nodes
WHERE exploration_id=$1 AND kind='fact' AND payload->>'subtype'=$2 ORDER BY id DESC`, s.expID, subtype)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanNodes(rows)
}
