package db

import "context"

// NodeTies is what ties a fact or a finding to a host when its own text names none.
type NodeTies struct {
	Assets string // domain, URL and address of its assets
	Checks string // what the checks were about that recorded it
}

// Ties returns them for all facts and findings of this exploration.
func (s *ExplorationStore) Ties(ctx context.Context) (map[int64]NodeTies, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT n.id,
  COALESCE((SELECT string_agg(concat_ws(' ', t.domain, t.url, t.ip), ' ') FROM exploration_anchors a JOIN assets t ON t.id=a.asset_id WHERE a.node_id=n.id), ''),
  COALESCE((SELECT string_agg(i.payload->>'summary', ' ') FROM exploration_edges e JOIN exploration_nodes i ON i.id=e.src_id AND i.kind='intent'
    WHERE e.exploration_id=n.exploration_id AND e.dst_id=n.id AND e.rel='yields'), '')
FROM exploration_nodes n WHERE n.exploration_id=$1 AND n.kind IN ('fact','finding')`, s.expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]NodeTies{}
	for rows.Next() {
		var id int64
		var t NodeTies
		if err := rows.Scan(&id, &t.Assets, &t.Checks); err != nil {
			return nil, err
		}
		out[id] = t
	}
	return out, rows.Err()
}
