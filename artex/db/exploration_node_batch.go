package db

// NodesByIDsWithSources is GetNodeWithSources for several nodes: it reads this
// exploration once and each direct source at most once, whatever the number of
// ids. Unknown ids, ids of unrelated tasks and unfinished source intents are
// absent from the result.
func (s *ExplorationStore) NodesByIDsWithSources(ids []int64) (map[int64]*Node, error) {
	nodes, err := s.NodesByIDs(ids)
	if err != nil {
		return nil, err
	}
	out := make(map[int64]*Node, len(ids))
	for _, n := range nodes {
		out[n.ID] = n
	}
	var missing []int64
	for _, id := range ids {
		if out[id] == nil {
			missing = append(missing, id)
		}
	}
	if len(missing) == 0 {
		return out, nil
	}
	sources, err := s.DirectSourceStores()
	if err != nil {
		return nil, err
	}
	for _, source := range sources {
		nodes, err := source.Store.NodesByIDs(missing)
		if err != nil {
			return nil, err
		}
		for _, n := range nodes {
			if n.Kind == KindIntent && !inheritedIntentTerminal(n.State) {
				continue
			}
			out[n.ID] = markInheritedNode(n, source.Task.TaskID)
		}
	}
	return out, nil
}
