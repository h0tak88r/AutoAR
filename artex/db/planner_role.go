package db

import "context"

// WorkerWorkStarted reports whether workers already ran for this exploration or
// for one of its direct source tasks, whose facts the planner reads as its own
// context. True as soon as an intent was executed (owner is set by the first
// claim and never cleared, so a paused, killed or reopened intent still counts)
// or a fact or finding was recorded by a worker. Nodes the platform, the
// planner, the operator or a callback wrote (task origin, target_fingerprint)
// are not worker work.
func (s *ExplorationStore) WorkerWorkStarted(ctx context.Context) (bool, error) {
	var started bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM exploration_nodes
WHERE exploration_id IN (
    SELECT $1::bigint
    UNION ALL
    SELECT source.exploration_id
    FROM tasks owner
    JOIN task_relations relation ON relation.task_id=owner.id
    JOIN tasks source ON source.id=relation.source_task_id AND source.deleted_at IS NULL
    WHERE owner.exploration_id=$1 AND owner.deleted_at IS NULL)
AND ((kind='intent' AND (state IN ('running','done','exhausted','blocked') OR COALESCE(owner,'')<>''))
  OR (kind IN ('fact','finding') AND COALESCE(origin,'') NOT IN ('','system','planner','human','orchestrator','dnslog'))))`,
		s.expID).Scan(&started)
	return started, err
}
