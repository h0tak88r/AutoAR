package db

import (
	"context"
	"fmt"
	"strings"
)

// WorkSupply is how much work a hunt has for its workers, and how much of what a
// planning round looks at has come in so far. The counts only grow, so two of
// them tell what is new since a round.
type WorkSupply struct {
	Ready    int // directions a worker can start now
	Running  int
	Ended    int // directions that ran, however they ended; not those the planner stopped
	Paused   int // directions that stopped for a person; this one can fall again
	Hints    int
	Findings int
	Planned  int // directions the planner added
}

func (s *ExplorationStore) WorkSupply(ctx context.Context) (WorkSupply, error) {
	var out WorkSupply
	err := s.db.QueryRowContext(ctx, `SELECT
  count(*) FILTER (WHERE kind='intent' AND state='open' AND `+intentReadySQL+`),
  count(*) FILTER (WHERE kind='intent' AND state='running'),
  count(*) FILTER (WHERE kind='intent' AND state IN ('done','exhausted','blocked')),
  count(*) FILTER (WHERE kind='intent' AND state='paused'),
  count(*) FILTER (WHERE kind='hint' AND COALESCE(origin,'')<>'planner'),
  count(*) FILTER (WHERE kind='finding' AND COALESCE(origin,'')<>'planner'),
  count(*) FILTER (WHERE kind='intent' AND origin='planner')
FROM exploration_nodes WHERE exploration_id=$1 AND kind IN ('intent','hint','finding')`, s.expID).
		Scan(&out.Ready, &out.Running, &out.Ended, &out.Paused, &out.Hints, &out.Findings, &out.Planned)
	return out, err
}

// openLeadsMax bounds the list: enough to act on, short enough for one message.
const openLeadsMax = 12

// OpenLeads lists what could still be tested and nobody has planned: hints,
// follow-ups and directions cut short that came after the planner last added a
// direction, and hosts of the scope that no direction names.
func (s *ExplorationStore) OpenLeads(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `
WITH task AS (SELECT id FROM tasks WHERE exploration_id=$1),
planned AS (SELECT COALESCE(max(id),0) AS id, COALESCE(max(created_at),'-infinity') AS at
  FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND origin='planner')
SELECT kind,ref,text,count(*) OVER () FROM (
  SELECT 1 AS ord,'hint' AS kind,n.id AS ref,COALESCE(n.payload->>'text',n.payload->>'summary','') AS text
    FROM exploration_nodes n, planned WHERE n.exploration_id=$1 AND n.kind='hint' AND n.state='active' AND COALESCE(n.origin,'')<>'planner' AND n.id>planned.id
  UNION ALL
  SELECT 2,'cut short',n.id,COALESCE(n.payload->>'summary','')
    FROM exploration_nodes n, planned WHERE n.exploration_id=$1 AND n.kind='intent' AND n.state IN ('exhausted','blocked') AND n.completed_at>planned.at
  UNION ALL
  SELECT 3,'follow-up',0,c.risk_area||' on '||c.surface||': '||c.reason
    FROM coverage_ledger c, planned WHERE c.task_id IN (SELECT id FROM task) AND c.outcome='needs_follow_up' AND c.updated_at>planned.at
  UNION ALL
  SELECT DISTINCT 4,'untouched host',0,lower(sc.domain)
    FROM task_scope sc WHERE sc.task_id IN (SELECT id FROM task) AND sc.kind='subdomain' AND COALESCE(sc.domain,'')<>''
     AND NOT EXISTS (SELECT 1 FROM exploration_nodes n WHERE n.exploration_id=$1 AND n.kind='intent' AND strpos(lower(n.payload::text),lower(sc.domain))>0)
) l ORDER BY ord,ref,text LIMIT $2`, s.expID, openLeadsMax)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	total := 0
	for rows.Next() {
		var kind, text string
		var ref int64
		if err := rows.Scan(&kind, &ref, &text, &total); err != nil {
			return nil, err
		}
		if ref > 0 {
			kind = fmt.Sprintf("%s #%d", kind, ref)
		}
		text = strings.Join(strings.Fields(text), " ")
		if r := []rune(text); len(r) > 200 {
			text = string(r[:200]) + "…"
		}
		out = append(out, kind+": "+text)
	}
	if more := total - len(out); more > 0 {
		out = append(out, fmt.Sprintf("and %d more", more))
	}
	return out, rows.Err()
}

// StaleWaiting lists the waiting directions that are older than the newest result:
// what they were planned for may have been tested or changed since.
func (s *ExplorationStore) StaleWaiting(ctx context.Context) ([]int64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent' AND state='open' AND created_at<
 (SELECT max(completed_at) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND state IN ('done','exhausted','blocked'))
ORDER BY priority DESC,id LIMIT 30`, s.expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}
