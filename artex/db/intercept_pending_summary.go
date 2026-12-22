package db

import "context"

// InterceptPendingSummary is the small snapshot needed by task and session badges.
// It deliberately excludes request bodies, audit context and settled history.
type InterceptPendingSummary struct {
	Total  int64                   `json:"total"`
	Agents []InterceptPendingAgent `json:"agents"`
}

type InterceptPendingAgent struct {
	AgentName string `json:"agent_name"`
	Count     int64  `json:"count"`
}

func (d *DB) TaskInterceptPendingSummary(ctx context.Context, taskID string) (InterceptPendingSummary, error) {
	result := InterceptPendingSummary{Agents: []InterceptPendingAgent{}}
	rows, err := d.QueryContext(ctx, `
SELECT agent_name, COUNT(*)
FROM intercept_pending
WHERE task_id=$1 AND status='pending'
GROUP BY agent_name
ORDER BY agent_name`, taskID)
	if err != nil {
		return result, err
	}
	defer rows.Close()
	for rows.Next() {
		var agent InterceptPendingAgent
		if err := rows.Scan(&agent.AgentName, &agent.Count); err != nil {
			return result, err
		}
		result.Total += agent.Count
		result.Agents = append(result.Agents, agent)
	}
	return result, rows.Err()
}
