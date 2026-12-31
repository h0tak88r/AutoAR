package db

import (
	"context"
	"database/sql"
	"strconv"
)

// EndedCallRequests are the open requests of the hunt for a target that a tool call of a check
// waited for, where that check has ended: nothing runs with the click any more. A request that
// asks for the host itself (HostAskTool) goes on waiting, as later checks use that host.
func (d *DB) EndedCallRequests(ctx context.Context, taskID int64) ([]int64, error) {
	return queryListContext(ctx, d, func(rows *sql.Rows) (id int64, err error) { return id, rows.Scan(&id) }, `
SELECT p.id FROM intercept_pending p JOIN tasks t ON t.id=$2 JOIN exploration_nodes n ON n.exploration_id=t.exploration_id
  AND n.id=substring(p.agent_name from ' · #([0-9]{1,18})$')::bigint
WHERE p.task_id=$1 AND p.status='pending' AND p.target_key IS NOT NULL AND p.tool_name NOT IN ('network_access','scope_guard')
  AND n.kind='intent' AND n.state IN ('done','blocked','exhausted','stopped','deleted')
ORDER BY p.id`, strconv.FormatInt(taskID, 10), taskID)
}
