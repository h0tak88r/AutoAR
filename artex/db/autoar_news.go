package db

import (
	"context"
	"encoding/json"
	"fmt"
)

// What AutoAR tells people about hunts: which run, which ended and how, and the approvals that
// are open.

// HuntState is how far a hunt got. What stands below EndedAt is only set for one that is over.
type HuntState struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Status   string `json:"status"`   // created until it first runs
	Running  bool   `json:"running"`  // at work now: neither paused nor in the queue
	EndedAt  int64  `json:"ended_at"` // microseconds since 1970; 0 while it is not over
	Budget   bool   `json:"budget"`   // its budget ended it
	Seconds  int64  `json:"seconds"`  // from its first run to its end
	Goals    int    `json:"goals"`
	GoalsMet int    `json:"goals_met"`
	Critical int    `json:"critical"`
	High     int    `json:"high"`
	Medium   int    `json:"medium"`
	Low      int    `json:"low"`
	Checks   int    `json:"checks"` // still open

	ExpID int64 `json:"-"`
}

// HuntStates lists the hunts that are not over and, with endedAfter (microseconds since
// 1970), those that ended after it.
func (d *DB) HuntStates(ctx context.Context, endedAfter int64) ([]HuntState, error) {
	rows, err := d.QueryContext(ctx, `
SELECT id, COALESCE(NULLIF(name,''), description, ''), exploration_id, status, status='running' AND NOT paused AND NOT queued, end_reason=$2,
  CASE WHEN status IN ('done','failed','timeout') THEN (extract(epoch FROM completed_at)*1000000)::bigint ELSE 0 END,
  COALESCE(extract(epoch FROM completed_at-COALESCE(first_run_at,created_at))::bigint, 0)
FROM tasks WHERE deleted_at IS NULL AND archived_at IS NULL
  AND (status NOT IN ('done','failed','timeout') OR $1::bigint>0 AND completed_at>to_timestamp($1/1000000.0)) ORDER BY id`, endedAfter, EndReasonBudget)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []HuntState{}
	for rows.Next() {
		var h HuntState
		if err := rows.Scan(&h.ID, &h.Name, &h.ExpID, &h.Status, &h.Running, &h.Budget, &h.EndedAt, &h.Seconds); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close() // before the next question: a pool of one connection must do
	for i := range out {
		h := &out[i]
		if h.EndedAt == 0 {
			continue
		}
		m, err := d.TaskListMetrics(h.ExpID) // the numbers of its page
		if err != nil {
			return nil, err
		}
		h.Goals, h.GoalsMet = m.Goals.Total, m.Goals.Met
		h.Critical, h.High, h.Medium, h.Low = m.Findings.Critical, m.Findings.High, m.Findings.Medium, m.Findings.Low
		if err := d.QueryRowContext(ctx, `SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND state IN ('open','running','paused','blocked')`, h.ExpID).Scan(&h.Checks); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// HuntApproval is a call or a host that waits for a person.
type HuntApproval struct {
	ID     int64
	TaskID int64 // 0 in a chat
	Task   string
	Tool   string
	Input  json.RawMessage
	Reason string
	Target string // host:port that is to be opened; "" when it is about the call itself
}

// HuntApprovals lists the open ones, the newest first. Those of the last seconds are left for
// the next call: in Turbo mode most are accepted at once.
func (d *DB) HuntApprovals(ctx context.Context) ([]HuntApproval, error) {
	rows, err := d.QueryContext(ctx, `
SELECT p.id, COALESCE(t.id,0), COALESCE(NULLIF(t.name,''), t.description, ''), p.tool_name, p.tool_input, p.reason, COALESCE(p.target_key,'')
FROM intercept_pending p LEFT JOIN tasks t ON t.id::text=p.task_id
WHERE p.status='pending' AND p.created_at<now()-interval '5 seconds' ORDER BY p.id DESC LIMIT 200`)
	if err != nil {
		return nil, fmt.Errorf("open approvals: %w", err)
	}
	defer rows.Close()
	var out []HuntApproval
	for rows.Next() {
		var a HuntApproval
		if err := rows.Scan(&a.ID, &a.TaskID, &a.Task, &a.Tool, &a.Input, &a.Reason, &a.Target); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
