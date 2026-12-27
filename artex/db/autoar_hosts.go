package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"strconv"
	"time"
)

// HostAskTool is the tool that a request to open one host for a hunt names. Such a request
// makes no tool call wait, so it stays open whether or not the hunt's target gate is on.
const HostAskTool = "network_access"

// HostAsk is the request of a hunt to a person to open one host: the open one when there
// is any, else the newest.
type HostAsk struct {
	ID      int64
	Host    string
	Open    bool // it waits for a click
	Denied  bool // a person refused it
	Closed  bool // a person closed it again after it was open
	Since   time.Time
	Decided time.Time // when a person decided, or it opened by itself (DecidedAutomatically)
	Reason  string    // what the hunt needs it for
	Listed  bool      // a pattern of the program covers it
	// The call behind the request. One that is not network_access runs when the host opens
	// while it still waits, so a person has to read it.
	Tool  string
	Input json.RawMessage
	Why   string // the text of the request
}

// HostAsks lists the hosts that the hunt asked a person for, each once. A request with the
// name scope_guard is from a version before: that asked only for hosts the program lists.
func (d *DB) HostAsks(ctx context.Context, taskID int64) ([]HostAsk, error) {
	return queryListContext(ctx, d, func(rows *sql.Rows) (a HostAsk, err error) {
		var decided sql.NullTime
		err = rows.Scan(&a.ID, &a.Host, &a.Open, &a.Denied, &a.Closed, &a.Since, &decided, &a.Reason, &a.Listed, &a.Tool, &a.Input, &a.Why)
		a.Decided = decided.Time
		return a, err
	}, `
SELECT DISTINCT ON (host) id, host, status='pending', status='denied' AND decided_by='human',
  EXISTS (SELECT 1 FROM target_pins t WHERE t.task_id=$2 AND t.host=p.host AND t.status='revoked' AND t.revoked_reason=$3), created_at,
  CASE WHEN decided_by IN ('human', $4) THEN decided_at END,
  CASE WHEN tool_name='network_access' THEN COALESCE(tool_input->>'reason','') ELSE '' END,
  tool_name='scope_guard' OR tool_name='network_access' AND COALESCE(tool_input->>'listed','')='true',
  tool_name, tool_input, reason
FROM (SELECT *, regexp_replace(target_key, ':[0-9]+$', '') AS host FROM intercept_pending
      WHERE task_id=$1 AND target_key IS NOT NULL) p
ORDER BY host, status='pending' DESC, id DESC`, strconv.FormatInt(taskID, 10), taskID, TargetPinRevokedByOperator, DecidedAutomatically)
}
