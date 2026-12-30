package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// RetargetResult summarizes the rows updated when retargeting a task to a new
// instance base URL.
type RetargetResult struct {
	TaskID             int64  `json:"task_id"`
	OldHost            string `json:"old_host"`
	NewHost            string `json:"new_host"`
	NewBaseURL         string `json:"new_base_url"`
	GoalsUpdated       int    `json:"goals_updated"`
	ConstraintsUpdated int    `json:"constraints_updated"`
	ScopesUpdated      int    `json:"scopes_updated"`
	UpdatedGoal        string `json:"updated_goal"`
}

func replaceHostCaseInsensitive(text, oldHost, newHost string) (string, bool) {
	if oldHost == "" || newHost == "" || strings.EqualFold(oldHost, newHost) {
		return text, false
	}
	matches := wholeHostMatches(text, oldHost)
	if len(matches) == 0 {
		return text, false
	}
	var b strings.Builder
	last := 0
	for _, m := range matches {
		b.WriteString(text[last:m[0]])
		b.WriteString(newHost)
		last = m[1]
	}
	b.WriteString(text[last:])
	return b.String(), true
}

// MentionsHost reports whether text names host as a whole host, or names a
// subdomain of it.
func MentionsHost(text, host string) bool {
	return len(wholeHostMatches(text, host)) > 0
}

// A colon next to an IPv6 address continues it only when another group is on
// the other side. In "2001:db8::1: scan" it is punctuation.
var (
	v6GroupBefore = regexp.MustCompile(`(?i)(?:^|[^0-9a-z_-])[0-9a-f]{1,4}:$`)
	v6GroupAfter  = regexp.MustCompile(`(?i)^:[0-9a-f]{1,4}(?:[^0-9a-z_-]|$)`)
)

// v6GroupBeforeLen is the most v6GroupBefore can match: a boundary byte, four
// digits and the colon. Matching the whole prefix would rescan it every time.
const v6GroupBeforeLen = 6

// wholeHostMatches returns the case-insensitive matches of host in text that
// are a whole host: 10.0.0.1 must not match in 10.0.0.10, nor example.com in
// notexample.com or example.com.evil.net. A subdomain (api.example.com)
// matches, since it is under the host.
func wholeHostMatches(text, host string) [][]int {
	if host == "" {
		return nil
	}
	re := regexp.MustCompile(`(?i)` + regexp.QuoteMeta(host))
	// An IP has no subdomains, and in an IPv6 address a colon joins groups.
	ip := net.ParseIP(host) != nil
	v6 := ip && strings.Contains(host, ":")
	var out [][]int
	for from := 0; from < len(text); {
		m := re.FindStringIndex(text[from:])
		if m == nil {
			break
		}
		start, end := from+m[0], from+m[1]
		before, after := text[:start], text[end:]
		// A rejected match can overlap a good one: test.test in test.test.test.
		from = start + 1
		if before != "" && (hostLabelByte(before[start-1]) || ip && before[start-1] == '.') || v6 && v6GroupBefore.MatchString(before[max(0, start-v6GroupBeforeLen):]) {
			continue
		}
		if after != "" && (hostLabelByte(after[0]) || after[0] == '.' && len(after) > 1 && hostLabelByte(after[1])) || v6 && v6GroupAfter.MatchString(after) {
			continue
		}
		out = append(out, []int{start, end})
		from = end
	}
	return out
}

// retargetGoal rewrites oldHost to newHost in a task goal. When the goal
// names neither host, it appends the new target. Both checks match whole
// hosts only, so a goal naming 10.0.0.10 still gets the suffix for 10.0.0.1.
func retargetGoal(goal, oldHost, newHost, newBaseURL string) string {
	if updated, ok := replaceHostCaseInsensitive(goal, oldHost, newHost); ok {
		return updated
	}
	if len(wholeHostMatches(goal, newHost)) > 0 {
		return goal
	}
	return strings.TrimSpace(goal) + " [Target: " + strings.TrimSpace(newBaseURL) + "]"
}

func hostLabelByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_'
}

// RetargetTask updates tasks.goal, explorations.goal, open goal node payloads,
// task_constraints, and task_scope from oldHost to newBaseURL in a single
// transaction (no schema migration).
func (d *DB) RetargetTask(ctx context.Context, taskID int64, oldHost, newBaseURL string) (*RetargetResult, error) {
	u, err := url.Parse(strings.TrimSpace(newBaseURL))
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("invalid new base URL %q", newBaseURL)
	}
	oldH := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(oldHost), "."))
	newH := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(u.Hostname()), "."))
	if oldH == "" {
		return nil, fmt.Errorf("old_host is required")
	}

	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var expID int64
	var curGoal string
	if err := tx.QueryRowContext(ctx, `SELECT exploration_id, goal FROM tasks WHERE id=$1 AND deleted_at IS NULL FOR UPDATE`, taskID).Scan(&expID, &curGoal); err != nil {
		return nil, err
	}
	// Retargeting deletes task_scope rows: order it after Turbo decisions.
	if err := lockTaskScopeDecisions(ctx, tx, taskID); err != nil {
		return nil, err
	}

	newGoal := retargetGoal(curGoal, oldH, newH, newBaseURL)
	if _, err := tx.ExecContext(ctx, `UPDATE tasks SET goal=$1 WHERE id=$2`, newGoal, taskID); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE explorations SET goal=$1 WHERE id=$2`, newGoal, expID); err != nil {
		return nil, err
	}

	res := &RetargetResult{
		TaskID:      taskID,
		OldHost:     oldH,
		NewHost:     newH,
		NewBaseURL:  strings.TrimSpace(newBaseURL),
		UpdatedGoal: newGoal,
	}

	// Update open goal nodes.
	rows, err := tx.QueryContext(ctx, `SELECT id, payload FROM exploration_nodes WHERE exploration_id=$1 AND kind=$2 AND state='open'`, expID, KindGoal)
	if err != nil {
		return nil, err
	}
	type goalUpd struct {
		id      int64
		payload string
	}
	var goalUpds []goalUpd
	for rows.Next() {
		var id int64
		var raw []byte
		if err := rows.Scan(&id, &raw); err != nil {
			rows.Close()
			return nil, err
		}
		var p map[string]any
		if json.Unmarshal(raw, &p) == nil {
			if txt, _ := p["text"].(string); txt != "" {
				if updated, ok := replaceHostCaseInsensitive(txt, oldH, newH); ok {
					p["text"] = updated
					b, _ := json.Marshal(p)
					goalUpds = append(goalUpds, goalUpd{id: id, payload: string(b)})
				}
			}
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	for _, gu := range goalUpds {
		if _, err := tx.ExecContext(ctx, `UPDATE exploration_nodes SET payload=$1 WHERE id=$2`, gu.payload, gu.id); err != nil {
			return nil, err
		}
		res.GoalsUpdated++
	}

	// Update task_constraints referencing oldH.
	cRows, err := tx.QueryContext(ctx, `SELECT id, text FROM task_constraints WHERE exploration_id=$1`, expID)
	if err != nil {
		return nil, err
	}
	type cUpd struct {
		id   int64
		text string
	}
	var cUpds []cUpd
	for cRows.Next() {
		var id int64
		var txt string
		if err := cRows.Scan(&id, &txt); err != nil {
			cRows.Close()
			return nil, err
		}
		if updated, ok := replaceHostCaseInsensitive(txt, oldH, newH); ok {
			cUpds = append(cUpds, cUpd{id: id, text: updated})
		}
	}
	if err := cRows.Err(); err != nil {
		cRows.Close()
		return nil, err
	}
	cRows.Close()
	constraintWriteStarted := false
	defer func() {
		if constraintWriteStarted {
			d.constraints.finishWrite(expID, false, nil)
		}
	}()
	if len(cUpds) > 0 {
		d.constraints.beginWrite(expID)
		constraintWriteStarted = true
	}
	for _, cu := range cUpds {
		if _, err := tx.ExecContext(ctx, `UPDATE task_constraints SET text=$1, updated_at=clock_timestamp() WHERE id=$2`, cu.text, cu.id); err != nil {
			return nil, err
		}
		res.ConstraintsUpdated++
	}

	// Replace hostname scope for oldH with newH. exact_host is part of that
	// hostname scope: leaving it would keep the old name allowed after the
	// sandbox reloads. Address rows are not hostname scope and may have been
	// approved on their own, so they stay.
	delRes, err := tx.ExecContext(ctx, `DELETE FROM task_scope WHERE task_id=$1 AND kind IN ('root_domain','subdomain','exact_host') AND LOWER(domain)=$2`, taskID, oldH)
	if err != nil {
		return nil, err
	}
	if n, _ := delRes.RowsAffected(); n > 0 {
		res.ScopesUpdated += int(n)
	}
	if _, err := tx.ExecContext(ctx, `
INSERT INTO task_scope(task_id, kind, domain, port, source, reason, expanded, approved_by_operator)
VALUES ($1, 'subdomain', $2, 0, 'manual', 'retargeted to new instance', FALSE, TRUE)
ON CONFLICT (task_id, kind, COALESCE(domain,''), COALESCE(net::text,''), COALESCE(company_id,0), COALESCE(value,''), port)
DO UPDATE SET approved_by_operator = TRUE, source = 'manual', expanded = FALSE`, taskID, newH); err != nil {
		return nil, err
	}
	res.ScopesUpdated++

	// An approval left open for the old host survives the scope delete. A later
	// allow would pin that host again and, with the egress flag, write its
	// scope back. Close those requests in this transaction so the approval
	// cannot restore the retired host.
	if err := closeRetiredTargetRequests(tx, taskID, oldH); err != nil {
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		if constraintWriteStarted {
			constraintWriteStarted = false
			d.constraints.finishWrite(expID, true, err)
		}
		return nil, err
	}
	if constraintWriteStarted {
		// Stamp updated_at after commit so constraint visibility is ordered
		// strictly after the commit point rather than transaction start or
		// pre-commit write time.
		stampCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), constraintStampTimeout)
		var stampErr error
		for _, cu := range cUpds {
			if _, err := d.ExecContext(stampCtx, `UPDATE task_constraints SET updated_at=GREATEST(updated_at, clock_timestamp()) WHERE id=$1 AND exploration_id=$2`, cu.id, expID); err != nil && stampErr == nil {
				stampErr = err
			}
		}
		cancel()
		constraintWriteStarted = false
		d.constraints.finishWrite(expID, true, stampErr)
	}
	return res, nil
}

// closeRetiredTargetRequests system-denies pending target approvals whose host
// is the one this retarget retires. A request for another host stays open.
func closeRetiredTargetRequests(tx *sql.Tx, taskID int64, oldHost string) error {
	rows, err := tx.Query(`SELECT id FROM intercept_pending
WHERE COALESCE(task_id,'')=$1 AND status='pending' AND target_key IS NOT NULL
  AND (
    lower(COALESCE(audit->'targets'->0->>'host','')) = $2
    OR lower(regexp_replace(COALESCE(target_key,''), ':[0-9]+$', '')) = $2
  )
ORDER BY id FOR UPDATE`, strconv.FormatInt(taskID, 10), oldHost)
	if err != nil {
		return err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	const reason = "the hunt was retargeted away from this host; the request was closed"
	for _, id := range ids {
		if err := systemDenyTargetRequest(tx, id, reason); err != nil {
			return err
		}
	}
	return nil
}
