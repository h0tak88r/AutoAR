package db

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"slices"
	"strings"
	"time"
)

// What AutoAR copies out of the engine once a minute.

// CoverageUpdate is one record_coverage call, in the order they were made.
type CoverageUpdate struct {
	ID       int64     `json:"id"`
	TaskID   int64     `json:"task_id"`
	Surface  string    `json:"surface"`
	RiskArea string    `json:"risk_area"`
	Actor    string    `json:"actor"`
	Outcome  string    `json:"outcome"`
	Evidence string    `json:"evidence"`
	Reason   string    `json:"reason"`
	Hosts    []string  `json:"hosts"` // hosts of the assets the intent was about
	At       time.Time `json:"at"`
	// In coverage mode: nothing the hunt recorded shows the result.
	Unproven bool `json:"unproven,omitempty"`
	// Of a clean result: "blocked" or "incomplete", when the facts of the check say so.
	Check string `json:"check,omitempty"`
}

// checkOutcome is what the facts of a check say about a result it calls clean. named are
// the outcomes of those the result gives as its evidence. Without one, own, the outcomes of
// all the check's facts, count when none of them has a result: they can be about more.
func checkOutcome(named, own string) string {
	said, result := named, strings.Contains(named, "negative") || strings.Contains(named, "verified")
	if named == "" {
		if said = own; strings.Contains(own, "negative") || strings.Contains(own, "verified") {
			return ""
		}
	}
	switch blocked := strings.Contains(said, "blocked"); {
	case blocked && !result && !strings.Contains(said, "incomplete"):
		return "blocked"
	case blocked || strings.Contains(said, "incomplete"):
		return "incomplete"
	}
	return ""
}

// CoverageUpdates returns up to limit calls after the one with id after, and the
// id to continue from. An id this database never reached belongs to another
// database (a restored or a new one), so reading starts over.
func (d *DB) CoverageUpdates(ctx context.Context, after int64, limit int) ([]CoverageUpdate, int64, error) {
	var last int64
	if err := d.QueryRowContext(ctx, `SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM coverage_ledger_history_id_seq`).Scan(&last); err != nil {
		return nil, 0, err
	}
	if after > last || after < 0 {
		after = 0
	}
	// The last seconds are left for the next call: ids are given out before the
	// rows are visible, so a newer one can be there before an older one.
	// A result is shown by its own proof, or by that of the one that closed its cell. A
	// waived cell was closed without any. Rows from before 0061 do not say, and are read
	// by their cell alone.
	rows, err := d.QueryContext(ctx, `
SELECT h.id, h.task_id, h.surface, h.risk_area, COALESCE(h.actor,''), h.outcome, h.evidence, h.reason, h.recorded_at,
  COALESCE((SELECT string_agg(DISTINCT COALESCE(NULLIF(a.domain,''), a.ip), ' ') FROM exploration_anchors x JOIN assets a ON a.id=x.asset_id
        WHERE x.node_id=h.intent_id), ''),
  t.task_mode='coverage' AND h.outcome NOT IN ('','needs_follow_up') AND h.proven IS NOT TRUE AND NOT EXISTS (SELECT 1 FROM coverage_frontier f WHERE f.task_id=h.task_id
        AND f.surface=h.surface AND f.risk_area=h.risk_area AND f.vector=h.vector AND f.actor IN ('',COALESCE(h.actor,'')) AND f.state NOT IN ('untested','running')
        AND (f.state<>'waived' OR h.proven IS NULL)),
  COALESCE((SELECT string_agg(DISTINCT f.payload->>'outcome', ' ') FROM regexp_matches(h.evidence, '\mfact #?([0-9]{1,15})\M', 'gi') m
        JOIN exploration_nodes f ON f.id=m[1]::bigint AND f.exploration_id=t.exploration_id AND f.kind='fact'
        WHERE h.outcome IN ('no_issue_found','ruled_out')), ''),
  COALESCE((SELECT string_agg(DISTINCT f.payload->>'outcome', ' ') FROM exploration_edges e JOIN exploration_nodes f ON f.id=e.dst_id AND f.kind='fact'
        WHERE e.exploration_id=t.exploration_id AND e.rel='yields' AND e.src_id=h.intent_id AND h.outcome IN ('no_issue_found','ruled_out')), '')
FROM coverage_ledger_history h JOIN tasks t ON t.id=h.task_id
WHERE h.id>$1 AND h.recorded_at < now()-interval '5 seconds' ORDER BY h.id LIMIT $2`, after, limit)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []CoverageUpdate{}
	for rows.Next() {
		var u CoverageUpdate
		var hosts, named, own string
		if err := rows.Scan(&u.ID, &u.TaskID, &u.Surface, &u.RiskArea, &u.Actor, &u.Outcome, &u.Evidence, &u.Reason, &u.At, &hosts, &u.Unproven, &named, &own); err != nil {
			return nil, 0, err
		}
		u.Hosts, u.Check = strings.Fields(hosts), checkOutcome(named, own)
		out, after = append(out, u), u.ID
	}
	return out, after, rows.Err()
}

// OperatorQuestion is an intent, or a whole hunt, that stands still until a person acts.
type OperatorQuestion struct {
	ID       string    `json:"id"` // new for every question
	TaskID   int64     `json:"task_id"`
	Task     string    `json:"task"`
	IntentID int64     `json:"intent_id"` // 0: the whole hunt
	Question string    `json:"question"`
	At       time.Time `json:"at"`
	Paused   bool      `json:"paused"` // the hunt paused itself, and Question says why
	Again    bool      `json:"again"`  // another one asks for the same: AutoAR notes it and tells nobody
}

// OperatorQuestions lists the open questions of the tasks that are not finished,
// what a hunt with nothing left to do but wait waits for, and why one paused itself.
// With taskID it lists that task alone, without the pause, which its page shows.
// prefix is what the text of a question starts with.
func (d *DB) OperatorQuestions(ctx context.Context, prefix string, taskID int64) ([]OperatorQuestion, error) {
	rows, err := d.QueryContext(ctx, `
SELECT q.id, t.id, t.name, n.id, q.summary, q.created_at
FROM exploration_nodes n
JOIN tasks t ON t.exploration_id=n.exploration_id AND t.deleted_at IS NULL AND t.archived_at IS NULL AND t.status NOT IN ('done','failed','timeout')
JOIN LATERAL (SELECT a.id, a.summary, a.created_at FROM activity a
  WHERE a.exploration_id=n.exploration_id AND a.node_id=n.id AND starts_with(a.summary, $1) ORDER BY a.id DESC LIMIT 1) q ON true
WHERE n.kind='intent' AND n.state='paused' AND ($2::bigint=0 OR t.id=$2) ORDER BY q.id LIMIT 200`, prefix, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []OperatorQuestion{}
	for rows.Next() {
		var q OperatorQuestion
		var id int64
		if err := rows.Scan(&id, &q.TaskID, &q.Task, &q.IntentID, &q.Question, &q.At); err != nil {
			return nil, err
		}
		q.ID = fmt.Sprintf("%d-%d", q.TaskID, id)
		out = append(out, q)
	}
	if err := rows.Err(); err != nil {
		return out, err
	}
	// The fingerprint stands for what the planner knew: checking again without news is
	// the same question. A hunt that waits for a step a person paused asks once its last
	// check is over, unless the step asks something itself: from then on nothing else would
	// tell that it stands still.
	waits, err := d.QueryContext(ctx, `SELECT t.id, t.name, p.reason, p.updated_at, left(p.fingerprint, 16) FROM planner_progress p
JOIN tasks t ON t.exploration_id=p.exploration_id AND NOT t.paused AND t.deleted_at IS NULL AND t.archived_at IS NULL AND t.status NOT IN ('done','failed','timeout')
WHERE p.state='waiting' AND ($1::bigint=0 OR t.id=$1) AND NOT EXISTS (SELECT 1 FROM exploration_nodes n
  WHERE n.exploration_id=p.exploration_id AND n.kind='intent' AND (n.state IN ('open','running') OR n.state='paused' AND (p.next_check_at IS NOT NULL
    OR $2<>'' AND EXISTS (SELECT 1 FROM activity a WHERE a.exploration_id=n.exploration_id AND a.node_id=n.id AND starts_with(a.summary, $2))))) ORDER BY t.id LIMIT 200`, taskID, prefix)
	if err != nil {
		return nil, err
	}
	defer waits.Close()
	for waits.Next() {
		var q OperatorQuestion
		var known string
		if err := waits.Scan(&q.TaskID, &q.Task, &q.Question, &q.At, &known); err != nil {
			return nil, err
		}
		q.ID = fmt.Sprintf("%d-w%s", q.TaskID, known)
		out = append(out, q)
	}
	if err := waits.Err(); err != nil || taskID != 0 {
		return out, err
	}
	paused, err := d.QueryContext(ctx, `SELECT id, name, pause_reason, COALESCE(paused_at,created_at) FROM tasks
WHERE paused AND pause_reason<>'' AND deleted_at IS NULL AND archived_at IS NULL AND status NOT IN ('done','failed','timeout') ORDER BY id LIMIT 200`)
	if err != nil {
		return nil, err
	}
	defer paused.Close()
	for paused.Next() {
		var q OperatorQuestion
		if err := paused.Scan(&q.TaskID, &q.Task, &q.Question, &q.At); err != nil {
			return nil, err
		}
		q.ID, q.Paused = fmt.Sprintf("%d-p%d", q.TaskID, q.At.Unix()), true
		out = append(out, q)
	}
	return out, paused.Err()
}

// LeakedSecret is a credential of a target that an agent wrote on an asset: an
// entry of the "auth" list of insert_assets.
type LeakedSecret struct {
	TaskID   int64  `json:"task_id"`
	Kind     string `json:"kind"` // the entry's "type", as the agent wrote it
	Location string `json:"location"`
	Login    string `json:"login"`
	Secret   string `json:"secret"`
}

// authLogin and authSecret are the names agents give the two halves of a credential,
// likeliest first. The tool names only type, username and password.
var (
	authLogin  = []string{"username", "user", "login", "email", "account", "key_id", "access_key_id", "client_id"}
	authSecret = []string{"password", "secret", "token", "value", "key", "api_key", "access_token", "secret_key", "secret_access_key", "client_secret", "private_key", "cookie", "jwt"}
)

// LeakedSecrets lists those on the assets that changed after the time after, in
// microseconds since 1970, and the time to continue from. An asset comes again
// whenever it is seen again. The passwords of the tasks' own test accounts are left
// out. more is set when limit was reached.
func (d *DB) LeakedSecrets(ctx context.Context, after int64, limit int) (out []LeakedSecret, next int64, more bool, err error) {
	out, next = []LeakedSecret{}, after
	// The last seconds are left for the next call, as in CoverageUpdates.
	rows, err := d.QueryContext(ctx, `
SELECT COALESCE((SELECT max(t) FROM unnest(task_ids) t WHERE NOT EXISTS (
  SELECT 1 FROM task_asset_links l WHERE l.asset_id=assets.id AND l.task_id=t AND l.source='autoar')),0), COALESCE(url,domain,ip,''), array_to_json(auth)::text, (extract(epoch FROM updated_at)*1000000)::bigint
FROM assets WHERE cardinality(auth)>0 AND updated_at>to_timestamp($1/1000000.0) AND updated_at<now()-interval '5 seconds'
ORDER BY updated_at, id LIMIT $2`, after, limit)
	if err != nil {
		return nil, 0, false, err
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var l LeakedSecret
		var raw string
		if err := rows.Scan(&l.TaskID, &l.Location, &raw, &next); err != nil {
			return nil, 0, false, err
		}
		n++
		var auth []map[string]any
		if err := json.Unmarshal([]byte(raw), &auth); err != nil {
			continue // not a list of objects
		}
		for _, a := range auth {
			l.Kind, l.Login, l.Secret = authField(a, "type"), authField(a, authLogin...), authField(a, authSecret...)
			if l.Secret != "" {
				out = append(out, l)
			}
		}
	}
	if err := rows.Err(); err != nil || len(out) == 0 {
		return out, next, n == limit, err
	}
	own, err := d.AccountSecrets(ctx)
	if err != nil {
		return nil, 0, false, err
	}
	out = slices.DeleteFunc(out, func(l LeakedSecret) bool {
		return slices.ContainsFunc(own, func(s AccountSecret) bool { return s.Password == l.Secret })
	})
	return out, next, n == limit, nil
}

// SavedAccount is a test account an agent saved with save_task_credential.
type SavedAccount struct {
	TaskID   int64  `json:"task_id"`
	Domain   string `json:"domain"`
	Username string `json:"username"`
	Password string `json:"password"`
	Note     string `json:"note"`
	Again    bool   `json:"again"` // the password is the one the hunt already had
	At       int64  `json:"at"`    // microseconds since 1970
}

// SavedAccounts lists what agents saved after the time after, in microseconds since
// 1970, oldest first, and the time to continue from. The accounts of a hunt that was
// deleted since are among them. more is set when limit was reached.
func (d *DB) SavedAccounts(ctx context.Context, after int64, limit int) (out []SavedAccount, next int64, more bool, err error) {
	out, next = []SavedAccount{}, after
	// The last seconds are left for the next call, as in CoverageUpdates. A save that
	// replaces a password puts the old one here too, at the same time (0039).
	rows, err := d.QueryContext(ctx, `
SELECT h.task_id, h.domain, h.username, h.password, COALESCE(h.note,''), (extract(epoch FROM h.created_at)*1000000)::bigint,
  COALESCE((SELECT o.password FROM task_credential_history o
    WHERE o.task_id=h.task_id AND o.username=h.username AND o.created_at=h.created_at AND o.domain IS NULL LIMIT 1), '')
FROM task_credential_history h
WHERE h.domain IS NOT NULL AND h.created_at>to_timestamp($1/1000000.0) AND h.created_at<now()-interval '5 seconds'
ORDER BY h.created_at, h.id LIMIT $2`, after, limit)
	if err != nil {
		return nil, 0, false, err
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var a SavedAccount
		var before string
		if err := rows.Scan(&a.TaskID, &a.Domain, &a.Username, &a.Password, &a.Note, &a.At, &before); err != nil {
			return nil, 0, false, err
		}
		n, next = n+1, a.At
		if a.Password, err = openSecret(colCredHistory, a.Password); err != nil {
			log.Printf("[autoar] a test account of task %d cannot be read: %v", a.TaskID, err)
			continue
		}
		before, err = openSecret(colCredHistory, before)
		a.Again = err == nil && slices.ContainsFunc(unpackTaskSecrets(before, ""), func(s TaskSecret) bool {
			return s.Kind == SecretPassword && s.Value == a.Password
		})
		out = append(out, a)
	}
	return out, next, n == limit, rows.Err()
}

func authField(a map[string]any, names ...string) string {
	for _, n := range names {
		if v, ok := a[n].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// AnswerFrame starts the summary of a tool's answer that is framed, so that an agent takes
// it for data: the summary is the first line of the frame, not of the answer.
const AnswerFrame = "<<<UNTRUSTED_OUTPUT "

// FramedAnswers returns the start of the answers whose summary is only their frame.
func (d *DB) FramedAnswers(ctx context.Context, items []Activity) (map[int64]string, error) {
	var ids []int64
	for _, a := range items {
		if a.Kind == "tool_result" && strings.HasPrefix(a.Summary, AnswerFrame) {
			ids = append(ids, a.ID)
		}
	}
	if len(ids) == 0 {
		return nil, nil
	}
	rows, err := d.QueryContext(ctx, `SELECT id, left(detail, 4000) FROM activity WHERE id=ANY($1) AND starts_with(detail, $2)`, ids, AnswerFrame)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]string{}
	for rows.Next() {
		var id int64
		var text string
		if err := rows.Scan(&id, &text); err != nil {
			return nil, err
		}
		if lines := strings.SplitN(text, "\n", 3); len(lines) == 3 { // the frame, what it means, the answer
			out[id] = lines[2]
		}
	}
	return out, rows.Err()
}
