package db

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"regexp"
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
	Methods  string    `json:"methods"` // sent to this route by the hunt, "GET PUT"
	Missing  string    `json:"missing"` // known for it and never sent
	Accounts int       `json:"accounts"`
	Hosts    []string  `json:"hosts"` // hosts of the assets the intent was about
	At       time.Time `json:"at"`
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
	rows, err := d.QueryContext(ctx, `
SELECT h.id, h.task_id, h.surface, h.risk_area, COALESCE(h.actor,''), h.outcome, h.evidence, h.reason, h.recorded_at, h.methods, h.missing, h.accounts,
  COALESCE((SELECT string_agg(DISTINCT COALESCE(NULLIF(a.domain,''), a.ip), ' ') FROM exploration_anchors x JOIN assets a ON a.id=x.asset_id
        WHERE x.node_id=h.intent_id), '')
FROM coverage_ledger_history h
WHERE h.id>$1 AND h.recorded_at < now()-interval '5 seconds' ORDER BY h.id LIMIT $2`, after, limit)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []CoverageUpdate{}
	for rows.Next() {
		var u CoverageUpdate
		var hosts string
		if err := rows.Scan(&u.ID, &u.TaskID, &u.Surface, &u.RiskArea, &u.Actor, &u.Outcome, &u.Evidence, &u.Reason, &u.At, &u.Methods, &u.Missing, &u.Accounts, &hosts); err != nil {
			return nil, 0, err
		}
		u.Hosts = strings.Fields(hosts)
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
}

// OperatorQuestions lists the open questions of the tasks that are not finished,
// what a hunt with nothing left to do but wait waits for, and why one paused itself.
// With taskID it lists that task alone, without the pause, which its page shows.
// prefix is what the text of a question starts with.
func (d *DB) OperatorQuestions(ctx context.Context, prefix string, taskID int64) ([]OperatorQuestion, error) {
	rows, err := d.QueryContext(ctx, `
SELECT q.id, t.id, t.name, n.id, q.summary, q.created_at
FROM exploration_nodes n
JOIN tasks t ON t.exploration_id=n.exploration_id AND t.deleted_at IS NULL AND t.archived_at IS NULL AND t.status NOT IN ('done','failed')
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
	// the same question.
	waits, err := d.QueryContext(ctx, `SELECT t.id, t.name, p.reason, p.updated_at, left(p.fingerprint, 16) FROM planner_progress p
JOIN tasks t ON t.exploration_id=p.exploration_id AND NOT t.paused AND t.deleted_at IS NULL AND t.archived_at IS NULL AND t.status NOT IN ('done','failed')
WHERE p.state='waiting' AND ($1::bigint=0 OR t.id=$1) AND NOT EXISTS (SELECT 1 FROM exploration_nodes n
  WHERE n.exploration_id=p.exploration_id AND n.kind='intent' AND n.state IN ('open','running','paused')) ORDER BY t.id LIMIT 200`, taskID)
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
WHERE paused AND pause_reason<>'' AND deleted_at IS NULL AND archived_at IS NULL AND status NOT IN ('done','failed') ORDER BY id LIMIT 200`)
	if err != nil {
		return nil, err
	}
	defer paused.Close()
	for paused.Next() {
		var q OperatorQuestion
		if err := paused.Scan(&q.TaskID, &q.Task, &q.Question, &q.At); err != nil {
			return nil, err
		}
		q.ID = fmt.Sprintf("%d-p%d", q.TaskID, q.At.Unix())
		out = append(out, q)
	}
	return out, paused.Err()
}

// LeakedSecret is a key, token or password a target leaked.
type LeakedSecret struct {
	ID       int64  `json:"id"`
	TaskID   int64  `json:"task_id"`
	Kind     string `json:"kind"`
	Name     string `json:"name"`
	Location string `json:"location"`
	Login    string `json:"login"`
	Secret   string `json:"secret"`
	Note     string `json:"note"`
	Reach    string `json:"reach"`  // one of the Reach values
	Opened   string `json:"opened"` // what it gave access to
}

// What is known about the use of a leaked value.
const (
	ReachNotTried = "not_tried"
	ReachOpens    = "opens"
	ReachRefused  = "refused"
	ReachPublic   = "public" // a client key that opens only what the page itself shows
)

// What RecordLeakedSecret did with a value.
const (
	LeakStored  = "stored"
	LeakUpdated = "updated" // there before, now with what it opens
	LeakKnown   = "known"
	LeakPublic  = "public" // not stored
)

var leakHost = regexp.MustCompile(`(?i)https?://([^/\s"'()<>?#]+)`)

// leakPlace is the host a value was found on, or the place as written.
func leakPlace(location string) string {
	if m := leakHost.FindStringSubmatch(location); m != nil {
		return strings.ToLower(m[1])
	}
	return strings.ToLower(strings.TrimSpace(location))
}

// RecordLeakedSecret stores one, encrypted like the test accounts' passwords. A
// task keeps one row per value and host. When a later call knows what the value
// opens, the row gets a new id, so that AutoAR reads it again.
func (d *DB) RecordLeakedSecret(ctx context.Context, in LeakedSecret) (string, error) {
	if in.Reach == "" {
		in.Reach = ReachNotTried
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	// Two workers often read the same script at the same time.
	if _, err := tx.ExecContext(ctx, `SELECT 1 FROM tasks WHERE id=$1 FOR UPDATE`, in.TaskID); err != nil {
		return "", err
	}
	old, err := sameLeak(ctx, tx, in)
	if err != nil {
		return "", err
	}
	done := LeakStored
	switch {
	case old == nil && in.Reach == ReachPublic:
		return LeakPublic, nil
	case old != nil && (in.Reach == ReachNotTried || old.Reach == in.Reach || old.Reach == ReachOpens):
		return LeakKnown, nil
	case old != nil:
		done = LeakUpdated
		in.Kind, in.Name, in.Location, in.Login = old.Kind, old.Name, old.Location, old.Login
		if in.Note == "" {
			in.Note = old.Note
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM leaked_secrets WHERE id=$1`, old.ID); err != nil {
			return "", err
		}
	}
	sealed, err := sealSecret(colLeaked, in.Secret)
	if err != nil {
		return "", err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO leaked_secrets(task_id,kind,name,location,login,secret,note,reach,opened) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		in.TaskID, in.Kind, in.Name, in.Location, in.Login, sealed, in.Note, in.Reach, in.Opened); err != nil {
		return "", err
	}
	return done, tx.Commit()
}

// sameLeak is the row of the task with the same value from the same host. The
// values are encrypted, so they are compared here.
func sameLeak(ctx context.Context, tx *sql.Tx, in LeakedSecret) (*LeakedSecret, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id,kind,name,location,login,secret,note,reach,opened FROM leaked_secrets WHERE task_id=$1 ORDER BY id`, in.TaskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var l LeakedSecret
		if err := rows.Scan(&l.ID, &l.Kind, &l.Name, &l.Location, &l.Login, &l.Secret, &l.Note, &l.Reach, &l.Opened); err != nil {
			return nil, err
		}
		if l.Secret, err = openSecret(colLeaked, l.Secret); err != nil {
			return nil, err
		}
		if l.Secret == in.Secret && leakPlace(l.Location) == leakPlace(in.Location) {
			return &l, nil
		}
	}
	return nil, rows.Err()
}

// LeakedSecrets returns those after the one with id after, and the id to
// continue from, like CoverageUpdates: only the ones older than age. A value that
// cannot be decrypted is left out, or it would hold up all later ones.
func (d *DB) LeakedSecrets(ctx context.Context, after int64, age time.Duration, limit int) ([]LeakedSecret, int64, error) {
	var last int64
	if err := d.QueryRowContext(ctx, `SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM leaked_secrets_id_seq`).Scan(&last); err != nil {
		return nil, 0, err
	}
	if after > last || after < 0 {
		after = 0
	}
	rows, err := d.QueryContext(ctx, `SELECT id,task_id,kind,name,location,login,secret,note,reach,opened FROM leaked_secrets
WHERE id>$1 AND created_at <= now()-make_interval(secs => $2) ORDER BY id LIMIT $3`, after, age.Seconds(), limit)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []LeakedSecret{}
	for rows.Next() {
		var l LeakedSecret
		if err := rows.Scan(&l.ID, &l.TaskID, &l.Kind, &l.Name, &l.Location, &l.Login, &l.Secret, &l.Note, &l.Reach, &l.Opened); err != nil {
			return nil, 0, err
		}
		after = l.ID
		if l.Secret, err = openSecret(colLeaked, l.Secret); err != nil {
			log.Printf("[autoar] leaked secret %d of task %d stays here: %v", l.ID, l.TaskID, err)
			continue
		}
		out = append(out, l)
	}
	return out, after, rows.Err()
}
