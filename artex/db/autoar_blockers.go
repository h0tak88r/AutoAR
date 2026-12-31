package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"time"
)

// Kinds of a Blocker.
const (
	BlockerQuestion = "question" // an intent paused itself to ask a person
	BlockerFailed   = "failed"   // an intent ended with an error
	BlockerFact     = "fact"     // a fact with the outcome blocked
	BlockerHost     = "host"     // a host that opens for the hunt with one click
)

// Blocker is what stopped a check until a person does something about it.
type Blocker struct {
	ID    int64  // of the intent or the fact; of the approval request for BlockerHost
	Kind  string // Blocker*
	Text  string // the question, the error, the summary of the fact, or what the host is for
	Needs string // the revisit_condition of a fact
	Since time.Time
	// The intent it stopped; 0 for a fact without one and for a host.
	IntentID int64
	Intent   string
	Host     string    // of BlockerHost
	Hosts    []string  // those that a question or a fact wants opened (hostsToOpen)
	Listed   bool      // a pattern of the program covers that host
	Ask      HostAsk   // the request for it
	Asked    time.Time // when a question that has an end was put (AskPerson)
	Same     []int64   // the other intents and facts that need the same; one answer does for all
	First    time.Time // since when the oldest of all these stands still
}

// Blockers lists what waits for a person in this exploration, the newest first, each need
// once (needsPerson). ask is what the text of a question to a person starts with. A fact is
// no longer open once a person answered it (AnswerBlocker), wrote to its intent, which goes
// on in the same conversation, or closed that intent as not needed, or once a later result of
// the hunt replaces it. Nor is one with the same need as another that a person closed as not needed,
// nor one that wants an account in a hunt whose program allows none. While its intent asks a question, only the question is listed.
func (s *ExplorationStore) Blockers(ctx context.Context, ask string) ([]Blocker, error) {
	var task int64
	var noAccounts bool
	if err := s.db.QueryRowContext(ctx, `SELECT id, no_accounts FROM tasks WHERE exploration_id=$1`, s.expID).Scan(&task, &noAccounts); err != nil && err != sql.ErrNoRows {
		return nil, err
	}
	hosts, err := s.db.HostAsks(ctx, task)
	if err != nil {
		return nil, err
	}
	var out []Blocker
	for _, h := range hosts {
		if h.Open {
			out = append(out, Blocker{ID: h.ID, Kind: BlockerHost, Text: h.Reason, Since: h.Since, Host: h.Host, Listed: h.Listed, Ask: h})
		}
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT n.id, 'question', q.summary, '', q.created_at AS since, n.id, COALESCE(n.payload->>'summary',''), (n.payload->>'asked_at')::timestamptz
FROM exploration_nodes n
JOIN LATERAL (SELECT a.summary, a.created_at FROM activity a
  WHERE a.exploration_id=n.exploration_id AND a.node_id=n.id AND starts_with(a.summary, $2) ORDER BY a.id DESC LIMIT 1) q ON true
WHERE n.exploration_id=$1 AND n.kind='intent' AND n.state='paused'
UNION ALL
SELECT n.id, 'failed', COALESCE(n.blocked_reason, e.summary, ''), '', COALESCE(n.completed_at, n.created_at), n.id, COALESCE(n.payload->>'summary',''), NULL
FROM exploration_nodes n
LEFT JOIN LATERAL (SELECT a.summary FROM activity a
  WHERE a.exploration_id=n.exploration_id AND a.node_id=n.id AND a.kind='result' AND a.is_error ORDER BY a.id DESC LIMIT 1) e ON true
WHERE n.exploration_id=$1 AND n.kind='intent' AND n.state='blocked'
UNION ALL
SELECT f.id, 'fact', COALESCE(f.payload->>'summary',''), COALESCE(f.payload->>'revisit_condition',''), f.created_at, COALESCE(i.id,0), COALESCE(i.payload->>'summary',''), NULL
FROM exploration_nodes f
LEFT JOIN LATERAL (SELECT i.id, i.state, i.payload FROM exploration_edges e JOIN exploration_nodes i ON i.id=e.src_id AND i.kind='intent'
  WHERE e.exploration_id=f.exploration_id AND e.rel='yields' AND e.dst_id=f.id ORDER BY i.id DESC LIMIT 1) i ON true
WHERE f.exploration_id=$1 AND f.kind='fact' AND f.state='confirmed' AND f.payload->>'outcome'='blocked'
  AND NOT EXISTS (SELECT 1 FROM exploration_nodes h WHERE h.exploration_id=f.exploration_id AND h.kind='hint' AND h.payload->>'taken_back' IS NULL
    AND (h.payload->>'blocker'=f.id::text OR h.payload->'also' @> to_jsonb(f.id) OR h.payload->>'blocker'=i.id::text AND h.payload->>'not_needed'='true' AND h.created_at>f.created_at))
  AND NOT EXISTS (SELECT 1 FROM activity a WHERE a.exploration_id=f.exploration_id AND a.node_id=i.id
    AND (a.worker='user' AND a.created_at>f.created_at OR i.state='paused' AND starts_with(a.summary, $2)))
ORDER BY since DESC, 1 DESC LIMIT 1000`, s.expID, ask)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var b Blocker
		var asked sql.NullTime
		if err := rows.Scan(&b.ID, &b.Kind, &b.Text, &b.Needs, &b.Since, &b.IntentID, &b.Intent, &asked); err != nil {
			return nil, err
		}
		b.Asked = asked.Time
		out = append(out, b)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	settled, err := s.supersededFacts(ctx)
	if err != nil {
		return nil, err
	}
	answered, err := s.AnsweredBlockers(ctx, ask, 200)
	if err != nil {
		return nil, err
	}
	out = slices.DeleteFunc(out, func(b Blocker) bool {
		return b.Kind == BlockerFact && (settled[b.ID] || notNeededBefore(answered, b) || noAccounts && b.WantsAccount())
	})
	return needsPerson(out, hosts), nil
}

// supersededFacts are the facts that a later result of this exploration replaces.
func (s *ExplorationStore) supersededFacts(ctx context.Context) (map[int64]bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, payload->>'summary' FROM exploration_nodes
WHERE exploration_id=$1 AND kind='fact' AND state='confirmed' AND payload->>'outcome' IN ('verified','negative') AND payload->>'summary' ~* '\msupersed(es|ing)\M'`, s.expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]bool{}
	for rows.Next() {
		var id int64
		var summary string
		if err := rows.Scan(&id, &summary); err != nil {
			return nil, err
		}
		for _, old := range supersededBy(id, summary) {
			out[old] = true
		}
	}
	return out, rows.Err()
}

// blockerNodes is the condition for every node that is or was a blocker, and for what
// people answered. Its argument is the number of the parameter with ask of Blockers.
const blockerNodes = `(kind='fact' AND payload->>'outcome'='blocked'
 OR kind='hint' AND payload->>'blocker' IS NOT NULL
 OR kind='intent' AND (state='blocked'
  OR EXISTS (SELECT 1 FROM exploration_nodes h WHERE h.exploration_id=exploration_nodes.exploration_id AND h.kind='hint' AND h.payload->>'blocker'=exploration_nodes.id::text)
  OR EXISTS (SELECT 1 FROM activity a WHERE a.exploration_id=exploration_nodes.exploration_id AND a.node_id=exploration_nodes.id AND starts_with(a.summary, $%d))))`

// personHelped is the condition on an intent i that a person answered a fact of it that was
// blocked. The planner is told to go on with what that stopped, so it is no dead end
// (DeadEnds). $1 is the exploration. The hints come first, as there are few of them. The
// OFFSET 0 and the ORDER BY keep PostgreSQL from reading all edges of a hunt for each intent
// (deadEndsSQL).
const personHelped = `EXISTS (SELECT 1 FROM exploration_nodes h WHERE h.exploration_id=$1 AND h.kind='hint' AND h.payload->>'not_needed' IS NULL AND h.payload->>'taken_back' IS NULL
    AND EXISTS (SELECT 1 FROM exploration_edges e WHERE e.exploration_id=$1 AND e.src_id=i.id AND e.rel='yields'
      AND (h.payload->>'blocker'=e.dst_id::text OR h.payload->'also' @> to_jsonb(e.dst_id))
      ORDER BY e.dst_id OFFSET 0)
  OFFSET 0)`

// AnswerBlocker keeps text, what the person by said about the blocker id, as a hint that
// names it. An intent also goes from the state from to the state to; a fact has none, and is
// answered once. An intent that runs again may ask a person again.
// mark, when set, names a hint that is no answer to work on: not_needed or rerun. also are
// other facts it closes.
func (s *ExplorationStore) AnswerBlocker(ctx context.Context, by string, id int64, from, to, text, mark string, also ...int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if from != "" {
		res, err := tx.ExecContext(ctx, `UPDATE exploration_nodes
SET state=$1::text, blocked_reason=NULL, content_version=content_version+1, completed_at=CASE WHEN $1::text='open' THEN NULL ELSE now() END,
  payload=CASE WHEN $1::text='open' THEN payload-'unanswered' ELSE payload END
WHERE id=$2 AND exploration_id=$3 AND kind='intent' AND state=$4`, to, id, s.expID, from)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return fmt.Errorf("%w: intent %d is no longer %s", ErrIntentStateConflict, id, from)
		}
	} else {
		// Of two answers at the same moment the second waits here, and then sees the first.
		if _, err := tx.ExecContext(ctx, `SELECT 1 FROM exploration_nodes WHERE exploration_id=$1 AND id=ANY($2) ORDER BY id FOR UPDATE`, s.expID, append([]int64{id}, also...)); err != nil {
			return err
		}
		var answered bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM exploration_nodes WHERE `+answersBlocker+`)`, s.expID, id).Scan(&answered); err != nil {
			return err
		}
		if answered {
			return fmt.Errorf("%w: blocker %d was answered", ErrIntentStateConflict, id)
		}
	}
	payload := map[string]any{"text": text, "blocker": id}
	if mark != "" {
		payload[mark] = true
	}
	if by != "" {
		payload["by"] = by
	}
	if len(also) > 0 {
		payload["also"] = also
	}
	raw, _ := json.Marshal(payload)
	if _, err := tx.ExecContext(ctx, `INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
VALUES ($1, 'hint', $2, 0, 'active', 'human')`, s.expID, string(raw)); err != nil {
		return err
	}
	return tx.Commit()
}

// answersBlocker are the hints of the exploration $1 that answer the blocker $2, and that nobody
// took back (ReopenBlocker).
const answersBlocker = `exploration_id=$1 AND kind='hint' AND payload->>'taken_back' IS NULL AND (payload->>'blocker'=$2::bigint::text OR payload->'also' @> to_jsonb($2::bigint))`

// BlockerAnswer tells when a person last answered the blocker id and who, "" when that was not
// kept. at is zero for one that has no answer.
func (s *ExplorationStore) BlockerAnswer(ctx context.Context, id int64) (at time.Time, by string, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT created_at, COALESCE(payload->>'by','') FROM exploration_nodes
WHERE `+answersBlocker+` ORDER BY id DESC LIMIT 1`, s.expID, id).Scan(&at, &by)
	if err == sql.ErrNoRows {
		err = nil
	}
	return at, by, err
}

// SavedAnswer is the newest answer an intent was not given yet; 0 when there is none.
func (s *ExplorationStore) SavedAnswer(intentID int64) (hintID int64, text string, err error) {
	err = s.db.QueryRow(`SELECT id, payload->>'text' FROM exploration_nodes
WHERE exploration_id=$1 AND kind='hint' AND state='active' AND payload->>'blocker'=$2::bigint::text AND payload->>'not_needed' IS NULL AND payload->>'rerun' IS NULL
ORDER BY id DESC LIMIT 1`, s.expID, intentID).Scan(&hintID, &text)
	if err == sql.ErrNoRows {
		err = nil
	}
	return hintID, text, err
}

// TakeAnswer notes that an intent was given its answer, unless it was put back or failed:
// then its next run is given it again.
func (s *ExplorationStore) TakeAnswer(hintID, intentID int64) error {
	_, err := s.db.Exec(`UPDATE exploration_nodes SET state='consumed'
WHERE id=$1 AND exploration_id=$2 AND NOT EXISTS (SELECT 1 FROM exploration_nodes i WHERE i.id=$3 AND i.state IN ('open','blocked'))`, hintID, s.expID, intentID)
	return err
}
