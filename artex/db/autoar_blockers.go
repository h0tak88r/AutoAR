package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

// Kinds of a Blocker.
const (
	BlockerQuestion = "question" // an intent paused itself to ask a person
	BlockerFailed   = "failed"   // an intent ended with an error
	BlockerFact     = "fact"     // a fact with the outcome blocked
)

// Blocker is what stopped a check until a person does something about it.
type Blocker struct {
	ID    int64  // of the intent or the fact
	Kind  string // Blocker*
	Text  string // the question, the error or the summary of the fact
	Needs string // the revisit_condition of a fact
	Since time.Time
	// The intent it stopped; 0 for a fact without one.
	IntentID int64
	Intent   string
}

// Blockers lists the open ones of this exploration, the newest first. ask is what the
// text of a question to a person starts with. A fact is no longer open once a person
// answered it (AnswerBlocker), wrote to its intent, which goes on in the same
// conversation, or closed that intent as not needed. While its intent asks a question, only the question is listed.
func (s *ExplorationStore) Blockers(ctx context.Context, ask string) ([]Blocker, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT n.id, 'question', q.summary, '', q.created_at AS since, n.id, COALESCE(n.payload->>'summary','')
FROM exploration_nodes n
JOIN LATERAL (SELECT a.summary, a.created_at FROM activity a
  WHERE a.exploration_id=n.exploration_id AND a.node_id=n.id AND starts_with(a.summary, $2) ORDER BY a.id DESC LIMIT 1) q ON true
WHERE n.exploration_id=$1 AND n.kind='intent' AND n.state='paused'
UNION ALL
SELECT n.id, 'failed', COALESCE(n.blocked_reason, e.summary, ''), '', COALESCE(n.completed_at, n.created_at), n.id, COALESCE(n.payload->>'summary','')
FROM exploration_nodes n
LEFT JOIN LATERAL (SELECT a.summary FROM activity a
  WHERE a.exploration_id=n.exploration_id AND a.node_id=n.id AND a.kind='result' AND a.is_error ORDER BY a.id DESC LIMIT 1) e ON true
WHERE n.exploration_id=$1 AND n.kind='intent' AND n.state='blocked'
UNION ALL
SELECT f.id, 'fact', COALESCE(f.payload->>'summary',''), COALESCE(f.payload->>'revisit_condition',''), f.created_at, COALESCE(i.id,0), COALESCE(i.payload->>'summary','')
FROM exploration_nodes f
LEFT JOIN LATERAL (SELECT i.id, i.state, i.payload FROM exploration_edges e JOIN exploration_nodes i ON i.id=e.src_id AND i.kind='intent'
  WHERE e.exploration_id=f.exploration_id AND e.rel='yields' AND e.dst_id=f.id ORDER BY i.id DESC LIMIT 1) i ON true
WHERE f.exploration_id=$1 AND f.kind='fact' AND f.state='confirmed' AND f.payload->>'outcome'='blocked'
  AND NOT EXISTS (SELECT 1 FROM exploration_nodes h WHERE h.exploration_id=f.exploration_id AND h.kind='hint'
    AND (h.payload->>'blocker'=f.id::text OR h.payload->>'blocker'=i.id::text AND h.payload->>'not_needed'='true' AND h.created_at>f.created_at))
  AND NOT EXISTS (SELECT 1 FROM activity a WHERE a.exploration_id=f.exploration_id AND a.node_id=i.id
    AND (a.worker='user' AND a.created_at>f.created_at OR i.state='paused' AND starts_with(a.summary, $2)))
ORDER BY since DESC, 1 DESC LIMIT 200`, s.expID, ask)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Blocker
	for rows.Next() {
		var b Blocker
		if err := rows.Scan(&b.ID, &b.Kind, &b.Text, &b.Needs, &b.Since, &b.IntentID, &b.Intent); err != nil {
			return nil, err
		}
		out = append(out, b)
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

// AnswerBlocker keeps text, what a person said about the blocker id, as a hint that
// names it. An intent also goes from the state from to the state to; a fact has none.
// mark, when set, names a hint that is no answer to work on: not_needed or rerun.
func (s *ExplorationStore) AnswerBlocker(ctx context.Context, id int64, from, to, text, mark string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if from != "" {
		res, err := tx.ExecContext(ctx, `UPDATE exploration_nodes
SET state=$1::text, blocked_reason=NULL, content_version=content_version+1, completed_at=CASE WHEN $1::text='open' THEN NULL ELSE now() END
WHERE id=$2 AND exploration_id=$3 AND kind='intent' AND state=$4`, to, id, s.expID, from)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return fmt.Errorf("%w: intent %d is no longer %s", ErrIntentStateConflict, id, from)
		}
	}
	payload := map[string]any{"text": text, "blocker": id}
	if mark != "" {
		payload[mark] = true
	}
	raw, _ := json.Marshal(payload)
	if _, err := tx.ExecContext(ctx, `INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
VALUES ($1, 'hint', $2, 0, 'active', 'human')`, s.expID, string(raw)); err != nil {
		return err
	}
	return tx.Commit()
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
