package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// A person can take an answer to a blocker back. The answer stays in the history as a hint
// that says so, and the blocker waits again.

var (
	// ErrNoAnswer: nobody answered the blocker in a way that can be taken back.
	ErrNoAnswer = errors.New("this blocker has no answer that can be changed")
	// ErrAnswerInUse: the check went on with the answer, so only another one helps.
	ErrAnswerInUse = errors.New("the check went on with this answer already")
)

const takenBackLead = "Taken back by the operator, it no longer holds: "

// standingAnswer are the hints of the exploration $1 that answer something in words, or close
// it, and were not taken back.
const standingAnswer = `exploration_id=$1 AND kind='hint' AND payload->>'blocker' IS NOT NULL AND payload->>'rerun' IS NULL AND payload->>'taken_back' IS NULL`

// ReopenBlocker takes the newest answer to the blocker id back. ask is what the text of a
// question starts with. A check that has not gone on with it waits as before. One that has gets
// correction as a new answer: without that it is ErrAnswerInUse. inUse tells which it was.
func (s *ExplorationStore) ReopenBlocker(ctx context.Context, by, ask string, id int64, correction string) (inUse bool, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var kind, state string
	err = tx.QueryRowContext(ctx, `SELECT kind, state FROM exploration_nodes WHERE id=$2 AND exploration_id=$1 FOR UPDATE`, s.expID, id).Scan(&kind, &state)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrNoAnswer
	}
	if err != nil {
		return false, err
	}
	var hint int64
	var closed bool
	err = tx.QueryRowContext(ctx, `SELECT id, COALESCE(payload->>'not_needed'='true', false) FROM exploration_nodes
WHERE `+standingAnswer+` AND (payload->>'blocker'=$2::bigint::text OR payload->'also' @> to_jsonb($2::bigint)) ORDER BY id DESC LIMIT 1 FOR UPDATE`, s.expID, id).Scan(&hint, &closed)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrNoAnswer
	}
	if err != nil {
		return false, err
	}
	if kind == KindIntent {
		if inUse = state != "open" && !(state == "stopped" && closed); inUse && correction == "" {
			return true, ErrAnswerInUse
		}
	}
	if kind == KindIntent && !inUse {
		// A question waits again, with its whole time, and a failed check is failed again.
		if _, err := tx.ExecContext(ctx, `UPDATE exploration_nodes n SET content_version=content_version+1,
  state=CASE WHEN q.asked THEN 'paused' ELSE 'blocked' END, completed_at=CASE WHEN q.asked THEN NULL ELSE now() END,
  payload=CASE WHEN n.payload->>'asked_at' IS NOT NULL THEN n.payload || jsonb_build_object('asked_at', now()) ELSE n.payload END
FROM (SELECT EXISTS (SELECT 1 FROM activity a WHERE a.exploration_id=$1 AND a.node_id=$2 AND starts_with(a.summary, $3)) AS asked) q
WHERE n.id=$2 AND n.exploration_id=$1`, s.expID, id, ask); err != nil {
			return false, err
		}
	}
	back, _ := json.Marshal(map[string]any{"taken_back": map[string]any{"by": by, "at": time.Now().UTC().Format(time.RFC3339)}})
	if _, err := tx.ExecContext(ctx, `UPDATE exploration_nodes SET state='consumed', content_version=content_version+1,
  payload=payload || $2::jsonb || jsonb_build_object('text', $3::text || COALESCE(payload->>'text',''))
WHERE id=$1`, hint, string(back), takenBackLead); err != nil {
		return false, err
	}
	news := map[string]any{"text": fmt.Sprintf("The operator takes back the answer to blocker #%d. It waits for a new one: do not act on the old one.", id), "by": by}
	if correction != "" && !inUse {
		return false, tx.Commit() // the new answer follows, and says all
	}
	if inUse {
		news["text"], news["blocker"] = correction, id
	}
	raw, _ := json.Marshal(news)
	if _, err := tx.ExecContext(ctx, `INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
VALUES ($1, 'hint', $2, 0, 'active', 'human')`, s.expID, string(raw)); err != nil {
		return false, err
	}
	return inUse, tx.Commit()
}

// Answered is a blocker with the answer that holds.
type Answered struct {
	ID        int64
	Kind      string // Blocker*
	Text      string // what was asked
	Needs     string
	Hint      string // the answer as the hunt reads it
	NotNeeded bool
	By        string
	At        time.Time
}

// AnsweredBlockers are the last limit answers of people that hold, the newest first.
func (s *ExplorationStore) AnsweredBlockers(ctx context.Context, ask string, limit int) ([]Answered, error) {
	return queryListContext(ctx, s.db, func(rows *sql.Rows) (a Answered, err error) {
		return a, rows.Scan(&a.ID, &a.Kind, &a.Text, &a.Needs, &a.Hint, &a.NotNeeded, &a.By, &a.At)
	}, `
SELECT n.id, CASE WHEN n.kind='fact' THEN 'fact' WHEN q.summary IS NULL THEN 'failed' ELSE 'question' END,
  COALESCE(q.summary, n.payload->>'summary', ''), CASE WHEN n.kind='fact' THEN COALESCE(n.payload->>'revisit_condition','') ELSE '' END,
  COALESCE(h.payload->>'text',''), COALESCE(h.payload->>'not_needed'='true', false), COALESCE(h.payload->>'by',''), h.created_at
FROM (SELECT * FROM exploration_nodes WHERE `+standingAnswer+` ORDER BY id DESC LIMIT $3) h
JOIN exploration_nodes n ON n.exploration_id=h.exploration_id AND n.id::text=h.payload->>'blocker'
LEFT JOIN LATERAL (SELECT a.summary FROM activity a WHERE n.kind='intent' AND a.exploration_id=n.exploration_id AND a.node_id=n.id AND starts_with(a.summary, $2)
  AND a.created_at<=h.created_at ORDER BY a.id DESC LIMIT 1) q ON true
ORDER BY h.id DESC`, s.expID, ask, limit)
}

// AnsweredBefore finds the answer that a person gave to a need that is the same as this one of
// a blocked fact, nil without one. Which of the two is the newer fact does not matter.
func AnsweredBefore(all []Answered, summary, needs string) *Answered {
	b := Blocker{Kind: BlockerFact, Text: summary, Needs: needs}
	if strings.TrimSpace(b.need()) == "" {
		return nil
	}
	for i, a := range all {
		if a.Kind == BlockerFact && sameNeed(b, Blocker{Kind: BlockerFact, Text: a.Text, Needs: a.Needs}) {
			return &all[i]
		}
	}
	return nil
}

// notNeededBefore reports whether a person closed the same need as not needed.
func notNeededBefore(all []Answered, b Blocker) bool {
	return slices.ContainsFunc(all, func(a Answered) bool {
		return a.NotNeeded && a.Kind != BlockerFailed && sameNeed(b, Blocker{Kind: BlockerFact, Text: a.Text, Needs: a.Needs})
	})
}
