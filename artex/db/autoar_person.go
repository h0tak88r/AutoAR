package db

import (
	"context"
	"database/sql"
	"time"
)

// A question that a hunt in Turbo mode put to a person has an end. The intent that asked
// carries asked_at while it waits, and unanswered from the moment nobody answered.

// UnansweredNew marks an intent that was not told yet that nobody answered.
const UnansweredNew = "new"

// AskPerson notes that the intent asks a person now. false: the last question of this
// intent got no answer, so there is no other until a person writes to it or runs it again.
func (s *ExplorationStore) AskPerson(id int64) (bool, error) {
	res, err := s.db.Exec(`UPDATE exploration_nodes SET payload=payload || jsonb_build_object('asked_at', now())
WHERE id=$1 AND exploration_id=$2 AND kind='intent' AND payload->>'unanswered' IS NULL`, id, s.expID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// AskOver forgets the question of an intent that runs again, so that a pause of it by a
// person has no end. answered says that a person wrote to it: it may ask again then.
func (s *ExplorationStore) AskOver(id int64, answered bool) error {
	_, err := s.db.Exec(`UPDATE exploration_nodes SET payload=payload-'asked_at'-CASE WHEN $3 THEN 'unanswered' ELSE 'asked_at' END
WHERE id=$1 AND exploration_id=$2 AND kind='intent' AND (payload->>'asked_at' IS NOT NULL OR $3 AND payload->>'unanswered' IS NOT NULL)`, id, s.expID, answered)
	return err
}

// OldQuestions are the paused intents that asked a person before wait.
func (s *ExplorationStore) OldQuestions(ctx context.Context, wait time.Duration) ([]int64, error) {
	return queryListContext(ctx, s.db, func(rows *sql.Rows) (id int64, err error) { return id, rows.Scan(&id) }, `
SELECT id FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND state='paused'
  AND (payload->>'asked_at')::timestamptz < now()-make_interval(secs => $2) ORDER BY id`, s.expID, wait.Seconds())
}

// AskAnew starts the time of all open questions again.
func (s *ExplorationStore) AskAnew(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `UPDATE exploration_nodes SET payload=payload || jsonb_build_object('asked_at', now())
WHERE exploration_id=$1 AND kind='intent' AND state='paused' AND payload->>'asked_at' IS NOT NULL`, s.expID)
	return err
}

// EndUnanswered sets one of them to run again without an answer, unless it got one meanwhile.
func (s *ExplorationStore) EndUnanswered(ctx context.Context, id int64) (bool, error) {
	res, err := s.db.ExecContext(ctx, `
UPDATE exploration_nodes SET state='open', content_version=content_version+1, completed_at=NULL,
  payload=(payload-'asked_at') || jsonb_build_object('unanswered', $3::text)
WHERE id=$1 AND exploration_id=$2 AND kind='intent' AND state='paused' AND payload->>'asked_at' IS NOT NULL`, id, s.expID, UnansweredNew)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// ToldUnanswered notes that the intent knows it, unless it was put back or failed before.
func (s *ExplorationStore) ToldUnanswered(id int64) error {
	_, err := s.db.Exec(`UPDATE exploration_nodes SET payload=payload || '{"unanswered":"told"}'
WHERE id=$1 AND exploration_id=$2 AND kind='intent' AND state NOT IN ('open','blocked') AND payload->>'unanswered'=$3`, id, s.expID, UnansweredNew)
	return err
}

// TaskInTurbo reports whether the hunt runs in Turbo mode.
func (d *DB) TaskInTurbo(id int64) bool { return taskTurboEnabled(d, id) }
