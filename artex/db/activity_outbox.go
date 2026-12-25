package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
)

// activityOutboxMaxAttempts is how many times a row may fail AppendActivity
// before it is dropped. One stuck row must not sit at the head of the queue
// and keep every later row from being replayed.
const activityOutboxMaxAttempts = 5

// activityOutboxPayload is Activity plus Detail. Activity.Detail is omitted
// from ordinary JSON (the list payload stays small); the outbox has to keep it
// so a replayed row is the same step that failed to store.
type activityOutboxPayload struct {
	Activity
	Detail string `json:"detail,omitempty"`
}

func marshalActivity(a Activity) ([]byte, error) {
	return json.Marshal(activityOutboxPayload{Activity: a, Detail: a.Detail})
}

func unmarshalActivity(raw []byte) (Activity, error) {
	var payload activityOutboxPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return Activity{}, err
	}
	a := payload.Activity
	a.Detail = payload.Detail
	return a, nil
}

// EnqueueActivity keeps one activity that AppendActivity could not store.
func (s *ExplorationStore) EnqueueActivity(a Activity, cause string) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("activity outbox: no store")
	}
	raw, err := marshalActivity(a)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO activity_outbox (exploration_id, payload, last_error) VALUES ($1, $2::jsonb, $3)`, s.expID, string(raw), cause)
	return err
}

// FlushActivityOutbox inserts queued activities in order and deletes each row
// that lands. A replay holds the outbox row lock through the insert and delete,
// or through the attempt update if the insert fails. Another replay waiting on
// the same row then sees the updated attempt count or finds nothing to do.
func (s *ExplorationStore) FlushActivityOutbox() (int, error) {
	return s.FlushActivityOutboxContext(context.Background())
}

// FlushActivityOutboxContext stops replay if ctx expires. Already committed
// rows stay stored; a canceled insert leaves its queue entry and attempt count
// unchanged for the next replay.
func (s *ExplorationStore) FlushActivityOutboxContext(ctx context.Context) (int, error) {
	if s == nil || s.db == nil {
		return 0, fmt.Errorf("activity outbox: no store")
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM activity_outbox WHERE exploration_id=$1 ORDER BY id`, s.expID)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return 0, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	stored := 0
	for _, id := range ids {
		inserted, err := s.replayActivityOutboxRow(ctx, id)
		if err != nil {
			return stored, err
		}
		if inserted {
			stored++
		}
	}
	return stored, nil
}

func (s *ExplorationStore) replayActivityOutboxRow(ctx context.Context, id int64) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	var payload []byte
	var attempts int
	err = tx.QueryRowContext(ctx, `SELECT payload, attempts FROM activity_outbox WHERE id=$1 AND exploration_id=$2 FOR UPDATE`, id, s.expID).Scan(&payload, &attempts)
	if err == sql.ErrNoRows {
		return false, nil // already handled by another replay
	}
	if err != nil {
		return false, err
	}

	a, decodeErr := unmarshalActivity(payload)
	var insertErr error
	if decodeErr == nil {
		// PostgreSQL aborts a transaction on a failed insert. Roll back only
		// the insert so we can record the attempt without releasing the lock.
		if _, err := tx.ExecContext(ctx, `SAVEPOINT activity_outbox_insert`); err != nil {
			return false, err
		}
		if _, insertErr = s.appendActivityCtx(ctx, tx, a); insertErr != nil {
			if err := ctx.Err(); err != nil {
				return false, err
			}
			if _, err := tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT activity_outbox_insert`); err != nil {
				return false, fmt.Errorf("activity outbox: record failed insert (%v): %w", insertErr, err)
			}
			attempts++
			if attempts < activityOutboxMaxAttempts {
				if _, err := tx.ExecContext(ctx, `UPDATE activity_outbox SET attempts=$2, last_error=$3 WHERE id=$1`, id, attempts, insertErr.Error()); err != nil {
					return false, err
				}
				return false, tx.Commit()
			}
		}
	}
	// A stored, malformed, or exhausted row is no longer needed. In the
	// success case, deleting it and publishing its activity commit together.
	if _, err := tx.ExecContext(ctx, `DELETE FROM activity_outbox WHERE id=$1`, id); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	if insertErr != nil {
		slog.Error("[activity] outbox entry dropped", "outbox_id", id, "exploration_id", s.expID, "attempts", attempts, "err", insertErr)
	}
	return decodeErr == nil && insertErr == nil, nil
}
