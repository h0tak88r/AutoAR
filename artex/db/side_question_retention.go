package db

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/sidequestion"
)

const (
	SettingSideQuestionRetentionDays = "side_question_retention_days"
	MaxSideQuestionRetentionDays     = 36500

	sideRetentionLock    int64 = 7337741011
	sideRetentionBatch         = 50
	sideRetentionTimeout       = 5 * time.Second
	sideAccessInterval         = 5 * time.Minute
)

var errSideCheckpointPublished = errors.New("side-question checkpoint published during expiry")

// SideRetentionGuard coordinates a sweep with the local checkpoint publisher.
type SideRetentionGuard interface {
	HasPendingCheckpoint(key string) bool
	// ReserveSideExpiry holds off publication for these keys through commit.
	// A nil release means a checkpoint won the race and the batch must retry.
	ReserveSideExpiry(keys []string) (release func())
}

func parseSideRetentionDays(raw string) int {
	days, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || days < 0 || days > MaxSideQuestionRetentionDays {
		return 0
	}
	return days
}

func (d *DB) SideQuestionRetentionDays() int {
	raw, _, err := d.GetSetting(SettingSideQuestionRetentionDays)
	if err != nil {
		return 0
	}
	return parseSideRetentionDays(raw)
}

// Limit access-only updates to once per five minutes without advancing
// checkpoint versions. Compare the session key directly or via a request ID.
const touchSideSQL = `UPDATE side_question_sessions SET updated_at=now()
WHERE (updated_at IS NULL OR updated_at < now()-$2 * interval '1 second') AND session_key=`

func (d *DB) TouchSideSession(ctx context.Context, key string) error {
	_, err := d.ExecContext(ctx, touchSideSQL+`$1`, key, sideAccessInterval.Seconds())
	return err
}

// SideRequestForStream reads the first event after any competing expiry has
// released the session lock. A deleted request must not be replayed.
func (d *DB) SideRequestForStream(ctx context.Context, id string) (*sidequestion.Exchange, error) {
	if _, err := d.ExecContext(ctx, touchSideSQL+`(SELECT session_key FROM side_question_requests WHERE id=$1)`, id, sideAccessInterval.Seconds()); err != nil {
		return nil, err
	}
	return d.SideRequest(ctx, id)
}

// SweepSideQuestionRetention serializes batches across servers. A sweep
// yields to another worker if it cannot get the next batch's advisory lock.
func (d *DB) SweepSideQuestionRetention(ctx context.Context, guard SideRetentionGuard) (int64, error) {
	return d.sweepSideQuestionRetention(ctx, time.Time{}, guard)
}

func (d *DB) sweepSideQuestionRetention(ctx context.Context, now time.Time, guard SideRetentionGuard) (int64, error) {
	// Check the opt-in before opening a transaction. Use a single database
	// timestamp for all batches, independent of server clock skew.
	start, cancel := context.WithTimeout(ctx, sideRetentionTimeout)
	defer cancel()
	var raw string
	var clock time.Time
	err := d.QueryRowContext(start, `SELECT value,clock_timestamp() FROM settings WHERE key=$1`, SettingSideQuestionRetentionDays).Scan(&raw, &clock)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil || parseSideRetentionDays(raw) == 0 {
		return 0, err
	}
	if now.IsZero() {
		now = clock
	}

	var deleted int64
	examined := []string{}
	for range 40 {
		keys, n, batchErr := d.pruneSideBatch(ctx, now, examined, guard)
		if batchErr == errSideCheckpointPublished {
			// The whole batch rolled back. Reselect under the current setting
			// and skip newly active keys. Retries share the 40-batch budget.
			continue
		}
		if batchErr != nil {
			return deleted, batchErr
		}
		deleted += n
		if len(keys) < sideRetentionBatch {
			break
		}
		// A locked request or a newly active session must not block progress.
		if n < int64(len(keys)) {
			examined = append(examined, keys...)
		}
	}
	return deleted, nil
}

func (d *DB) pruneSideBatch(ctx context.Context, now time.Time, examined []string, guard SideRetentionGuard) ([]string, int64, error) {
	ctx, cancel := context.WithTimeout(ctx, sideRetentionTimeout)
	defer cancel()
	tx, err := d.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, 0, err
	}
	defer tx.Rollback()
	// A cancelled client can disconnect before PostgreSQL notices it.
	// Bound the backend's remaining work and session lock lifetime too.
	if _, err = tx.ExecContext(ctx, `SET LOCAL lock_timeout='1s'; SET LOCAL statement_timeout='5s'`); err != nil {
		return nil, 0, err
	}

	// PostgreSQL releases this lock with the transaction. On cancellation
	// database/sql may still be rolling back when the caller returns.
	var held bool
	if err = tx.QueryRowContext(ctx, `SELECT pg_try_advisory_xact_lock($1)`, sideRetentionLock).Scan(&held); err != nil || !held {
		return nil, 0, err
	}

	// A concurrent settings write takes effect no later than the next batch.
	var raw string
	err = tx.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=$1 FOR SHARE`, SettingSideQuestionRetentionDays).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, 0, nil
	}
	days := parseSideRetentionDays(raw)
	if err != nil || days == 0 {
		return nil, 0, err
	}
	cutoff := now.Add(-time.Duration(days) * 24 * time.Hour)
	// A throttled access can be up to one interval newer than the stored
	// session timestamp. Request timestamps are never throttled.
	sessionCutoff := cutoff.Add(-sideAccessInterval)

	// Match admission and clear: lock sessions first. The FK prevents new
	// requests once locked. Never read or decode the snapshot to infer age.
	keys, err := queryListContext(ctx, tx, scanString, `SELECT session_key FROM side_question_sessions s
WHERE (s.updated_at IS NULL OR (s.updated_at < $1 AND NOT EXISTS (
    SELECT 1 FROM side_question_requests r WHERE r.session_key=s.session_key
    AND (r.status='running' OR r.updated_at >= $2 OR r.created_at >= $2)
))) AND s.session_key <> ALL($3::text[])
ORDER BY updated_at NULLS FIRST,session_key LIMIT $4 FOR UPDATE SKIP LOCKED`, sessionCutoff, cutoff, examined, sideRetentionBatch)
	if err != nil || len(keys) == 0 {
		return nil, 0, err
	}

	// A separate READ COMMITTED statement sees admissions committed during
	// selection. Skip a session if a writer holds any of its request locks.
	ready, err := queryListContext(ctx, tx, scanString, `WITH locked AS (
    SELECT session_key FROM side_question_requests WHERE session_key=ANY($1) FOR UPDATE SKIP LOCKED
)
SELECT k FROM unnest($1::text[]) k
LEFT JOIN (SELECT session_key,count(*) AS n FROM locked GROUP BY session_key) l ON l.session_key=k
WHERE COALESCE(l.n,0) = (SELECT count(*) FROM side_question_requests WHERE session_key=k)`, keys)
	if err != nil {
		return nil, 0, err
	}

	// A published checkpoint can still be waiting for its throttled write.
	// Check after locking so activity during batch selection also counts.
	if guard != nil {
		ready = slices.DeleteFunc(ready, guard.HasPendingCheckpoint)
	}
	if len(ready) == 0 {
		return keys, 0, nil
	}

	// Recheck after both locks. Cascading the session removes all requests.
	deleted, err := queryListContext(ctx, tx, scanString, `DELETE FROM side_question_sessions s
WHERE s.session_key=ANY($1) AND s.updated_at < $2 AND NOT EXISTS (
    SELECT 1 FROM side_question_requests r WHERE r.session_key=s.session_key
    AND (r.status='running' OR r.updated_at IS NULL OR r.updated_at >= $3 OR r.created_at >= $3)
) RETURNING s.session_key`, ready, sessionCutoff, cutoff)
	if err != nil {
		return nil, 0, err
	}
	// Only survivors can need a first-inspection grace period.
	if _, err = tx.ExecContext(ctx, `UPDATE side_question_sessions SET updated_at=now() WHERE session_key=ANY($1) AND updated_at IS NULL`, ready); err != nil {
		return nil, 0, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE side_question_requests SET updated_at=now() WHERE session_key=ANY($1) AND updated_at IS NULL`, ready); err != nil {
		return nil, 0, err
	}
	if guard != nil && len(deleted) > 0 {
		release := guard.ReserveSideExpiry(deleted)
		if release == nil {
			return nil, 0, errSideCheckpointPublished
		}
		defer release()
	}
	if err = tx.Commit(); err != nil {
		return nil, 0, err
	}
	return keys, int64(len(deleted)), nil
}
