package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// This file is the claiming and state-transition layer for delivery jobs.
//
// Claiming uses a "lease" rather than a long transaction: rows are set to sending and
// their next_attempt_at is pushed into the future as the lease expiry, the transaction
// commits, and only then is the network delivery performed. This way no database lock is
// held during delivery — a network request can take seconds (client timeout 15s), and
// holding the row lock through it would drag down every other writer on the same database.
//
// The cost is that a process crashing mid-delivery leaves the row in sending. This is
// **self-healing**: once the lease expires, next_attempt_at falls into the past and the
// next claim round picks the same row up again (see state IN ('pending','sending') in the
// claim condition). The retry counter is already +1 at claim time, so a crash cannot cause
// infinite retries — after MaxNotifyAttempts chances the row lands in failed awaiting manual handling.

// MaxNotifyAttempts is the maximum number of attempts for one delivery (including the first).
// Defined here rather than in the delivery engine: it is a policy of the state machine
// itself; the engine is just the executor.
const MaxNotifyAttempts = 3

// MaxDigestBatchSize is the maximum number of deliveries merged into one digest batch.
//
// The reason it exists is resources: if a digest period sweeps up tens of thousands of
// findings (entirely possible — one full scan can do it), an unbounded claim would read
// every row into memory, render one overlong message, and have most of it cut off by the
// channel's length limit — wasting memory and **silently losing** the truncated findings.
// With a bound, the overflow stays in the database as the next batch and goes out naturally
// in the next period; nothing is lost.
//
// Why 500: it is the order of magnitude that, once rendered, still "has readable content"
// within WeCom's 4096-byte limit; any larger value just moves the truncation point later.
const MaxDigestBatchSize = 500

// NotificationDelivery is one delivery job, including the channel config and event
// snapshot needed for rendering.
type NotificationDelivery struct {
	ID            int64           `json:"id"`
	EventID       int64           `json:"event_id"`
	ChannelID     int64           `json:"channel_id"`
	State         string          `json:"state"`
	Attempts      int             `json:"attempts"`
	NextAttemptAt time.Time       `json:"next_attempt_at"`
	LastError     string          `json:"last_error"`
	BatchID       *int64          `json:"batch_id,omitempty"`
	CreatedAt     time.Time       `json:"created_at"`
	SentAt        *time.Time      `json:"sent_at,omitempty"`
	Snapshot      json.RawMessage `json:"snapshot,omitempty"`
	// Join-loaded render context, not serialized to JSON (the server layer assembles the DTO).
	Channel *NotificationChannel `json:"-"`
	// FindingID/EventKind come from the event, letting the history list jump straight to the finding details.
	FindingID int64  `json:"finding_id,string"`
	EventKind string `json:"event_kind"`
	// ChannelName/ChannelKind are redundant fields for list display, saving the frontend a second query.
	ChannelName string `json:"channel_name"`
	ChannelKind string `json:"channel_kind"`
}

const notificationDeliveryCols = `d.id, d.event_id, d.channel_id, d.state, d.attempts, d.next_attempt_at,
       d.last_error, d.batch_id, d.created_at, d.sent_at`

// joinedDeliveryQuery is the uniform read shape for delivery rows: delivery + event
// snapshot + channel config. Rendering one message needs all three; querying them
// separately would cost three round trips.
const joinedDeliveryQuery = `SELECT ` + notificationDeliveryCols + `,
       e.snapshot, e.kind, e.finding_id,
       c.id, c.name, c.kind, c.enabled, c.config, c.mode, c.filter, c.rate_per_min
FROM notification_deliveries d
JOIN notification_events e ON e.id = d.event_id
JOIN notification_channels c ON c.id = d.channel_id`

func scanNotificationDelivery(sc interface{ Scan(...any) error }) (*NotificationDelivery, error) {
	var (
		dl        NotificationDelivery
		lastErr   sql.NullString
		batchID   sql.NullInt64
		sentAt    sql.NullTime
		snapshot  []byte
		eventKind string
		channel   NotificationChannel
		chEnabled bool
	)
	if err := sc.Scan(&dl.ID, &dl.EventID, &dl.ChannelID, &dl.State, &dl.Attempts, &dl.NextAttemptAt,
		&lastErr, &batchID, &dl.CreatedAt, &sentAt,
		&snapshot, &eventKind, &dl.FindingID,
		&channel.ID, &channel.Name, &channel.Kind, &chEnabled, &channel.Config, &channel.Mode, &channel.Filter, &channel.RatePerMin); err != nil {
		return nil, err
	}
	cfg, err := openSecret(colNotifConfig, string(channel.Config))
	if err != nil {
		return nil, err
	}
	channel.Config = json.RawMessage(cfg)
	dl.LastError = lastErr.String
	if batchID.Valid {
		dl.BatchID = &batchID.Int64
	}
	if sentAt.Valid {
		dl.SentAt = &sentAt.Time
	}
	dl.Snapshot = json.RawMessage(snapshot)
	dl.EventKind = eventKind
	dl.ChannelName = channel.Name
	dl.ChannelKind = channel.Kind
	channel.Enabled = &chEnabled
	dl.Channel = &channel
	return &dl, nil
}

// claimQuery selects and locks the IDs and attempt counts of due candidates.
type claimQuery struct {
	sql  string
	args []any
}

// ClaimRealtimeDeliveries claims a batch of due realtime deliveries for one channel, at most limit rows.
//
// Deliberately claims **per channel** instead of "claim a global batch then pick what to
// send": the rate-limit gate is maintained per channel inside the delivery engine, and
// only by knowing how many this channel can still send this round before claiming exactly
// that many rows does rate limiting avoid consuming retry attempts. If reversed — claim
// first, drop later — rows blocked by the rate limit would already have been counted once
// in attempts, the 3-attempt budget would burn on pure waiting, and they would end up failed.
//
// The condition includes "sending rows whose lease has expired" — that is where crash
// self-healing lands. lease must be significantly larger than the worst-case duration of a
// single delivery (the channel HTTP client times out at 15s), otherwise the same row would
// be delivered by two dispatchers at once. Disabled channels are also blocked here:
// disabling already marked existing deliveries as skipped, and this extra guard catches
// stragglers when disable races with a claim.
func (d *DB) ClaimRealtimeDeliveries(ctx context.Context, channelID int64, limit int, lease time.Duration) ([]*NotificationDelivery, error) {
	if limit <= 0 {
		return nil, nil
	}
	return d.claimDeliveries(ctx, lease, claimQuery{
		sql: `SELECT dd.id, dd.attempts FROM notification_deliveries dd
JOIN notification_channels c ON c.id = dd.channel_id
WHERE dd.channel_id = $1 AND dd.state IN ($2,$3) AND dd.next_attempt_at <= now()
  AND c.enabled AND c.mode = $4
ORDER BY dd.next_attempt_at, dd.id
FOR UPDATE OF dd SKIP LOCKED
LIMIT $5`,
		args: []any{channelID, NotifyStatePending, NotifyStateSending, NotifyModeRealtime, limit},
	}, nil)
}

// DigestBatchDue is a read-only preflight so idle ticks don't lock a batch.
// A live lease or a retry in backoff cannot start a new digest. The claim
// rechecks the age under lock, since another dispatcher can get there first.
func (d *DB) DigestBatchDue(ctx context.Context, channelID int64, minAge time.Duration) (bool, error) {
	var due bool
	err := d.QueryRowContext(ctx, `SELECT EXISTS (
  SELECT 1 FROM notification_deliveries d
  JOIN notification_channels c ON c.id = d.channel_id
  WHERE d.channel_id = $1 AND d.state IN ($2,$3) AND d.next_attempt_at <= now()
    AND c.enabled AND c.mode = $4
    AND d.created_at <= now() - make_interval(secs => $5)
)`, channelID, NotifyStatePending, NotifyStateSending, NotifyModeDigest, minAge.Seconds()).Scan(&due)
	return due, err
}

// ClaimDigestBatch claims eligible deliveries without waiting for a digest period.
func (d *DB) ClaimDigestBatch(ctx context.Context, channelID int64, limit int, lease time.Duration) ([]*NotificationDelivery, error) {
	return d.ClaimDueDigestBatch(ctx, channelID, limit, lease, 0)
}

// ClaimDueDigestBatch includes fresh deliveries only if a claimable delivery
// in this batch has reached minAge. Exhausted leases still go to claimDeliveries
// for retirement, but cannot make a fresh batch due.
//
// All deliveries in one batch share a batch_id, using the smallest id in the set as the
// batch number (stable, readable, no extra sequence needed). Retries use COALESCE to keep
// the original batch number, so "these N went out together" stays true across retries.
//
// Prioritize rows that have reached minAge before applying the limit. Concurrent
// transactions can give an older delivery a larger ID. Return the batch in ID order.
func (d *DB) ClaimDueDigestBatch(ctx context.Context, channelID int64, limit int, lease, minAge time.Duration) ([]*NotificationDelivery, error) {
	if limit <= 0 {
		return nil, nil
	}
	// limit is a **memory bound**; the caller passes MaxDigestBatchSize. Clamp again here
	// in case the caller passes something larger.
	//
	// Deliberately does not accept a "rate-limit allowance" as the batch size: rate limiting
	// counts messages — one batch sends one message and consumes one token, deducted by
	// takeTokens in the server layer — a different dimension from "how many findings fit in
	// one batch". There was once an attempt to make rate_per_min apply to digest by passing
	// the per-round request budget in as the batch size; the result was a rate=20/min channel
	// packing only 1 finding per batch, degrading digest into realtime pushes with digest
	// wording. To change rate limiting, change takeTokens' want; do not touch this.
	if limit > MaxDigestBatchSize {
		limit = MaxDigestBatchSize
	}
	out, err := d.claimDeliveries(ctx, lease, claimQuery{
		sql: `WITH candidates AS (
  SELECT dd.id, dd.attempts, dd.created_at <= now() - make_interval(secs => $7) AS mature
  FROM notification_deliveries dd
  JOIN notification_channels c ON c.id = dd.channel_id
  WHERE dd.channel_id = $1 AND dd.state IN ($2,$3) AND dd.next_attempt_at <= now()
    AND c.enabled AND c.mode = $4
  ORDER BY mature DESC, dd.id
  FOR UPDATE OF dd SKIP LOCKED
  LIMIT $5
)
SELECT id, attempts FROM candidates
WHERE attempts >= $6 OR EXISTS (
  SELECT 1 FROM candidates
  WHERE attempts < $6 AND mature
)
ORDER BY id`,
		args: []any{channelID, NotifyStatePending, NotifyStateSending, NotifyModeDigest, limit, MaxNotifyAttempts, minAge.Seconds()},
	}, func(tx *sql.Tx, ids []int64) error {
		batchID := ids[0]
		for _, id := range ids {
			if id < batchID {
				batchID = id
			}
		}
		ph, idArgs := placeholders(2, ids)
		_, err := tx.ExecContext(ctx, `UPDATE notification_deliveries SET batch_id = COALESCE(batch_id, $1)
WHERE id IN (`+ph+`)`, append([]any{batchID}, idArgs...)...)
		return err
	})
	return out, err
}

// claimDeliveries performs "select + set sending with extended lease + read full rows",
// all in one transaction. postClaim is an optional extra step (digest batches use it to write batch_id).
func (d *DB) claimDeliveries(ctx context.Context, lease time.Duration, cq claimQuery, postClaim func(*sql.Tx, []int64) error) ([]*NotificationDelivery, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after a successful commit

	ids, exhausted, err := selectForClaim(ctx, tx, cq.sql, cq.args...)
	if err != nil {
		return nil, err
	}
	// A worker can exit after the final claim without reporting the outcome.
	// Retire those rows under the claim locks, before assigning a digest batch.
	if len(exhausted) > 0 {
		const reason = "Delivery attempt limit reached without confirmation. Check the destination before resending."
		if _, err := tx.ExecContext(ctx, `UPDATE notification_deliveries SET state=$1, last_error=$2
WHERE id=ANY($3::bigint[])`, NotifyStateFailed, reason, exhausted); err != nil {
			return nil, err
		}
	}
	if len(ids) == 0 {
		return nil, tx.Commit()
	}
	// Set sending and push next_attempt_at into the future: that future moment is the lease
	// expiry, so "lease not expired" and "not yet retry time" share one condition expression
	// and no extra column is needed.
	ph, idArgs := placeholders(3, ids)
	if _, err := tx.ExecContext(ctx, `UPDATE notification_deliveries
SET state=$1, attempts=attempts+1, next_attempt_at=now()+make_interval(secs => $2)
WHERE id IN (`+ph+`)`,
		append([]any{NotifyStateSending, lease.Seconds()}, idArgs...)...); err != nil {
		return nil, err
	}
	if postClaim != nil {
		if err := postClaim(tx, ids); err != nil {
			return nil, err
		}
	}
	out, err := loadDeliveriesTx(ctx, tx, ids)
	if err != nil {
		return nil, err
	}
	return out, tx.Commit()
}

func selectForClaim(ctx context.Context, tx *sql.Tx, query string, args ...any) (ids, exhausted []int64, err error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var attempts int
		if err := rows.Scan(&id, &attempts); err != nil {
			return nil, nil, err
		}
		if attempts >= MaxNotifyAttempts {
			exhausted = append(exhausted, id)
			continue
		}
		ids = append(ids, id)
	}
	return ids, exhausted, rows.Err()
}

func loadDeliveriesTx(ctx context.Context, tx *sql.Tx, ids []int64) ([]*NotificationDelivery, error) {
	ph, args := placeholders(1, ids)
	rows, err := tx.QueryContext(ctx, joinedDeliveryQuery+` WHERE d.id IN (`+ph+`) ORDER BY d.id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*NotificationDelivery{}
	for rows.Next() {
		dl, err := scanNotificationDelivery(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, dl)
	}
	return out, rows.Err()
}

// Results apply only to the claim that produced them. One claim sets the same
// next_attempt_at on every row (PostgreSQL now() is stable in a transaction).
// A late result must not overwrite a manual resend or a subsequent claim.
//
// CompleteDeliveries records the sent prefix and refunds the unsent tail of a
// segmented digest in one statement. A crash cannot commit just the prefix.
// note is kept with the sent rows, for a message some recipients did not get.
func (d *DB) CompleteDeliveries(ctx context.Context, ids []int64, leaseUntil time.Time, delivered int, note string) error {
	if delivered <= 0 || delivered > len(ids) {
		return fmt.Errorf("invalid delivered count %d for %d deliveries", delivered, len(ids))
	}
	reason := ""
	if delivered < len(ids) {
		reason = fmt.Sprintf("this message reached the channel length limit; only the first %d entries were delivered, the rest are left for the next batch", delivered)
	}
	_, err := d.ExecContext(ctx, `UPDATE notification_deliveries d
SET state = CASE WHEN item.pos <= $2 THEN $3 ELSE $4 END,
    sent_at = CASE WHEN item.pos <= $2 THEN now() ELSE NULL END,
    last_error = CASE WHEN item.pos <= $2 THEN $8 ELSE $5 END,
    attempts = CASE WHEN item.pos <= $2 THEN d.attempts ELSE GREATEST(d.attempts-1, 0) END,
    next_attempt_at = CASE WHEN item.pos <= $2 THEN d.next_attempt_at ELSE now() END
FROM unnest($1::bigint[]) WITH ORDINALITY AS item(id, pos)
WHERE d.id=item.id AND d.state=$6 AND d.next_attempt_at=$7`,
		ids, delivered, NotifyStateSent, NotifyStatePending, reason, NotifyStateSending, leaseUntil, truncateNotifyError(note))
	return err
}

// RescheduleDeliveries returns a batch of deliveries to pending and pushes back their retry time.
func (d *DB) RescheduleDeliveries(ctx context.Context, ids []int64, leaseUntil time.Time, delay time.Duration, errMsg string) error {
	_, err := d.ExecContext(ctx, `UPDATE notification_deliveries
SET state=$1, next_attempt_at=now()+make_interval(secs => $2), last_error=$3
WHERE id=ANY($4::bigint[]) AND state=$5 AND next_attempt_at=$6`,
		NotifyStatePending, delay.Seconds(), truncateNotifyError(errMsg), ids, NotifyStateSending, leaseUntil)
	return err
}

// FailDeliveries marks a batch of deliveries as permanently failed, awaiting manual resend in the delivery history.
func (d *DB) FailDeliveries(ctx context.Context, ids []int64, leaseUntil time.Time, errMsg string) error {
	_, err := d.ExecContext(ctx, `UPDATE notification_deliveries SET state=$1, last_error=$2
WHERE id=ANY($3::bigint[]) AND state=$4 AND next_attempt_at=$5`,
		NotifyStateFailed, truncateNotifyError(errMsg), ids, NotifyStateSending, leaseUntil)
	return err
}

// RetryNotificationDelivery manually resends one delivery: reset to pending, zero the
// retry counter, make it due immediately. Zeroing the counter is deliberate — a human
// clicking "resend" means the cause of the earlier failures has been handled, and there
// is no reason to keep limiting it by the old count.
func (d *DB) RetryNotificationDelivery(ctx context.Context, id int64) error {
	res, err := d.ExecContext(ctx, `UPDATE notification_deliveries
SET state=$2, attempts=0, next_attempt_at=now(), last_error=''
WHERE id=$1 AND state IN ($3,$4)`, id, NotifyStatePending, NotifyStateFailed, NotifyStateSkipped)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("delivery %d does not exist or its current state does not allow resending", id)
	}
	return nil
}

// NotificationDeliveryFilter is the query condition for delivery history.
type NotificationDeliveryFilter struct {
	ChannelID int64
	State     string
	EventKind string
}

func (f NotificationDeliveryFilter) where() (string, []any) {
	var conds []string
	var args []any
	if f.ChannelID > 0 {
		args = append(args, f.ChannelID)
		conds = append(conds, fmt.Sprintf("d.channel_id=$%d", len(args)))
	}
	if f.State != "" {
		args = append(args, f.State)
		conds = append(conds, fmt.Sprintf("d.state=$%d", len(args)))
	}
	if f.EventKind != "" {
		args = append(args, f.EventKind)
		conds = append(conds, fmt.Sprintf("e.kind=$%d", len(args)))
	}
	if len(conds) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

// ListNotificationDeliveries returns delivery history paginated, newest first.
func (d *DB) ListNotificationDeliveries(ctx context.Context, f NotificationDeliveryFilter, page, pageSize int) ([]*NotificationDelivery, int, error) {
	if page < 1 {
		page = 1
	}
	if pageSize <= 0 || pageSize > 200 {
		pageSize = 50
	}
	where, args := f.where()

	var total int
	if err := d.QueryRowContext(ctx, `SELECT count(*) FROM notification_deliveries d
JOIN notification_events e ON e.id = d.event_id`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	q := fmt.Sprintf("%s%s ORDER BY d.id DESC LIMIT $%d OFFSET $%d",
		joinedDeliveryQuery, where, len(args)+1, len(args)+2)
	rows, err := d.QueryContext(ctx, q, append(args, pageSize, (page-1)*pageSize)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []*NotificationDelivery{}
	for rows.Next() {
		dl, err := scanNotificationDelivery(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, dl)
	}
	return out, total, rows.Err()
}

// truncateNotifyError truncates an error message to the length the column accepts.
// Channel response bodies can be very long (especially when a generic webhook hits a
// self-hosted service); not truncating would bloat the history list payload.
//
// It also cleans text PostgreSQL refuses (NUL, invalid UTF-8), such as a response
// body in another encoding: a result that cannot be stored leaves the delivery
// unfinished, and it is sent again.
func truncateNotifyError(msg string) string {
	const max = 500
	msg = utf8Clean(msg)
	if len(msg) <= max {
		return msg
	}
	// Back off to a character boundary so we do not leave half a UTF-8 character for the frontend to render as mojibake.
	cut := max
	for cut > 0 && !isUTF8Start(msg[cut]) {
		cut--
	}
	return msg[:cut] + "…"
}

func isUTF8Start(b byte) bool { return b&0xC0 != 0x80 }

// placeholders generates $n placeholder strings starting at start plus the matching
// args, for use in IN (...). E.g. start=3, ids=[7,8] → "$3,$4", [7,8].
func placeholders(start int, ids []int64) (string, []any) {
	ph := make([]string, 0, len(ids))
	args := make([]any, 0, len(ids))
	for i, id := range ids {
		ph = append(ph, fmt.Sprintf("$%d", start+i))
		args = append(args, id)
	}
	return strings.Join(ph, ","), args
}
