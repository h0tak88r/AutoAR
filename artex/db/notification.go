package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/Autumn-27/artex/notify"
)

// This file is the channel configuration and event layer for IM delivery. Claiming
// delivery jobs and their state transitions live in db/notification_delivery.go.
//
// Two invariants — preserve them when changing this file:
//
//  1. The transaction that writes a finding (RecordFindingTx) only calls
//     InsertNotificationEventTx for one blind insert; it reads no notification
//     tables and runs no filter matching. Any read introduced here could pollute
//     or even abort the finding-write transaction because of a misconfigured
//     user filter.
//  2. Filter matching never fails: malformed config is treated as a "hit" (see
//     notify.Match). Better to over-deliver than to miss a delivery.

// ErrNotificationChannelNotFound indicates the channel does not exist.
var ErrNotificationChannelNotFound = errors.New("notification channel does not exist")

// Delivery states.
const (
	NotifyStatePending = "pending" // awaiting send
	NotifyStateSending = "sending" // claimed by a dispatcher; lease not yet expired
	NotifyStateSent    = "sent"    // delivered
	NotifyStateFailed  = "failed"  // retries exhausted or permanent failure; manual resend allowed
	NotifyStateSkipped = "skipped" // channel disabled; will not be sent
)

// Delivery modes.
const (
	NotifyModeRealtime = "realtime"
	NotifyModeDigest   = "digest"
)

// ValidNotifyMode whitelist-validates a delivery mode (same rationale as
// findings.status: no DB CHECK, so future extension stays easy).
func ValidNotifyMode(m string) bool {
	return m == NotifyModeRealtime || m == NotifyModeDigest
}

// NotificationChannel is one channel instance configuration. Config and Filter
// keep their raw JSON; parsing is left to the notify package — the db layer does
// not understand their fields.
type NotificationChannel struct {
	ID     int64           `json:"id"`
	Name   string          `json:"name"`
	Kind   string          `json:"kind"`
	Mode   string          `json:"mode"`
	Config json.RawMessage `json:"config"`
	Filter json.RawMessage `json:"filter"`
	// Enabled is a pointer to distinguish "field not sent" from "explicitly false" —
	// the frontend toggle control only submits changed fields.
	Enabled    *bool     `json:"enabled,omitempty"`
	RatePerMin int       `json:"rate_per_min"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// IsEnabled reports whether the channel is enabled; a nil Enabled (not loaded) is treated as enabled.
func (c *NotificationChannel) IsEnabled() bool { return c.Enabled == nil || *c.Enabled }

// NotificationEvent is one event fact.
type NotificationEvent struct {
	ID        int64           `json:"id"`
	Kind      string          `json:"kind"`
	FindingID int64           `json:"finding_id"`
	Snapshot  json.RawMessage `json:"snapshot"`
	CreatedAt time.Time       `json:"created_at"`
}

const notificationChannelCols = `id, name, kind, enabled, config, mode, filter, rate_per_min, created_at, updated_at`

func scanNotificationChannel(sc interface{ Scan(...any) error }) (*NotificationChannel, error) {
	var c NotificationChannel
	var enabled bool
	if err := sc.Scan(&c.ID, &c.Name, &c.Kind, &enabled, &c.Config, &c.Mode, &c.Filter, &c.RatePerMin, &c.CreatedAt, &c.UpdatedAt); err != nil {
		return nil, err
	}
	cfg, err := openSecret(colNotifConfig, string(c.Config))
	if err != nil {
		return nil, err
	}
	c.Config = json.RawMessage(cfg)
	c.Enabled = &enabled
	return &c, nil
}

// ListNotificationChannels returns all channel instances, enabled ones first,
// then by id. Sorting in SQL keeps the UI and the dispatcher on the same stable order.
func (d *DB) ListNotificationChannels(ctx context.Context) ([]*NotificationChannel, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+notificationChannelCols+` FROM notification_channels
ORDER BY enabled DESC, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*NotificationChannel{}
	for rows.Next() {
		c, err := scanNotificationChannel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// NotificationChannelByID fetches a single channel.
func (d *DB) NotificationChannelByID(ctx context.Context, id int64) (*NotificationChannel, error) {
	row := d.QueryRowContext(ctx, `SELECT `+notificationChannelCols+` FROM notification_channels WHERE id=$1`, id)
	c, err := scanNotificationChannel(row)
	if err == sql.ErrNoRows {
		return nil, ErrNotificationChannelNotFound
	}
	return c, err
}

// SaveNotificationChannel creates or updates a channel.
//
// On update only fields explicitly given by the caller (non-nil / non-empty) are
// overwritten, so the frontend can submit a partially edited drawer form without
// echoing back config fields it never displayed — echoing them back is exactly
// how "a masked value overwrote the real secret" accidents happen.
func (d *DB) SaveNotificationChannel(ctx context.Context, c *NotificationChannel) (int64, error) {
	if c.Mode == "" {
		c.Mode = NotifyModeRealtime
	}
	// Deliberately **no** special-casing of 0 here: 0 is a valid configuration meaning "no rate limit".
	//
	// This used to be `if c.RatePerMin <= 0 { c.RatePerMin = default }`, meant as "give a
	// safe default when unspecified", but that also swallowed "explicitly set to 0" — the docs,
	// the UI hint, and takeTokens all interpret 0 as unlimited, while this layer alone silently
	// changed it to 20 (DingTalk/WeCom/Telegram) or 100 (Feishu). Operators thought they had
	// lifted the limit while actually being capped at 20/min with no hint at all.
	//
	// Only the caller knows the difference between "unspecified" and "explicit 0" (field absent
	// vs explicitly 0 in the request body), so the default is filled by the server layer when
	// the field is absent; see notifyCreateChannel.
	if c.RatePerMin < 0 {
		return 0, errors.New("rate limit must not be negative")
	}
	if c.Config == nil {
		c.Config = json.RawMessage(`{}`)
	}
	if c.Filter == nil {
		c.Filter = json.RawMessage(`{}`)
	}
	cfg, err := sealSecret(colNotifConfig, string(c.Config))
	if err != nil {
		return 0, err
	}
	enabled := c.IsEnabled()

	if c.ID == 0 {
		var id int64
		err := d.QueryRowContext(ctx, `INSERT INTO notification_channels(name,kind,enabled,config,mode,filter,rate_per_min)
VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id`,
			c.Name, c.Kind, enabled, string(cfg), c.Mode, string(c.Filter), c.RatePerMin).Scan(&id)
		return id, err
	}
	res, err := d.ExecContext(ctx, `UPDATE notification_channels
SET name=$2, kind=$3, enabled=$4, config=$5, mode=$6, filter=$7, rate_per_min=$8
WHERE id=$1`,
		c.ID, c.Name, c.Kind, enabled, string(cfg), c.Mode, string(c.Filter), c.RatePerMin)
	if err != nil {
		return 0, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return 0, ErrNotificationChannelNotFound
	}
	return c.ID, nil
}

// SetNotificationChannelEnabled toggles a channel on/off.
//
// Disabling a channel also marks its undelivered deliveries as skipped: otherwise
// re-enabling would suddenly emit a batch of old findings "backlogged while disabled",
// long stale and easily misread as new.
func (d *DB) SetNotificationChannelEnabled(ctx context.Context, id int64, enabled bool) error {
	return d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE notification_channels SET enabled=$2 WHERE id=$1`, id, enabled)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotificationChannelNotFound
		}
		if !enabled {
			if _, err := tx.ExecContext(ctx, `UPDATE notification_deliveries SET state=$2, last_error=$3
WHERE channel_id=$1 AND state IN ($4,$5)`,
				id, NotifyStateSkipped, "channel disabled", NotifyStatePending, NotifyStateSending); err != nil {
				return err
			}
		}
		return nil
	})
}

// DeleteNotificationChannel deletes a channel. Its delivery history is removed by
// the foreign-key cascade (with the channel config gone, the history is uninterpretable).
func (d *DB) DeleteNotificationChannel(ctx context.Context, id int64) error {
	res, err := d.ExecContext(ctx, `DELETE FROM notification_channels WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotificationChannelNotFound
	}
	return nil
}

// RecordNotificationEventTx makes a **best-effort** write of one delivery event
// inside the caller's transaction.
//
// This is the only notification-related change on the finding-write path: one INSERT,
// reading no tables, knowing no channels, running no filters. Committing the transaction
// guarantees "finding persisted" and "delivery job exists" are atomically consistent —
// there is no window where the commit succeeds but the message was never queued and is lost forever.
//
// Two key design points, neither written casually:
//
//  1. **Why a SAVEPOINT**: in PostgreSQL, any statement error inside a transaction puts the
//     whole transaction into the aborted state, and every later statement (including COMMIT)
//     fails. So "ignore this INSERT's error and let the caller commit anyway" is impossible
//     in PG — unless a savepoint isolates the error to this one statement. Without a
//     savepoint, the only remaining option is rolling back the whole transaction.
//
//  2. **Why rolling back everything is wrong**: delivery is a convenience feature; the finding
//     record is the product itself. A problem in a notification table (an unmigrated old
//     database, a transient disk fault) must not keep a high-severity finding out of the
//     database. So this isolates the error, logs it, and returns false, letting the finding
//     write commit as usual — at the cost of losing this one delivery.
//     Returning bool instead of error is deliberate: callers must not treat it as an error
//     that affects whether the write succeeds.
func RecordNotificationEventTx(ctx context.Context, tx *sql.Tx, kind string, findingID int64, snap notify.Snapshot) bool {
	raw, err := json.Marshal(snap)
	if err != nil {
		slog.Error("[notify] failed to serialize delivery event", "finding", findingID, "err", err)
		return false
	}
	if _, err := tx.ExecContext(ctx, `SAVEPOINT notify_event`); err != nil {
		slog.Error("[notify] failed to create savepoint", "finding", findingID, "err", err)
		return false
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO notification_events(kind,finding_id,snapshot) VALUES($1,$2,$3)`,
		kind, findingID, string(raw)); err != nil {
		slog.Error("[notify] failed to write delivery event (finding record unaffected)", "finding", findingID, "err", err)
		// Roll back to the savepoint, rescuing the transaction from the aborted state.
		if _, rbErr := tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT notify_event`); rbErr != nil {
			slog.Error("[notify] failed to roll back to savepoint", "finding", findingID, "err", rbErr)
		}
		return false
	}
	// Release the savepoint so a long transaction does not accumulate useless savepoints.
	_, _ = tx.ExecContext(ctx, `RELEASE SAVEPOINT notify_event`)
	return true
}

// AddNotificationEvent is the standalone-transaction version of InsertNotificationEventTx,
// for call sites not already inside a transaction (e.g. a channel's "send test message",
// which has no real finding).
func (d *DB) AddNotificationEvent(ctx context.Context, kind string, findingID int64, snap notify.Snapshot) (int64, error) {
	raw, err := json.Marshal(snap)
	if err != nil {
		return 0, fmt.Errorf("failed to serialize notification event snapshot: %w", err)
	}
	var id int64
	err = d.QueryRowContext(ctx, `INSERT INTO notification_events(kind,finding_id,snapshot) VALUES($1,$2,$3) RETURNING id`,
		kind, findingID, string(raw)).Scan(&id)
	return id, err
}

// FanOutPendingEvents expands not-yet-dispatched finding events into delivery jobs
// for the currently enabled channels, returning the number of events processed and
// deliveries created in this round.
//
// The whole round runs in one transaction: events are claimed with FOR UPDATE SKIP
// LOCKED, so concurrent processes each claim distinct rows (the archive queue claim
// uses the same technique; see completeNextArchiveJob in db/task_archives.go).
//
// Filter matching is deliberately done on the Go side rather than in SQL: a channel's
// filter is a JSONB of optional fields, expressing six combination matches in SQL would
// be unmaintainable, and the channel count is "a handful configured by hand", so loading
// them all and comparing in memory is both faster and easier to test.
//
// Events that hit no channel are still marked fanned_out — otherwise they would stay in
// the undispatched set forever, rescanned on every tick.
func (d *DB) FanOutPendingEvents(ctx context.Context, limit int) (eventCount, deliveryCount int, err error) {
	if limit <= 0 {
		limit = 200
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after a successful commit

	channels, err := listEnabledNotificationChannelsTx(ctx, tx)
	if err != nil {
		return 0, 0, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, kind, finding_id, snapshot FROM notification_events
WHERE NOT fanned_out ORDER BY id FOR UPDATE SKIP LOCKED LIMIT $1`, limit)
	if err != nil {
		return 0, 0, err
	}
	var (
		events      []NotificationEvent
		parsedSnaps []notify.Snapshot
	)
	for rows.Next() {
		var ev NotificationEvent
		if err := rows.Scan(&ev.ID, &ev.Kind, &ev.FindingID, &ev.Snapshot); err != nil {
			rows.Close()
			return 0, 0, err
		}
		var snap notify.Snapshot
		// The snapshot was written by us, so it must parse in theory; a parse failure does not
		// block the delivery flow, but this event will be skipped by every filtered channel
		// because all its fields are empty — better to drop one delivery than to let one bad
		// row jam the whole queue.
		_ = json.Unmarshal(ev.Snapshot, &snap)
		// kind follows the row value: the copy inside the snapshot is for rendering and may
		// have been written by an old version.
		snap.Kind = ev.Kind
		// Pending events can outlive the version that wrote them. Normalize their
		// severity before filter matching so legacy "moderate" snapshots follow
		// the same canonical medium thresholds as newly created findings.
		snap.Severity = NormalizeSeverity(snap.Severity)
		events = append(events, ev)
		parsedSnaps = append(parsedSnaps, snap)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, 0, err
	}
	if len(events) == 0 {
		return 0, 0, tx.Commit()
	}

	type pending struct {
		eventID   int64
		channelID int64
	}
	var toInsert []pending
	for i, snap := range parsedSnaps {
		for _, ch := range channels {
			if !notify.Match(notify.ParseFilter(ch.Filter), snap) {
				continue
			}
			toInsert = append(toInsert, pending{eventID: events[i].ID, channelID: ch.ID})
		}
	}
	if len(toInsert) > 0 {
		var (
			vals []string
			args []any
		)
		for _, p := range toInsert {
			vals = append(vals, fmt.Sprintf("($%d,$%d)", len(args)+1, len(args)+2))
			args = append(args, p.eventID, p.channelID)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO notification_deliveries(event_id,channel_id) VALUES `+strings.Join(vals, ","), args...); err != nil {
			return 0, 0, err
		}
	}

	// Mark this round's events as dispatched. Events that hit no channel are marked too (see the function comment).
	ids := make([]string, 0, len(events))
	markArgs := make([]any, 0, len(events))
	for _, ev := range events {
		markArgs = append(markArgs, ev.ID)
		ids = append(ids, fmt.Sprintf("$%d", len(markArgs)))
	}
	if _, err := tx.ExecContext(ctx, `UPDATE notification_events SET fanned_out=true WHERE id IN (`+strings.Join(ids, ",")+`)`, markArgs...); err != nil {
		return 0, 0, err
	}
	return len(events), len(toInsert), tx.Commit()
}

// listEnabledNotificationChannelsTx fetches enabled channels inside a transaction.
// There are very few, so no pagination and no cache — a cache would introduce the
// extra timing question of "when does a config change take effect".
func listEnabledNotificationChannelsTx(ctx context.Context, tx *sql.Tx) ([]*NotificationChannel, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, name, kind, config, mode, filter, rate_per_min
FROM notification_channels WHERE enabled ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*NotificationChannel{}
	for rows.Next() {
		var c NotificationChannel
		if err := rows.Scan(&c.ID, &c.Name, &c.Kind, &c.Config, &c.Mode, &c.Filter, &c.RatePerMin); err != nil {
			return nil, err
		}
		cfg, err := openSecret(colNotifConfig, string(c.Config))
		if err != nil {
			return nil, err
		}
		c.Config = json.RawMessage(cfg)
		out = append(out, &c)
	}
	return out, rows.Err()
}

// NotificationAssetNames resolves asset ids into short display names for push messages.
//
// The return order matches the input and may be shorter (nonexistent ids are skipped).
// Preserving input order keeps the asset order of one finding's message stable across
// multiple deliveries — otherwise a retried message with reordered assets would be
// misread as "the assets changed".
func (d *DB) NotificationAssetNames(ctx context.Context, ids []int64) ([]string, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	ph, args := placeholders(1, ids)
	rows, err := d.QueryContext(ctx, `SELECT id, type, domain, ip, url, app_name, bundle_id FROM assets WHERE id IN (`+ph+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	labels := map[int64]string{}
	for rows.Next() {
		var (
			id                int64
			typ               string
			domain, ip, url   sql.NullString
			appName, bundleID sql.NullString
		)
		if err := rows.Scan(&id, &typ, &domain, &ip, &url, &appName, &bundleID); err != nil {
			return nil, err
		}
		labels[id] = assetDisplayName(typ, domain.String, ip.String, url.String, appName.String, bundleID.String)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(ids))
	seen := map[int64]bool{}
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		if label, ok := labels[id]; ok && label != "" {
			out = append(out, label)
		}
	}
	return out, nil
}

// assetDisplayName picks the most recognizable identifier for an asset type.
// It falls back to an empty string and lets the caller decide how to present an asset
// whose name cannot be resolved — this function does not invent placeholders, otherwise
// noise like "asset#42" would slip into push messages and readers would think it is a real domain.
func assetDisplayName(typ, domain, ip, url, appName, bundleID string) string {
	pick := func(vals ...string) string {
		for _, v := range vals {
			if strings.TrimSpace(v) != "" {
				return v
			}
		}
		return ""
	}
	switch typ {
	case "root_domain", "subdomain":
		return domain
	case "ip":
		return ip
	case "app":
		return pick(appName, bundleID)
	case "service", "endpoint":
		return pick(url, domain, ip)
	default:
		return pick(domain, ip, url, appName)
	}
}

// SetFindingStatusWithNotify updates a finding's disposition status and registers one
// status-change delivery event in the same transaction.
//
// Returns from=the status before the change; found=whether the finding exists;
// notified=whether the event was registered successfully.
//
// Three deliberate behaviors:
//   - No event is registered when the status did not actually change. A frontend drawer
//     resubmitting the same value, or an automation script replaying idempotently, must
//     not produce push noise.
//   - When the finding does not exist, return found=false with no writes at all; the
//     caller translates that into a 404.
//   - A failed event registration does not affect the status update (see the savepoint
//     notes on RecordNotificationEventTx), so when notified=false the status change has
//     already succeeded and the caller must not report an error for it.
func (d *DB) SetFindingStatusWithNotify(ctx context.Context, id int64, status string) (from string, found bool, notified bool, err error) {
	return d.PatchFinding(ctx, id, FindingPatch{Status: &status})
}

// FindingStatusBatchResult is one id's outcome in a bulk status update.
type FindingStatusBatchResult struct {
	ID       int64  `json:"id"`
	From     string `json:"from,omitempty"`
	Found    bool   `json:"found"`
	Changed  bool   `json:"changed"`
	Notified bool   `json:"notified"`
}

// SetFindingStatusesWithNotify updates several findings to the same status in one
// transaction. It returns a result per id, so an unknown id is reported as
// found=false instead of hiding the others; a database error rolls the whole
// batch back. Notification semantics stay identical to the single-row path: one
// delivery event per finding whose status actually changed, none for a no-op.
func (d *DB) SetFindingStatusesWithNotify(ctx context.Context, ids []int64, status string) ([]FindingStatusBatchResult, error) {
	return d.setFindingStatusesWithNotify(ctx, ids, status, nil)
}

// SetFindingStatusesWithNotifyForTasks is the task-bound tool path. Every
// existing finding in the batch must be owned by one of taskIDs; the ownership
// checks and updates share one transaction, so a foreign id rolls back the
// whole request. Missing ids retain the ordinary found=false batch result.
func (d *DB) SetFindingStatusesWithNotifyForTasks(ctx context.Context, ids []int64, status string, taskIDs []int64) ([]FindingStatusBatchResult, error) {
	if len(taskIDs) == 0 {
		return nil, errors.New("at least one task scope is required")
	}
	return d.setFindingStatusesWithNotify(ctx, ids, status, taskIDs)
}

func (d *DB) setFindingStatusesWithNotify(ctx context.Context, ids []int64, status string, taskIDs []int64) ([]FindingStatusBatchResult, error) {
	out := make([]FindingStatusBatchResult, 0, len(ids))
	err := d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		changedIDs := make([]int64, 0, len(ids))
		for _, id := range ids {
			if len(taskIDs) > 0 {
				var owner sql.NullInt64
				err := tx.QueryRowContext(ctx, `SELECT task_id FROM findings WHERE id=$1 FOR UPDATE`, id).Scan(&owner)
				if errors.Is(err, sql.ErrNoRows) {
					out = append(out, FindingStatusBatchResult{ID: id})
					continue
				}
				if err != nil {
					return err
				}
				if !owner.Valid || !slices.Contains(taskIDs, owner.Int64) {
					return fmt.Errorf("finding %d belongs to another task", id)
				}
			}
			from, found, changed, notified, err := setFindingStatusTx(ctx, tx, id, status, d.decoyTrafficChecker())
			if err != nil {
				return err
			}
			if changed {
				changedIDs = append(changedIDs, id)
			}
			out = append(out, FindingStatusBatchResult{ID: id, From: from, Found: found, Changed: changed, Notified: notified})
		}
		return syncLessonsForFindingsTx(ctx, tx, changedIDs)
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// GoalInvalidatingFindingStatuses is the single source of truth for finding
// triage statuses that mean "not a valid vulnerability" and therefore cannot
// prove or keep a goal met (#269). Both db goal-reopen logic and agent
// prove_goal checks use this list so they cannot drift.
//
// FindingRiskAccepted is deliberately excluded: it represents a real finding
// whose risk is accepted, not an invalid one, so it may prove a goal and must
// never reopen one.
var GoalInvalidatingFindingStatuses = []string{
	FindingFalsePositive,
	FindingDuplicate,
	FindingIgnored,
}

// FindingStatusInvalidatesGoal reports whether a finding disposition means the
// finding is not a valid vulnerability and therefore cannot prove or keep a
// goal met.
func FindingStatusInvalidatesGoal(status string) bool {
	s := strings.ToLower(strings.TrimSpace(status))
	return slices.Contains(GoalInvalidatingFindingStatuses, s)
}

// reopenGoalsProvedByNodeTx resets any goal node proved by nodeID back to
// open inside the caller's transaction, unless an eligible proof still
// holds that goal. Candidates include goals closed through a capability:
// prove_goal records only the capability's proves edge, and the validated
// finding sits in the capability's proving_ids, so withdrawal of that
// finding must resolve through the capability to reach the goal.
//
// Eligibility mirrors prove_goal's fresh verification as closely as stored
// state allows. A finding counts only when its status is not in
// GoalInvalidatingFindingStatuses AND it still carries a proof-bearing
// binding (baseline is the normal control exchange and never proves) whose
// snapshot host matches one of the finding's linked assets (domain, IP,
// bound domains, service URL host, or a root_domain asset covering the
// host). A role-only check would let a historical edge hold a goal met on
// a baseline host-matching exchange plus proof traffic for another host,
// which fresh verification refuses. A fact counts only under the same
// provenance bar prove_goal applies: observed, with source and provenance
// paired (tool_output with recorded_activity, operator_input with
// operator_input), tied to a matching recorded activity of the same task,
// and with its evidence text verified against that activity (every quoted
// line in the tool result, or the summary contained in the operator
// quote). Quoted lines are trimmed and operator text is collapsed with
// the same Unicode whitespace set Go's strings.TrimSpace and
// strings.Fields use (spelled out explicitly, never the locale-dependent
// PostgreSQL whitespace class), so the fallback and fresh verification
// normalize identically. Stored labels alone never keep a goal met, so a fact the Agent
// never accepted as proof cannot substitute for a withdrawn finding.
// Capability facts count only when held and verified with at least one
// eligible proving finding or fact, never on their own observed
// confidence. Candidates are scoped to the goal's own exploration: a
// capability can record inherited (other-task) proving ids, but Agent
// proof requires a task-local proving node, so an inherited id never
// qualified here and withdrawing it must not reopen this goal; a local
// legacy proof in the same capability still reconciles. A bound traffic
// snapshot is the copied evidence record and stays authoritative for
// keeping a goal met after capture retention or deletion removes its
// source exchange (that preservation is deliberate); fresh prove_goal
// additionally requires the live exchange so unbound references cannot
// enter as proof. The withdrawn
// node itself is rechecked the same way, so a finding that still has a
// second host-matching proof keeps its goal met. All proves edges are
// preserved for history; only the goal state changes.
func reopenGoalsProvedByNodeTx(ctx context.Context, tx *sql.Tx, nodeID int64, decoyChecker DecoyTrafficChecker) error {
	// Lock the candidate goals in ascending id order first, the same order
	// CompleteTaskIfGoalsSettled locks goal rows, so a finding proving two
	// goals cannot deadlock completion against this reopen.
	rows, err := tx.QueryContext(ctx, `
		SELECT g.id
		FROM exploration_nodes g
		WHERE g.id IN (
			SELECT DISTINCT gg.id
			FROM exploration_nodes gg
			JOIN exploration_edges e ON e.dst_id = gg.id AND e.rel = $2
			JOIN exploration_nodes src ON src.id = e.src_id
			WHERE gg.kind = $3
			  AND gg.state = 'met'
			  AND src.exploration_id = gg.exploration_id
			  AND EXISTS (SELECT 1 FROM exploration_nodes withdrawn
			              WHERE withdrawn.id = $1
			                AND withdrawn.exploration_id = gg.exploration_id)
			  AND (src.id = $1
			    OR (src.kind = $4
			        AND src.payload->>'subtype' = $5
			        AND jsonb_typeof(src.payload->'proving_ids') = 'array'
			        AND src.payload->'proving_ids' @> to_jsonb($1))))
		ORDER BY g.id
		FOR UPDATE`, nodeID, RelProves, KindGoal, KindFact, FactSubtypeCapability)
	if err != nil {
		return err
	}
	var candidateIDs []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		candidateIDs = append(candidateIDs, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	if len(candidateIDs) == 0 {
		return nil
	}
	decoyOnlyNodeIDs, err := findDecoyOnlyFindingNodesTx(ctx, tx, candidateIDs, decoyChecker)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `
		WITH candidates AS (
			SELECT id, exploration_id
			FROM exploration_nodes
			WHERE id = ANY($1::bigint[])
			  AND kind = $3
			  AND state = 'met'
		),
		proof_srcs AS (
			SELECT pe.dst_id AS goal_id, c.exploration_id, src.id, src.kind, src.payload
			FROM exploration_edges pe
			JOIN candidates c ON c.id = pe.dst_id
			JOIN exploration_nodes src ON src.id = pe.src_id
				AND src.exploration_id = c.exploration_id
			WHERE pe.rel = $2
		),
		universe AS (
			SELECT goal_id, exploration_id, id, kind, payload, true AS direct FROM proof_srcs
			UNION
			SELECT cap.goal_id, cap.exploration_id, pn.id, pn.kind, pn.payload, false
			FROM proof_srcs cap
			JOIN exploration_nodes pn ON pn.id IN (
				SELECT elem::bigint
				FROM jsonb_array_elements_text(cap.payload->'proving_ids') elem
				WHERE elem ~ '^[0-9]+$')
				AND pn.exploration_id = cap.exploration_id
			WHERE cap.kind = $5
			  AND cap.payload->>'subtype' = $7
			  AND jsonb_typeof(cap.payload->'proving_ids') = 'array'
		),
		eligible_base AS (
			SELECT u.goal_id, u.id
			FROM universe u
			WHERE (u.kind = $4
				AND NOT (u.id = ANY(COALESCE($8::bigint[], '{}'::bigint[])))
				AND EXISTS (
					SELECT 1
					FROM findings f
					JOIN finding_traffic_bindings b ON b.finding_id = f.id
					JOIN traffic_evidence_snapshots s ON s.id = b.snapshot_id
					CROSS JOIN LATERAL (SELECT LOWER(BTRIM(REGEXP_REPLACE(
						SPLIT_PART(SPLIT_PART(SPLIT_PART(REGEXP_REPLACE(COALESCE(s.url, ''),
							'^[A-Za-z][A-Za-z0-9+.-]*://', ''), '/', 1), '?', 1), '#', 1),
						'^.*@', ''))) AS hostport) hp
					CROSS JOIN LATERAL (SELECT RTRIM(CASE WHEN LEFT(hp.hostport, 1) = '['
						THEN SPLIT_PART(SUBSTRING(hp.hostport FROM 2), ']', 1)
						ELSE SPLIT_PART(hp.hostport, ':', 1) END, '.') AS snap_host) sh
					WHERE f.node_id = u.id
					  AND NOT (LOWER(BTRIM(COALESCE(f.status, ''))) = ANY($6::text[]))
					  AND (LOWER(BTRIM(b.role)) IN ('proof', 'verification')
					       OR (LOWER(BTRIM(b.role)) = 'supporting'
					           AND NOT EXISTS (
					               SELECT 1 FROM finding_traffic_bindings b2
					               WHERE b2.finding_id = f.id
					                 AND LOWER(BTRIM(b2.role)) IN ('proof', 'verification')
					           )))
					  AND BTRIM(COALESCE(s.source_traffic_id, '')) <> ''
					  AND sh.snap_host <> ''
					  AND EXISTS (
						SELECT 1
						FROM assets a
						CROSS JOIN LATERAL (SELECT LOWER(BTRIM(REGEXP_REPLACE(
							SPLIT_PART(SPLIT_PART(SPLIT_PART(REGEXP_REPLACE(COALESCE(a.url, ''),
								'^[A-Za-z][A-Za-z0-9+.-]*://', ''), '/', 1), '?', 1), '#', 1),
							'^.*@', ''))) AS hostport) ahp
						CROSS JOIN LATERAL (SELECT RTRIM(CASE WHEN LEFT(ahp.hostport, 1) = '['
							THEN SPLIT_PART(SUBSTRING(ahp.hostport FROM 2), ']', 1)
							ELSE SPLIT_PART(ahp.hostport, ':', 1) END, '.') AS asset_host) ah
						WHERE a.id IN (
							SELECT elem::bigint
							FROM jsonb_array_elements_text(
								CASE WHEN jsonb_typeof(f.asset_ids) = 'array'
								     THEN f.asset_ids ELSE '[]'::jsonb END) elem
							WHERE elem ~ '^[0-9]+$')
						  AND (sh.snap_host = LOWER(RTRIM(BTRIM(COALESCE(a.domain, '')), '.'))
						    OR sh.snap_host = LOWER(RTRIM(BTRIM(COALESCE(a.ip, '')), '.'))
						    OR sh.snap_host = ANY (SELECT LOWER(RTRIM(BTRIM(bd), '.'))
						                            FROM unnest(COALESCE(a.bound_domains, '{}'::text[])) bd)
						    OR sh.snap_host = ah.asset_host
						    OR (a.type = 'root_domain'
						        AND LOWER(RTRIM(BTRIM(COALESCE(a.domain, '')), '.')) <> ''
						        AND RIGHT(sh.snap_host,
						              LENGTH(LOWER(RTRIM(BTRIM(COALESCE(a.domain, '')), '.'))) + 1)
						            = '.' || LOWER(RTRIM(BTRIM(COALESCE(a.domain, '')), '.'))))
					  )
				))
			   OR (u.kind = $5
			       AND COALESCE(u.payload->>'subtype', '') <> $7
			       AND LOWER(BTRIM(COALESCE(u.payload->>'confidence', ''))) = 'observed'
			       AND EXISTS (
					SELECT 1
					FROM activity act
					WHERE act.exploration_id = u.exploration_id
					  AND COALESCE(u.payload->>'provenance_activity_id', '') ~ '^[0-9]{1,18}$'
					  AND act.id = (u.payload->>'provenance_activity_id')::bigint
					  AND (
						(LOWER(BTRIM(COALESCE(u.payload->>'source', ''))) = 'tool_output'
						 AND LOWER(BTRIM(COALESCE(u.payload->>'provenance', ''))) = 'recorded_activity'
						 AND jsonb_typeof(u.payload->'evidence') = 'string'
						 AND act.kind = 'tool_result'
						 AND COALESCE(act.worker, '') <> 'dnslog'
						 AND COALESCE(act.metadata->>'source', '') <> 'target_response'
						 AND COALESCE(act.metadata->>'oob_callback', '') <> 'true'
						 AND COALESCE(act.metadata->>'kind', '') NOT IN ('oob_callback', 'dnslog_oob_callback')
						 AND NOT (COALESCE(act.tool, '') = 'dnslog'
							AND (COALESCE(act.summary, '') LIKE 'OOB DNSLog callback %'
							     OR strpos(COALESCE(act.detail, ''), 'dnslog_oob ') > 0
							     OR strpos(COALESCE(act.detail, ''), 'dnslog_oob_callback') > 0))
						 AND EXISTS (
							SELECT 1
							FROM (SELECT DISTINCT BTRIM(line, E' \t\r\f\x0b\u0085\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000') AS line
							      FROM unnest(string_to_array(COALESCE(u.payload->>'evidence', ''), E'\n')) AS line) lines
							WHERE lines.line <> ''
							HAVING COUNT(*) BETWEEN 1 AND 20
							   AND (bool_and((char_length(lines.line) >= 12
							                  AND strpos(COALESCE(act.detail, ''), lines.line) > 0)
							                 OR (char_length(lines.line) < 12
							                     AND lines.line IN (SELECT BTRIM(dl, E' \t\r\f\x0b\u0085\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000')
							                                        FROM unnest(string_to_array(COALESCE(act.detail, ''), E'\n')) AS dl)))
							        OR bool_and((char_length(lines.line) >= 12
							                     AND strpos(COALESCE(act.summary, ''), lines.line) > 0)
							                    OR (char_length(lines.line) < 12
							                        AND lines.line IN (SELECT BTRIM(sl, E' \t\r\f\x0b\u0085\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000')
							                                           FROM unnest(string_to_array(COALESCE(act.summary, ''), E'\n')) AS sl))))))
						OR
						(LOWER(BTRIM(COALESCE(u.payload->>'source', ''))) = 'operator_input'
						 AND LOWER(BTRIM(COALESCE(u.payload->>'provenance', ''))) = 'operator_input'
						 AND jsonb_typeof(u.payload->'summary') = 'string'
						 AND jsonb_typeof(u.payload->'evidence') = 'string'
						 AND act.worker = 'user'
						 AND act.kind = 'user'
						 AND BTRIM(REGEXP_REPLACE(LOWER(COALESCE(u.payload->>'summary', '')), E'[ \t\n\r\f\x0b\u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+', ' ', 'g')) <> ''
						 AND strpos(BTRIM(REGEXP_REPLACE(LOWER(COALESCE(u.payload->>'evidence', '')), E'[ \t\n\r\f\x0b\u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+', ' ', 'g')),
						            BTRIM(REGEXP_REPLACE(LOWER(COALESCE(u.payload->>'summary', '')), E'[ \t\n\r\f\x0b\u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+', ' ', 'g'))) > 0)
					  )
			       ))
		),
		eligible AS (
			SELECT goal_id, id FROM eligible_base
			UNION
			SELECT u.goal_id, u.id
			FROM universe u
			WHERE u.direct
			  AND u.kind = $5
			  AND u.payload->>'subtype' = $7
			  AND COALESCE(u.payload->>'status', '') IN ('', 'held')
			  AND u.payload->'verified' = 'true'::jsonb
			  AND jsonb_typeof(u.payload->'proving_ids') = 'array'
			  AND EXISTS (
				SELECT 1
				FROM jsonb_array_elements_text(u.payload->'proving_ids') elem
				JOIN eligible_base eb ON eb.goal_id = u.goal_id AND eb.id = elem::bigint
				WHERE elem ~ '^[0-9]+$')
		)
		UPDATE exploration_nodes g
		SET state = 'open',
		    blocked_reason = NULL,
		    content_version = content_version + 1
		WHERE g.id IN (SELECT id FROM candidates)
		  AND g.state = 'met'
		  AND NOT EXISTS (
			SELECT 1
			FROM proof_srcs ps
			JOIN eligible e ON e.goal_id = ps.goal_id AND e.id = ps.id
			WHERE ps.goal_id = g.id
		  )`,
		candidateIDs, RelProves, KindGoal, KindFinding, KindFact, GoalInvalidatingFindingStatuses, FactSubtypeCapability, decoyOnlyNodeIDs)
	return err
}

// findDecoyOnlyFindingNodesTx inspects every candidate finding that would
// otherwise keep one of candidateIDs met under effective proof selection and
// returns those whose selected proof exchanges are all suspected decoys.
// Retention-pruned snapshots (ErrTrafficExchangeNotFound) stay authoritative
// per reopenGoalsProvedByNodeTx's contract; other checker errors fail closed.
func findDecoyOnlyFindingNodesTx(ctx context.Context, tx *sql.Tx, candidateIDs []int64, decoyChecker DecoyTrafficChecker) ([]int64, error) {
	excluded := []int64{}
	if decoyChecker == nil || len(candidateIDs) == 0 {
		return excluded, nil
	}
	rows, err := tx.QueryContext(ctx, `
		WITH candidates AS (
			SELECT id, exploration_id
			FROM exploration_nodes
			WHERE id = ANY($1::bigint[])
			  AND kind = $3
			  AND state = 'met'
		),
		proof_srcs AS (
			SELECT pe.dst_id AS goal_id, c.exploration_id, src.id, src.kind, src.payload
			FROM exploration_edges pe
			JOIN candidates c ON c.id = pe.dst_id
			JOIN exploration_nodes src ON src.id = pe.src_id
				AND src.exploration_id = c.exploration_id
			WHERE pe.rel = $2
		),
		universe AS (
			SELECT goal_id, exploration_id, id, kind, payload FROM proof_srcs
			UNION
			SELECT cap.goal_id, cap.exploration_id, pn.id, pn.kind, pn.payload
			FROM proof_srcs cap
			JOIN exploration_nodes pn ON pn.id IN (
				SELECT elem::bigint
				FROM jsonb_array_elements_text(cap.payload->'proving_ids') elem
				WHERE elem ~ '^[0-9]+$')
				AND pn.exploration_id = cap.exploration_id
			WHERE cap.kind = $5
			  AND cap.payload->>'subtype' = $7
			  AND jsonb_typeof(cap.payload->'proving_ids') = 'array'
		)
		SELECT DISTINCT u.id, COALESCE(f.task_id, 0), BTRIM(s.source_traffic_id)
		FROM universe u
		JOIN findings f ON f.node_id = u.id
		JOIN finding_traffic_bindings b ON b.finding_id = f.id
		JOIN traffic_evidence_snapshots s ON s.id = b.snapshot_id
		CROSS JOIN LATERAL (SELECT LOWER(BTRIM(REGEXP_REPLACE(
			SPLIT_PART(SPLIT_PART(SPLIT_PART(REGEXP_REPLACE(COALESCE(s.url, ''),
				'^[A-Za-z][A-Za-z0-9+.-]*://', ''), '/', 1), '?', 1), '#', 1),
			'^.*@', ''))) AS hostport) hp
		CROSS JOIN LATERAL (SELECT RTRIM(CASE WHEN LEFT(hp.hostport, 1) = '['
			THEN SPLIT_PART(SUBSTRING(hp.hostport FROM 2), ']', 1)
			ELSE SPLIT_PART(hp.hostport, ':', 1) END, '.') AS snap_host) sh
		WHERE u.kind = $4
		  AND NOT (LOWER(BTRIM(COALESCE(f.status, ''))) = ANY($6::text[]))
		  AND (LOWER(BTRIM(b.role)) IN ('proof', 'verification')
		       OR (LOWER(BTRIM(b.role)) = 'supporting'
		           AND NOT EXISTS (
		               SELECT 1 FROM finding_traffic_bindings b2
		               WHERE b2.finding_id = f.id
		                 AND LOWER(BTRIM(b2.role)) IN ('proof', 'verification')
		           )))
		  AND BTRIM(COALESCE(s.source_traffic_id, '')) <> ''
		  AND sh.snap_host <> ''
		  AND EXISTS (
			SELECT 1
			FROM assets a
			CROSS JOIN LATERAL (SELECT LOWER(BTRIM(REGEXP_REPLACE(
				SPLIT_PART(SPLIT_PART(SPLIT_PART(REGEXP_REPLACE(COALESCE(a.url, ''),
					'^[A-Za-z][A-Za-z0-9+.-]*://', ''), '/', 1), '?', 1), '#', 1),
				'^.*@', ''))) AS hostport) ahp
			CROSS JOIN LATERAL (SELECT RTRIM(CASE WHEN LEFT(ahp.hostport, 1) = '['
				THEN SPLIT_PART(SUBSTRING(ahp.hostport FROM 2), ']', 1)
				ELSE SPLIT_PART(ahp.hostport, ':', 1) END, '.') AS asset_host) ah
			WHERE a.id IN (
				SELECT elem::bigint
				FROM jsonb_array_elements_text(
					CASE WHEN jsonb_typeof(f.asset_ids) = 'array'
					     THEN f.asset_ids ELSE '[]'::jsonb END) elem
				WHERE elem ~ '^[0-9]+$')
			  AND (sh.snap_host = LOWER(RTRIM(BTRIM(COALESCE(a.domain, '')), '.'))
			    OR sh.snap_host = LOWER(RTRIM(BTRIM(COALESCE(a.ip, '')), '.'))
			    OR sh.snap_host = ANY (SELECT LOWER(RTRIM(BTRIM(bd), '.'))
			                            FROM unnest(COALESCE(a.bound_domains, '{}'::text[])) bd)
			    OR sh.snap_host = ah.asset_host
			    OR (a.type = 'root_domain'
			        AND LOWER(RTRIM(BTRIM(COALESCE(a.domain, '')), '.')) <> ''
			        AND RIGHT(sh.snap_host,
			              LENGTH(LOWER(RTRIM(BTRIM(COALESCE(a.domain, '')), '.'))) + 1)
			            = '.' || LOWER(RTRIM(BTRIM(COALESCE(a.domain, '')), '.'))))
		  )`,
		candidateIDs, RelProves, KindGoal, KindFinding, KindFact, GoalInvalidatingFindingStatuses, FactSubtypeCapability)
	if err != nil {
		return nil, err
	}
	type findingProofs struct {
		taskID     int64
		trafficIDs []string
	}
	byNode := map[int64]*findingProofs{}
	var nodeOrder []int64
	for rows.Next() {
		var nodeID, taskID int64
		var tid string
		if err := rows.Scan(&nodeID, &taskID, &tid); err != nil {
			rows.Close()
			return nil, err
		}
		fp := byNode[nodeID]
		if fp == nil {
			fp = &findingProofs{taskID: taskID}
			byNode[nodeID] = fp
			nodeOrder = append(nodeOrder, nodeID)
		}
		fp.trafficIDs = append(fp.trafficIDs, tid)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	for _, fNodeID := range nodeOrder {
		fp := byNode[fNodeID]
		if fp.taskID <= 0 || len(fp.trafficIDs) == 0 {
			continue
		}
		suspected, err := decoyChecker(ctx, fp.taskID, fp.trafficIDs)
		if err != nil {
			if errors.Is(err, ErrTrafficExchangeNotFound) {
				continue
			}
			return nil, err
		}
		allSuspected := true
		for _, tid := range fp.trafficIDs {
			if suspected[tid] == "" {
				allSuspected = false
				break
			}
		}
		if allSuspected {
			excluded = append(excluded, fNodeID)
		}
	}
	return excluded, nil
}

// SetFindingStatusTx updates a finding's status and registers a status-change delivery
// event inside the **caller's transaction**.
//
// Factored into a transaction-level function so all status-changing paths share the same
// semantics — previously only patchFinding used the notifying version, while **a retest
// concluding "fixed"** (the `UPDATE findings SET status=...` in finding_retests) wrote
// directly, so channels configured with `on_status_change` never received pushes for this
// kind of status transition: the status quietly changed in the UI and ops only found out
// when they opened the platform.
//
// Returns from=status before the change, found=whether the finding exists,
// changed=whether the status really changed, notified=whether the event was registered
// (a registration failure does not affect the status update; see RecordNotificationEventTx).
func SetFindingStatusTx(ctx context.Context, tx *sql.Tx, id int64, status string) (from string, found bool, changed bool, notified bool, err error) {
	return setFindingStatusTx(ctx, tx, id, status, nil)
}

func setFindingStatusTx(ctx context.Context, tx *sql.Tx, id int64, status string, decoyChecker DecoyTrafficChecker) (from string, found bool, changed bool, notified bool, err error) {
	var (
		vulnclass, name, severity, summary string
		taskID, nodeID                     sql.NullInt64
		assetIDs                           []byte
	)
	scanErr := tx.QueryRowContext(ctx, `SELECT vulnclass, name, severity, summary, task_id, asset_ids, status, node_id
FROM findings WHERE id=$1 FOR UPDATE`, id).
		Scan(&vulnclass, &name, &severity, &summary, &taskID, &assetIDs, &from, &nodeID)
	if scanErr == sql.ErrNoRows {
		return "", false, false, false, nil
	}
	if scanErr != nil {
		return "", false, false, false, scanErr
	}
	severity = NormalizeSeverity(severity)
	found = true
	if from == status {
		// No event when the status did not really change: resubmitting the same value or
		// idempotent replays must not produce push noise.
		return from, true, false, false, nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET status=$2 WHERE id=$1`, id, status); err != nil {
		return from, true, false, false, err
	}
	if nodeID.Valid {
		if _, err := tx.ExecContext(ctx, `UPDATE exploration_nodes
			SET payload = jsonb_set(payload, '{status}', to_jsonb($1::text))
			WHERE id = $2`, status, nodeID.Int64); err != nil {
			return from, true, false, false, err
		}
		if FindingStatusInvalidatesGoal(status) {
			if err := reopenGoalsProvedByNodeTx(ctx, tx, nodeID.Int64, decoyChecker); err != nil {
				return from, true, false, false, err
			}
		}
	}
	var assets []int64
	_ = json.Unmarshal(assetIDs, &assets)
	notified = RecordNotificationEventTx(ctx, tx, notify.EventFindingStatusChanged, id, notify.Snapshot{
		Kind:       notify.EventFindingStatusChanged,
		FindingID:  id,
		TaskID:     taskID.Int64,
		VulnClass:  vulnclass,
		Name:       name,
		Severity:   severity,
		Summary:    summary,
		AssetIDs:   assets,
		FromStatus: from,
		ToStatus:   status,
	})
	return from, true, true, notified, nil
}

// NotificationStats is the overview counter row at the top of the notification page.
type NotificationStats struct {
	Channels     int   `json:"channels"`
	ChannelsOn   int   `json:"channels_on"`
	Pending      int   `json:"pending"`
	Failed       int   `json:"failed"`
	SentToday    int   `json:"sent_today"`
	BacklogAgeMS int64 `json:"backlog_age_ms"` // milliseconds since the oldest pending delivery was created
}

// NotificationStatsSnapshot summarizes the health of the notification system.
// BacklogAgeMS is the most direct indicator of "is the push pipeline stuck" — far more
// useful than the pending count, because a backlog of 3 can mean anything from 3 seconds to 3 hours.
func (d *DB) NotificationStatsSnapshot(ctx context.Context) (*NotificationStats, error) {
	var s NotificationStats
	if err := d.QueryRowContext(ctx, `SELECT
    (SELECT count(*) FROM notification_channels),
    (SELECT count(*) FROM notification_channels WHERE enabled),
    (SELECT count(*) FROM notification_deliveries WHERE state IN ($1,$2)),
    (SELECT count(*) FROM notification_deliveries WHERE state=$3),
    (SELECT count(*) FROM notification_deliveries WHERE state=$4 AND sent_at >= date_trunc('day', now())),
    COALESCE((SELECT EXTRACT(EPOCH FROM (now() - min(created_at))) * 1000 FROM notification_deliveries WHERE state=$1), 0)::bigint`,
		NotifyStatePending, NotifyStateSending, NotifyStateFailed, NotifyStateSent).
		Scan(&s.Channels, &s.ChannelsOn, &s.Pending, &s.Failed, &s.SentToday, &s.BacklogAgeMS); err != nil {
		return nil, err
	}
	return &s, nil
}
