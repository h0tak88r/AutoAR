package db

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Only historical data can contain multiple spellings of the same instant.
// Compare the full timestamps, not their rounded queue seconds.
func intentScheduleTime(payload map[string]any, allowEquivalent bool) (time.Time, bool, error) {
	var due time.Time
	var source string
	for key, value := range payload {
		if !strings.EqualFold(key, "not_before") {
			continue
		}
		s, _ := value.(string)
		t, err := time.Parse(time.RFC3339Nano, s)
		if err != nil {
			// ParseError quotes the input, and archive failures are persisted.
			return time.Time{}, false, fmt.Errorf("not_before must be an RFC3339 timestamp with timezone")
		}
		if source != "" && (!allowEquivalent || !due.Equal(t)) {
			return time.Time{}, false, fmt.Errorf("ambiguous schedule field not_before")
		}
		// Pick a stable offset when equivalent aliases cannot be written in UTC.
		if source == "" || key < source {
			due, source = t, key
		}
	}
	return due, source != "", nil
}

func scheduleSecond(due time.Time) int64 {
	// Round up: fractional timestamps must never become eligible early.
	sec := due.Unix()
	if due.Nanosecond() != 0 {
		sec++
	}
	return sec
}

// Scheduling lives in the node payload so archives and checkpoints preserve it.
// not_before_unix is derived by the application, never accepted from callers.
func normalizeIntentSchedule(payload map[string]any) (map[string]any, error) {
	return canonicalIntentSchedule(payload, false)
}

func canonicalIntentSchedule(payload map[string]any, allowEquivalent bool) (map[string]any, error) {
	due, found, err := intentScheduleTime(payload, allowEquivalent)
	if err != nil {
		return nil, err
	}
	out := make(map[string]any, len(payload)+1)
	for key, value := range payload {
		if !strings.EqualFold(key, "not_before_unix") && !strings.EqualFold(key, "not_before") {
			out[key] = value
		}
	}
	if found {
		// UTC conversion can cross the four-digit RFC3339 year boundary.
		// Keep the original offset in that case so the timestamp round-trips.
		stamp, err := due.UTC().MarshalText()
		if err != nil {
			stamp, err = due.MarshalText()
			if err != nil {
				return nil, fmt.Errorf("not_before: %w", err)
			}
		}
		out["not_before"] = string(stamp)
		out["not_before_unix"] = scheduleSecond(due)
	}
	return out, nil
}

// A live row must already have the exact keys used by intentReadySQL.
// Legacy aliases can corroborate those fields but cannot supply either one.
func storedIntentSchedule(raw []byte) (time.Time, bool) {
	var fields map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if dec.Decode(&fields) != nil || fields["not_before"] == nil {
		return time.Time{}, false
	}
	due, _, err := intentScheduleTime(fields, true)
	epoch, ok := fields["not_before_unix"].(json.Number)
	if err != nil || !ok {
		return time.Time{}, false
	}
	sec, err := epoch.Int64()
	if err != nil || sec != scheduleSecond(due) {
		return time.Time{}, false
	}
	for key, value := range fields {
		if strings.EqualFold(key, "not_before_unix") && value != epoch {
			return time.Time{}, false
		}
	}
	return time.Unix(sec, 0), true
}

// JSONB comparisons avoid unsafe casts on imported/malformed metadata. An
// incomplete or invalid schedule remains unclaimable rather than running early.
const intentReadySQL = `(NOT (payload ? 'not_before') OR
 (jsonb_typeof(payload->'not_before_unix') = 'number'
 AND payload->'not_before_unix' <= to_jsonb(extract(epoch FROM now()))))`

// The ready intents of an exploration ($1) and the order in which they are claimed.
const (
	readyIntentsSQL = ` FROM exploration_nodes
 WHERE exploration_id=$1 AND kind='intent' AND state='open' AND ` + intentReadySQL
	frontierOrderSQL = ` ORDER BY priority DESC,id ASC`
)

// ReadyFrontier filters before LIMIT so delayed high-priority entries cannot
// starve ordinary work. Frontier still includes them for UI/planner visibility.
func (s *ExplorationStore) ReadyFrontier(limit int) ([]*Node, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.Query(`SELECT `+nodeCols+readyIntentsSQL+frontierOrderSQL+` LIMIT $2`, s.expID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanNodes(rows)
}

// ClaimNextReadyIntent claims the first intent of ReadyFrontier in one statement
// and returns it as claimed, with its unclaim token (see ClaimIntentToken). It passes
// over an intent that another transaction holds, so nil means only that none was free
// at that moment. NO KEY UPDATE is the lock of the update itself: a plain FOR UPDATE
// would also pass over an intent that an edge or an activity row is being linked to.
func (s *ExplorationStore) ClaimNextReadyIntent(owner string) (*Node, string, error) {
	token, err := newUnclaimToken()
	if err != nil {
		return nil, "", err
	}
	n, err := scanNode(s.db.QueryRow(`UPDATE exploration_nodes SET state='running', owner=$2, unclaim_token=$3, last_heartbeat_at=now()
WHERE id=(SELECT id`+readyIntentsSQL+frontierOrderSQL+` LIMIT 1 FOR NO KEY UPDATE SKIP LOCKED)
RETURNING `+nodeCols, s.expID, owner, token))
	if err == sql.ErrNoRows {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	return n, token, nil
}

// ReadyFrontierAfter returns the next page of ready open intents strictly after
// (afterPriority, afterID) in frontier order (priority DESC, id ASC).
func (s *ExplorationStore) ReadyFrontierAfter(afterPriority int, afterID int64, limit int) ([]*Node, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.Query(`SELECT `+nodeCols+` FROM exploration_nodes
 WHERE exploration_id=$1 AND kind='intent' AND state='open' AND `+intentReadySQL+`
 AND (priority < $2 OR (priority = $2 AND id > $3))
 ORDER BY priority DESC,id ASC LIMIT $4`, s.expID, afterPriority, afterID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanNodes(rows)
}

func (s *ExplorationStore) CountReadyIntents() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1
 AND kind='intent' AND state='open' AND `+intentReadySQL, s.expID).Scan(&n)
	return n, err
}

// HasRunnableOrRunningIntent reports whether workers can make progress now.
// HasActiveIntent also includes delayed and paused work and is used when deciding completion.
func (s *ExplorationStore) HasRunnableOrRunningIntent() (bool, error) {
	return s.HasRunnableOrRunningIntentContext(context.Background())
}

// HasRunnableOrRunningIntentContext is HasRunnableOrRunningIntent with a
// caller-supplied context (used by the planner overview's lightweight wait check).
func (s *ExplorationStore) HasRunnableOrRunningIntentContext(ctx context.Context) (bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var exists bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent'
AND (state='running' OR (state='open' AND `+intentReadySQL+`)))`, s.expID).Scan(&exists)
	return exists, err
}
