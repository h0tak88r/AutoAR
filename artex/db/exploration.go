package db

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ErrIntentStateConflict marks a failed compare-and-set transition. Callers use
// it to distinguish an expected control race (HTTP 409) from a storage failure.
var ErrIntentStateConflict = errors.New("intent state changed concurrently")

// ErrIntentClaimLost marks a heartbeat or a result write rejected by the claim
// fence: the caller's unclaim token is no longer the intent's current one (its
// claim expired and another worker took the intent over, or it was already
// settled). Nothing was written; the caller must stop working on that intent.
var ErrIntentClaimLost = errors.New("intent claim lost")

// IntentClaimTTL is how long an intent claim stays valid without a heartbeat. A
// running intent whose last_heartbeat_at is older than this (per the database
// clock) is considered abandoned — its worker crashed or its process is gone —
// and may be taken over; a younger claim is live and is never taken over. It is
// six heartbeat intervals, so a live worker loses its claim only after five
// consecutive missed heartbeats (about 75s of lost database connectivity).
const IntentClaimTTL = 90 * time.Second

// IntentClaimHeartbeatInterval is how often a busy worker renews its claim, and
// how often the engine looks for expired claims to take over.
const IntentClaimHeartbeatInterval = 15 * time.Second

// newUnclaimToken returns a fresh random claim token (128 bits, hex).
func newUnclaimToken() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// utf8Clean makes a string safe for a PostgreSQL text column. It (1) replaces
// invalid UTF-8 byte sequences with U+FFFD and (2) strips NUL (0x00) bytes.
// Tool output (nmap/curl/… stdout) can carry raw/truncated bytes that PostgreSQL's
// UTF8 encoding rejects ("invalid byte sequence for encoding UTF8"); without this
// the INSERT fails and the activity record is silently lost. NUL is *valid* UTF-8
// (U+0000) so ToValidUTF8 leaves it in place, yet PostgreSQL text still rejects it
// (SQLSTATE 22021) — so it must be removed separately. JSONB columns need the
// separate jsonbClean below: json.Marshal encodes a NUL as the escape backslash-u-0000,
// which the text-type json accepts but jsonb rejects (SQLSTATE 22P05).
func utf8Clean(s string) string {
	if strings.IndexByte(s, 0) >= 0 {
		s = strings.ReplaceAll(s, "\x00", "")
	}
	return strings.ToValidUTF8(s, "�")
}

// jsonbClean makes marshaled JSON safe for a PostgreSQL jsonb column. json.Marshal
// faithfully encodes a NUL byte (U+0000) as the 6-byte escape sequence \u0000; the
// json type stores it, but jsonb rejects it with "unsupported Unicode escape
// sequence" (SQLSTATE 22P05). Captured HTTP/tool bytes can carry NULs, so drop the
// escape — this also covers NULs nested inside json.RawMessage fields, which are
// copied verbatim into the output. Only a *real* escape is stripped: a \u0000 is
// genuine when preceded by an even number of backslashes, so an escaped-backslash
// run such as \\u0000 (the literal text u0000) is left intact.
func jsonbClean(b []byte) []byte {
	if !bytes.Contains(b, []byte("\\u0000")) {
		return b
	}
	out := make([]byte, 0, len(b))
	bs := 0 // consecutive backslashes already emitted before position i
	for i := 0; i < len(b); i++ {
		if b[i] == '\\' && bs%2 == 0 && i+5 < len(b) &&
			b[i+1] == 'u' && b[i+2] == '0' && b[i+3] == '0' && b[i+4] == '0' && b[i+5] == '0' {
			i += 5 // skip the whole \u0000
			bs = 0
			continue
		}
		if b[i] == '\\' {
			bs++
		} else {
			bs = 0
		}
		out = append(out, b[i])
	}
	return out
}

// Node is a typed reasoning node (= old task_nodes). kind ∈ goal|intent|finding|hint.
type Node struct {
	FindingID     int64           `json:"finding_id,omitempty"` // populated by finding-aware reads; never inferred from ID
	FindingNodeID int64           `json:"finding_node_id,omitempty"`
	TrafficCount  int             `json:"traffic_count,omitempty"`
	ID            int64           `json:"id"`
	Kind          string          `json:"kind"`
	Payload       json.RawMessage `json:"payload"`
	Priority      int             `json:"priority"`
	State         string          `json:"state"`
	Origin        string          `json:"origin,omitempty"`
	Owner         string          `json:"owner,omitempty"`
	BlockedReason string          `json:"blocked_reason,omitempty"`
	DeleteReason  string          `json:"delete_reason,omitempty"` // non-empty only when an intent is soft-deleted (state='deleted')
	Anchors       []int64         `json:"anchors,omitempty"`
	CreatedAt     time.Time       `json:"created_at"`
	SourceTaskID  int64           `json:"source_task_id,omitempty"`
	Inherited     bool            `json:"inherited,omitempty"`
}

// Activity is one worker execution step (= old task_activity).
type Activity struct {
	ID        int64           `json:"id"`
	NodeID    *int64          `json:"node_id,omitempty"`
	Worker    string          `json:"worker,omitempty"`
	Kind      string          `json:"kind,omitempty"`
	Tool      string          `json:"tool,omitempty"`
	ToolUseID string          `json:"tool_use_id,omitempty"`
	IsError   bool            `json:"is_error"`
	Summary   string          `json:"summary,omitempty"`
	Detail    string          `json:"-"` // full blob; lazy-loaded, omitted from list payloads
	Metadata  json.RawMessage `json:"metadata,omitempty"`
	CreatedAt time.Time       `json:"created_at"`
	// Token usage — set only on the terminal kind='result' record; nil elsewhere.
	InputTokens      *int  `json:"input_tokens,omitempty"`
	OutputTokens     *int  `json:"output_tokens,omitempty"`
	CacheReadTokens  *int  `json:"cache_read_tokens,omitempty"`
	CacheWriteTokens *int  `json:"cache_write_tokens,omitempty"`
	SourceTaskID     int64 `json:"source_task_id,omitempty"`
	Inherited        bool  `json:"inherited,omitempty"`
	// MainSeg is the main-agent conversation segment (nil for non-mainagent rows;
	// nil/0 == the original session). Lets the UI route a mainagent row to its segment.
	MainSeg *int `json:"main_seg,omitempty"`
}

// TokenUsage is a per-worker token aggregate (TokenStatsByWorker).
type TokenUsage struct {
	Worker           string `json:"worker"`
	InputTokens      int    `json:"input_tokens"`
	OutputTokens     int    `json:"output_tokens"`
	CacheReadTokens  int    `json:"cache_read_tokens"`
	CacheWriteTokens int    `json:"cache_write_tokens"`
}

// SessionTokenUsage is the authoritative completed-run total for one task UI
// session. Worker sessions are keyed by intent rather than the reusable work#N
// executor name, so retries and reassignment remain attached to the same row.
type SessionTokenUsage struct {
	Session          string `json:"session"`
	InputTokens      int    `json:"input_tokens"`
	OutputTokens     int    `json:"output_tokens"`
	CacheReadTokens  int    `json:"cache_read_tokens"`
	CacheWriteTokens int    `json:"cache_write_tokens"`
}

// DailyTokenBucket is one day's global token aggregate across all tasks.
type DailyTokenBucket struct {
	Day             string `json:"day"` // "YYYY-MM-DD"
	InputTokens     int    `json:"input_tokens"`
	OutputTokens    int    `json:"output_tokens"`
	CacheReadTokens int    `json:"cache_read_tokens"`
}

// TokenDailyAll aggregates token consumption by calendar day (UTC) for the
// past `days` days across all explorations. Only kind='result' rows carry token
// counts (the terminal per-run summary), so there is no double-counting.
func (d *DB) TokenDailyAll(days int) ([]DailyTokenBucket, error) {
	if days <= 0 {
		days = 30
	}
	rows, err := d.Query(`
		SELECT TO_CHAR(DATE_TRUNC('day', created_at AT TIME ZONE 'UTC'), 'YYYY-MM-DD') AS day,
		       COALESCE(SUM(input_tokens), 0),
		       COALESCE(SUM(output_tokens), 0),
		       COALESCE(SUM(cache_read_tokens), 0)
		FROM activity
		WHERE kind = 'result'
		  AND created_at >= NOW() - ($1 * INTERVAL '1 day')
		GROUP BY day
		ORDER BY day`, days)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DailyTokenBucket
	for rows.Next() {
		var b DailyTokenBucket
		if err := rows.Scan(&b.Day, &b.InputTokens, &b.OutputTokens, &b.CacheReadTokens); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// ExplorationStore is a handle onto one exploration's reasoning graph + activity.
type ExplorationStore struct {
	db    *DB
	expID int64

	wakeMu sync.Mutex
	wake   chan struct{} // see IntentWake
}

// CreateExploration creates a new exploration root and returns its id.
func (d *DB) CreateExploration(description, goal string) (int64, error) {
	var id int64
	err := d.QueryRow(`INSERT INTO explorations(description, goal) VALUES ($1, $2) RETURNING id`, description, goal).Scan(&id)
	return id, err
}

// Exploration returns a handle bound to an exploration id.
func (d *DB) Exploration(id int64) *ExplorationStore { return &ExplorationStore{db: d, expID: id} }

func (s *ExplorationStore) ID() int64 { return s.expID }

// Root returns the exploration's description and goal.
func (s *ExplorationStore) Root() (description, goal string, err error) {
	var d sql.NullString
	err = s.db.QueryRow(`SELECT description, goal FROM explorations WHERE id=$1`, s.expID).Scan(&d, &goal)
	return d.String, goal, err
}

// AddNode writes a typed reasoning node with optional anchors to asset ids.
func (s *ExplorationStore) AddNode(kind string, payload map[string]any, priority int, state, origin string, anchors []int64) (int64, error) {
	return s.AddNodeContext(context.Background(), kind, payload, priority, state, origin, anchors)
}

// NodeLink describes an edge from an existing node to a node being inserted.
type NodeLink struct {
	From int64
	Rel  string
}

// AddNodeContext is AddNode with a caller-supplied context bounding the
// transaction, statement execution and commit.
func (s *ExplorationStore) AddNodeContext(ctx context.Context, kind string, payload map[string]any, priority int, state, origin string, anchors []int64) (int64, error) {
	return s.addNodeContext(ctx, kind, payload, priority, state, origin, anchors, nil)
}

// AddNodeWithLinks inserts a node and its incoming edges in one transaction, so
// callers such as record_fact cannot leave a node visible without its lineage.
func (s *ExplorationStore) AddNodeWithLinks(kind string, payload map[string]any, priority int, state, origin string, anchors []int64, links ...NodeLink) (int64, error) {
	return s.addNodeContext(context.Background(), kind, payload, priority, state, origin, anchors, links)
}

// AddNodeWithLinksContext is AddNodeWithLinks with a caller-supplied context.
func (s *ExplorationStore) AddNodeWithLinksContext(ctx context.Context, kind string, payload map[string]any, priority int, state, origin string, anchors []int64, links ...NodeLink) (int64, error) {
	return s.addNodeContext(ctx, kind, payload, priority, state, origin, anchors, links)
}

func (s *ExplorationStore) addNodeContext(ctx context.Context, kind string, payload map[string]any, priority int, state, origin string, anchors []int64, links []NodeLink) (int64, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	raw, _ := json.Marshal(payload)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if kind == KindGoal {
		// Serialize goal insertion with task completion:
		// CompleteTaskIfGoalsSettled holds the task row FOR UPDATE while it
		// scans the goals, so a goal inserted here either commits before
		// that scan (and is seen by it) or waits until the completion
		// transaction ends. Without the share lock the insert could commit
		// after the scan and the task would persist as done with this goal
		// open. An exploration with no task row locks nothing.
		if _, err := tx.ExecContext(ctx, `SELECT id FROM tasks WHERE exploration_id=$1 ORDER BY id FOR SHARE`, s.expID); err != nil {
			return 0, err
		}
	}
	// Validate asset anchors before creating a node. Key-share locks retain the
	// checked assets through commit, closing the check/insert deletion race.
	if len(anchors) > 0 {
		if err := checkAnchorAssetsContext(ctx, tx, anchors); err != nil {
			return 0, err
		}
	}
	var id int64
	if err := tx.QueryRowContext(ctx, `
INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
		s.expID, kind, string(raw), priority, state, origin).Scan(&id); err != nil {
		return 0, err
	}
	for _, a := range anchors {
		if _, err := tx.ExecContext(ctx, `INSERT INTO exploration_anchors(node_id, asset_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, id, a); err != nil {
			return 0, err
		}
	}
	for _, link := range links {
		if link.From <= 0 || link.Rel == "" {
			return 0, errors.New("node link requires a source node and relation")
		}
		var sourceOK bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM exploration_nodes WHERE id=$1 AND exploration_id=$2)`,
			link.From, s.expID).Scan(&sourceOK); err != nil {
			return 0, err
		}
		if !sourceOK {
			return 0, fmt.Errorf("node link source %d is not in exploration %d", link.From, s.expID)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id)
VALUES ($1,$2,$3,$4) ON CONFLICT (exploration_id, src_id, rel, dst_id) DO NOTHING`,
			s.expID, link.From, link.Rel, id); err != nil {
			return 0, err
		}
	}
	return id, tx.Commit()
}

// MissingAnchorAssetsError reports that one or more requested anchor asset IDs
// do not exist in the assets table.
type MissingAnchorAssetsError struct {
	Missing []int64
}

func (e *MissingAnchorAssetsError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("asset IDs do not exist: %v; use existing IDs or register the assets first", e.Missing)
}

func checkAnchorAssets(tx *sql.Tx, ids []int64) error {
	return checkAnchorAssetsContext(context.Background(), tx, ids)
}

func checkAnchorAssetsContext(ctx context.Context, tx *sql.Tx, ids []int64) error {
	rows, err := tx.QueryContext(ctx, "SELECT id FROM assets WHERE id = ANY($1::bigint[]) ORDER BY id FOR KEY SHARE", ids)
	if err != nil {
		return err
	}
	found := make(map[int64]bool, len(ids))
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		found[id] = true
	}
	err = rows.Err()
	closeErr := rows.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if missing := missingAnchorAssetIDs(ids, found); len(missing) != 0 {
		return &MissingAnchorAssetsError{Missing: missing}
	}
	return nil
}

func missingAnchorAssetIDs(ids []int64, found map[int64]bool) []int64 {
	var missing []int64
	seen := make(map[int64]bool, len(ids))
	for _, id := range ids {
		if found[id] || seen[id] {
			continue
		}
		seen[id] = true
		missing = append(missing, id)
	}
	return missing
}

// AddIntent is a convenience: an open intent.
func (s *ExplorationStore) AddIntent(payload map[string]any, priority int, anchors []int64, origin string) (int64, error) {
	if origin == "" {
		origin = "planner"
	}
	normalized, err := normalizeIntentSchedule(payload)
	if err != nil {
		return 0, err
	}
	return s.AddNode("intent", normalized, priority, "open", origin, anchors)
}

// AddGoal writes a goal node (state open).
func (s *ExplorationStore) AddGoal(payload map[string]any, origin string) (int64, error) {
	return s.AddNode("goal", payload, 0, "open", origin, nil)
}

// OriginFactID returns this exploration's root fact id — the KindFact node with
// state='origin' seeded at task creation (the task root). Every intent traces
// back to it. Returns 0 (no error) when none exists (legacy explorations created
// under the old 'begin' root, or none yet).
func (s *ExplorationStore) OriginFactID() (int64, error) {
	var id int64
	err := s.db.QueryRow(`SELECT id FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND state='origin' ORDER BY id LIMIT 1`, s.expID).Scan(&id)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	return id, err
}

// Anchor records a node→asset reference edge (many-to-many): it captures which
// global assets an exploration node touched, as lineage/provenance. The asset
// graph itself is global and shared — anchoring no longer gates visibility (any
// task may read any asset via search); it only preserves the reasoning trail.
// Idempotent.
func (s *ExplorationStore) Anchor(nodeID, assetID int64) error {
	if nodeID <= 0 || assetID <= 0 {
		return nil
	}
	_, err := s.db.Exec(`INSERT INTO exploration_anchors(node_id, asset_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, nodeID, assetID)
	return err
}

// Link adds a typed exploration edge (idempotent).
func (s *ExplorationStore) Link(from int64, rel string, to int64) error {
	_, err := s.db.Exec(`
INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id) VALUES ($1,$2,$3,$4)
ON CONFLICT (exploration_id, src_id, rel, dst_id) DO NOTHING`, s.expID, from, rel, to)
	return err
}

// SetNodeState updates any node's state (never deletes). content_version bumps
// so a folded member's state flip invalidates its digest's cached body (§5.3).
func (s *ExplorationStore) SetNodeState(id int64, state string) error {
	_, err := s.db.Exec(`UPDATE exploration_nodes SET state=$1, blocked_reason=NULL, content_version=content_version+1 WHERE id=$2 AND exploration_id=$3`, state, id, s.expID)
	return err
}

// UpdateGoalPayload rewrites a goal node's payload text (and optional vulnclass);
// scoped to kind='goal' AND state='open' so it can never mutate an intent/fact by
// id and can never overwrite the sign-off fields of a waived goal (the payload is
// replaced wholesale, so editing a settled goal would erase who waived it, when,
// and why). Returns an error if no open goal with that id exists.
func (s *ExplorationStore) UpdateGoalPayload(id int64, text, vulnclass string) error {
	payload := map[string]any{"text": text}
	if vulnclass != "" {
		payload["vulnclass"] = vulnclass
	}
	raw, _ := json.Marshal(payload)
	res, err := s.db.Exec(`UPDATE exploration_nodes SET payload=$1 WHERE id=$2 AND exploration_id=$3 AND kind='goal' AND state='open'`, string(raw), id, s.expID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("open goal does not exist")
	}
	return nil
}

// WaiveGoal marks an open goal abandoned with an operator sign-off: the goal is
// settled (HasOpenGoal counts 'abandoned' as settled, so the task can complete)
// without destroying the goal record the way DeleteGoal does, and the sign-off
// is stamped into the payload (reason, operator identity, time) so the completion
// trail stays honest about HOW the goal closed (operator waiver, not verified
// evidence) and WHO closed it. Scoped to kind='goal' AND state='open' so it can
// never flip a met goal back or touch an intent/fact by id. Returns the goal text
// that was actually waived (as stored at the moment of the update) and an error
// when no open goal with that id exists.
//
// The sign-off is merged into the payload in the same UPDATE that flips the
// state, rather than read-modify-write: a concurrent text edit that commits
// between a read and a write would otherwise be silently overwritten with the
// older payload.
func (s *ExplorationStore) WaiveGoal(id int64, reason, actor string) (string, error) {
	patch := map[string]any{
		"waived_by_operator": true,
		"waiver_reason":      reason,
		"waived_at":          time.Now().UTC().Format(time.RFC3339),
	}
	if actor != "" {
		patch["waived_by"] = actor
	}
	raw, err := json.Marshal(patch)
	if err != nil {
		return "", err
	}
	var waivedText string
	err = s.db.QueryRow(`UPDATE exploration_nodes
		SET payload = payload || $1::jsonb, state='abandoned', content_version=content_version+1
		WHERE id=$2 AND exploration_id=$3 AND kind='goal' AND state='open'
		RETURNING COALESCE(payload->>'text', '')`, string(raw), id, s.expID).Scan(&waivedText)
	if err == sql.ErrNoRows {
		return "", fmt.Errorf("open goal does not exist")
	}
	return waivedText, err
}

// CountAbandonedGoals counts this exploration's operator-waived goals. The
// completion message uses it so a task finished by waiver is not reported as if
// every goal had been met.
func (s *ExplorationStore) CountAbandonedGoals() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='goal' AND state='abandoned'`, s.expID).Scan(&n)
	return n, err
}

// DeleteGoal hard-deletes a goal node; scoped to kind='goal' so it can never drop
// an intent/fact by id. The edges (spawns) and anchors reference it with ON DELETE
// CASCADE, so they go with it; activity.node_id is ON DELETE SET NULL. Returns an
// error if no such goal exists in this exploration.
func (s *ExplorationStore) DeleteGoal(id int64) error {
	res, err := s.db.Exec(`DELETE FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='goal'`, id, s.expID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("goal does not exist")
	}
	return nil
}

// SetIntentState updates an intent node's state.
// ResetRunningIntents returns any intent left in 'running' back to 'open' so it
// is re-claimed. Called on startup: a 'running' intent with no live worker (a
// backend restart or crashed worker goroutine left it stuck) would otherwise spin
// forever in the UI. Workers resume from their transcript, so reopening is safe.
//
// Only an expired claim is taken over: last_heartbeat_at older than
// IntentClaimTTL, or NULL (a legacy row claimed before the lease columns
// existed, whose claimer never heartbeats). A live claim — including one held by
// another instance on the same database — is left alone. The expiry check and
// the takeover are one atomic UPDATE on the database clock, and clearing
// unclaim_token fences the previous claimer out. The engine also calls this
// periodically, so a claim that was still live at startup is taken over once it
// expires. A crashed server never ran its deferred cell cleanup, so release
// unfinished cells of exactly the reclaimed intents in the same statement.
func (s *ExplorationStore) ResetRunningIntents() (int64, error) {
	return s.ResetSilentIntents(IntentClaimTTL)
}

// ResetSilentIntents is ResetRunningIntents for claims without a heartbeat in
// the last silence. Below IntentClaimHeartbeatInterval it takes over live claims.
func (s *ExplorationStore) ResetSilentIntents(silence time.Duration) (int64, error) {
	var n int64
	err := s.db.QueryRow(`WITH reclaimed AS (
    UPDATE exploration_nodes SET state='open', completed_at=NULL, blocked_reason=NULL, unclaim_token=NULL
    WHERE exploration_id=$1 AND kind='intent' AND state='running'
      AND (last_heartbeat_at IS NULL OR last_heartbeat_at < now() - $2 * INTERVAL '1 second')
    RETURNING id
), released AS (
    UPDATE coverage_frontier SET state='untested', updated_at=now()
    WHERE task_id=(SELECT id FROM tasks WHERE exploration_id=$1)
      AND state='running' AND intent_id IN (SELECT id FROM reclaimed)
)
SELECT count(*) FROM reclaimed`, s.expID, silence.Seconds()).Scan(&n)
	return n, err
}

// ReopenIntent flips ONE not-successfully-finished intent (blocked/exhausted/stopped)
// back to 'open' so a worker re-claims it (graph writes it already produced stay).
// The worker resumes from its prior LLM transcript instead of restarting from scratch.
// done/open/running are left untouched. Returns whether a row changed. Used by "rerun".
// It drops the stop mark of a tournament, so that a branch which lost runs again too.
func (s *ExplorationStore) ReopenIntent(id int64) (bool, error) {
	// AutoAR: the person who reruns it can be asked again (AskPerson), here and below.
	res, err := s.db.Exec(`UPDATE exploration_nodes
SET state='open', completed_at=NULL, blocked_reason=NULL, payload=payload-'unanswered'-'branch_halt'
WHERE id=$1 AND exploration_id=$2 AND kind='intent'
  AND state IN ('blocked','exhausted','stopped')`, id, s.expID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ReopenBlockedIntents flips EVERY 'blocked' intent in this exploration back to 'open'
// (batch rerun after e.g. an LLM/network outage that blocked many at once). Returns the
// number reopened. Workers resume from their transcripts; kept graph writes remain.
func (s *ExplorationStore) ReopenBlockedIntents() (int64, error) {
	res, err := s.db.Exec(`UPDATE exploration_nodes SET state='open', completed_at=NULL, blocked_reason=NULL, payload=payload-'unanswered'
WHERE exploration_id=$1 AND kind='intent' AND state='blocked'`, s.expID)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

func (s *ExplorationStore) SetIntentState(id int64, state string) error {
	// terminal states stamp completed_at; reopening (back to open/running) clears it.
	terminal := state == "done" || state == "blocked" || state == "exhausted" || state == "stopped"
	_, err := s.db.Exec(`UPDATE exploration_nodes
SET state=$1, blocked_reason=NULL, content_version=content_version+1, completed_at = CASE WHEN $4 THEN now() ELSE NULL END
WHERE id=$2 AND exploration_id=$3 AND kind='intent'`, state, id, s.expID, terminal)
	return err
}

// CompareAndSetIntentState transitions one local intent only when its current
// state still matches expected. It is the state boundary used by pause/resume and
// worker settlement, so a stale API read cannot overwrite a concurrent finish.
func (s *ExplorationStore) CompareAndSetIntentState(id int64, expected, state string) (bool, error) {
	terminal := state == "done" || state == "blocked" || state == "exhausted" || state == "stopped"
	res, err := s.db.Exec(`UPDATE exploration_nodes
SET state=$1, blocked_reason=NULL, content_version=content_version+1, completed_at = CASE WHEN $5 THEN now() ELSE NULL END
WHERE id=$2 AND exploration_id=$3 AND kind='intent' AND state=$4`, state, id, s.expID, expected, terminal)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// StopActiveIntent stops one intent only while it is still open, running or
// paused, so a caller working from an earlier read cannot overwrite a result
// saved meanwhile. It reports whether the intent was stopped.
func (s *ExplorationStore) StopActiveIntent(id int64) (bool, error) {
	res, err := s.db.Exec(`UPDATE exploration_nodes
SET state='stopped', blocked_reason=NULL, content_version=content_version+1, completed_at=now()
WHERE id=$1 AND exploration_id=$2 AND kind='intent' AND state IN ('open','running','paused')`, id, s.expID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// IntentCleanup summarizes the blackboard records removed when a user cancels
// one worker intent. Global assets and traffic are deliberately not part of this
// operation; exploration anchors disappear only because their owning nodes do.
type IntentCleanup struct {
	Intents    int64 `json:"intents"`
	Facts      int64 `json:"facts"`
	Findings   int64 `json:"findings"`
	Activities int64 `json:"activities"`
}

// SoftDeleteIntent soft-deletes an open/running/paused intent: it sets
// state='deleted' and records the user-provided delete reason in the
// delete_reason field, keeping the intent node and all its outputs/lineage
// (unlike the old implementation, which attached a separate fact to the graph).
// Returns the intent's summary from before deletion, for the planner
// notification. Side conversations are cleaned up together with the deleted
// state. The caller must stop any running worker first to avoid later writes.
func (s *ExplorationStore) SoftDeleteIntent(id int64, reason string) (string, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()

	var state string
	var rawPayload []byte
	if err := tx.QueryRow(`SELECT state, payload FROM exploration_nodes
		WHERE id=$1 AND exploration_id=$2 AND kind='intent' FOR UPDATE`, id, s.expID).Scan(&state, &rawPayload); err != nil {
		if err == sql.ErrNoRows {
			return "", fmt.Errorf("intent not found")
		}
		return "", err
	}
	if state != "running" && state != "paused" && state != "open" {
		return "", fmt.Errorf("%w: intent state %s cannot be deleted", ErrIntentStateConflict, state)
	}
	if _, err := tx.Exec(`UPDATE exploration_nodes
		SET state='deleted', delete_reason=$3, blocked_reason=NULL,
		    content_version=content_version+1, completed_at=now()
		WHERE id=$1 AND exploration_id=$2`, id, s.expID, reason); err != nil {
		return "", err
	}
	// The main intent's audit trail is kept, but the side-question session is
	// atomically cleaned up with the deleted state (the delayed snapshot would
	// reject it).
	if _, err := tx.Exec(`DELETE FROM side_question_sessions WHERE intent_id=$1`, id); err != nil {
		return "", err
	}
	var summary string
	var p map[string]any
	if json.Unmarshal(rawPayload, &p) == nil {
		if sm, ok := p["summary"].(string); ok {
			summary = sm
		}
	}
	return summary, tx.Commit()
}

// explorationGraphMutationLockClass is the first key of the per-exploration
// advisory lock that serializes CancelIntent and BranchReported on the same
// exploration so a concurrent proof-attribution commit cannot interleave with
// CancelIntent's graph snapshot and deletions. The two-int4 key space does not
// overlap the bigint advisory locks or taskScopeTurboLockClass.
const explorationGraphMutationLockClass = 0x4558474d

// lockExplorationGraphMutation takes the per-exploration mutation lock until
// tx ends. Callers must acquire it before taking any row locks so competing
// transactions wait with no locks held and cannot deadlock through it.
func lockExplorationGraphMutation(ctx context.Context, tx *sql.Tx, explorationID int64) error {
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1::int4, ($2::bigint % 2147483647)::int4)`, explorationGraphMutationLockClass, explorationID)
	return err
}

// CancelIntent physically deletes an intent plus all exclusively-owned
// descendant nodes "supported only by that intent" — nodes reachable downward
// from the intent along yields/derived_from whose every parent (the source of
// every edge pointing at them) falls inside the deletion set. Goals, origin
// facts and registered tunnels are never deleted; shared nodes still referenced by intents/digests
// outside the deletion set are kept, so other branches are not broken and no
// dangling links appear. Each deleted intent gets a token rollup first (to
// preserve irreversible metering) and then has its activity and side sessions
// cleaned; a deleted finding has its findings-table row removed first (the
// node_id FK is ON DELETE SET NULL, otherwise it would be orphaned). Edges are
// CASCADE-cleaned with the nodes, and the whole cleanup stays in one
// transaction. The caller must stop any running worker first to prevent later
// writes.
func (s *ExplorationStore) CancelIntent(id int64) (IntentCleanup, error) {
	var out IntentCleanup
	tx, err := s.db.Begin()
	if err != nil {
		return out, err
	}
	defer tx.Rollback()

	if err := lockExplorationGraphMutation(context.Background(), tx, s.expID); err != nil {
		return out, err
	}

	// Lock the intent row to confirm it exists (idempotent: already deleted → not
	// found). State is not checked — hard deletion is valid for any state; the
	// caller stops a running worker first.
	if err := tx.QueryRow(`SELECT 1 FROM exploration_nodes
		WHERE id=$1 AND exploration_id=$2 AND kind='intent' FOR UPDATE`, id, s.expID).Scan(new(int)); err != nil {
		if err == sql.ErrNoRows {
			return out, fmt.Errorf("intent not found")
		}
		return out, err
	}

	// Load the whole graph's nodes (to decide protected) and edges (to compute
	// downward reachability + the parent sets) in one statement so both share a
	// single PostgreSQL snapshot under READ COMMITTED; together with
	// lockExplorationGraphMutation, a concurrent BranchReported commit cannot
	// interleave with either the snapshot or the deletions that follow. The
	// graph is small for real tasks.
	kind := map[int64]string{}
	protected := map[int64]bool{}
	relation := map[int64]bool{}
	reReported := map[[2]int64]bool{}
	parentsOf := map[int64][]int64{} // dst -> src of every edge pointing at it (any rel, including covers: members covered by a digest thus have a digest parent and are kept)
	downOf := map[int64][]int64{}    // src -> downward neighbors along yields/derived_from
	// A registered tunnel counts as an origin fact here: the egress proxy routes into it
	// until remove_pivot takes it off the list.
	rows, err := tx.Query(`SELECT 0 AS row_kind, id, 0::bigint AS dst_id, kind,
		CASE WHEN kind='fact' AND state='confirmed' AND payload->>'subtype'='`+FactSubtypeNetworkPivot+`' THEN '`+StateOrigin+`' ELSE state END, COALESCE(origin,''),
		COALESCE(CASE WHEN kind='intent' AND origin='`+OriginTournament+`' AND jsonb_typeof(payload->'branch_reported_findings')='array'
			THEN payload->>'branch_reported_findings' END, '')
		FROM exploration_nodes WHERE exploration_id=$1
		UNION ALL
		SELECT 1 AS row_kind, src_id, dst_id, rel, '', '', ''
		FROM exploration_edges WHERE exploration_id=$1`, s.expID)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var rowKind int
		var idA, idB int64
		var col1, st, origin, reportedJSON string
		if err := rows.Scan(&rowKind, &idA, &idB, &col1, &st, &origin, &reportedJSON); err != nil {
			rows.Close()
			return out, err
		}
		if rowKind == 0 {
			nid, k := idA, col1
			kind[nid] = k
			relation[nid] = k == KindFact && origin == "dreamer"
			if k == KindGoal || (k == KindFact && st == StateOrigin) {
				protected[nid] = true // goals and task root facts are never deleted with an intent
			}
			if reportedJSON != "" {
				var fids []int64
				if err := json.Unmarshal([]byte(reportedJSON), &fids); err == nil {
					for _, fid := range fids {
						reReported[[2]int64{nid, fid}] = true
					}
				}
			}
			continue
		}
		src, dst, rel := idA, idB, col1
		parentsOf[dst] = append(parentsOf[dst], src)
		if rel == RelYields || rel == RelDerivedFrom {
			downOf[src] = append(downOf[src], dst)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return out, err
	}

	// Exclusive cascade: expand downward from the intent; a node joins the
	// deletion set if and only if it is unprotected and every parent of it is
	// already in the set (i.e. it has no incoming path except through deleted
	// nodes). Iterate to a fixed point.
	del := cancelIntentDeletionSet(id, kind, protected, relation, reReported, parentsOf, downOf)

	// Bucket by kind.
	var ids, intentIDs, findingIDs []int64
	for nid := range del {
		ids = append(ids, nid)
		switch kind[nid] {
		case KindIntent:
			intentIDs = append(intentIDs, nid)
			out.Intents++
		case KindFact:
			out.Facts++
		case KindFinding:
			findingIDs = append(findingIDs, nid)
			out.Findings++
		}
	}

	// Each deleted intent: token rollup (preserving irreversible metering), then
	// clear activity. The rollup row's node_id is NULL, so the node_id-based
	// deletion below does not hit it.
	for _, iid := range intentIDs {
		tokenBuckets, err := intentTokenRollup(tx, s.expID, iid)
		if err != nil {
			return out, err
		}
		res, err := tx.Exec(`DELETE FROM activity WHERE exploration_id=$1 AND node_id=$2`, s.expID, iid)
		if err != nil {
			return out, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			out.Activities += n
		}
		for _, bucket := range tokenBuckets {
			metadata, _ := json.Marshal(map[string]any{
				"cancelled_intent_id": iid,
				"token_day":           bucket.Day.Format(time.DateOnly),
				"token_rollup":        true,
			})
			if _, err := tx.Exec(`INSERT INTO activity(
				exploration_id, worker, kind, summary, metadata,
				input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, created_at)
				VALUES ($1,'token-ledger','result',$2,$3,$4,$5,$6,$7,$8)`,
				s.expID, fmt.Sprintf("Token metering for cancelled intent #%d", iid), metadata,
				bucket.Usage.InputTokens, bucket.Usage.OutputTokens,
				bucket.Usage.CacheReadTokens, bucket.Usage.CacheWriteTokens, bucket.Day); err != nil {
				return out, err
			}
		}
		if _, err := tx.Exec(`DELETE FROM side_question_sessions WHERE intent_id=$1`, iid); err != nil {
			return out, err
		}
	}

	// Delete the findings-table row before deleting the finding node (otherwise a
	// node_id=NULL orphan is left behind).
	for _, fid := range findingIDs {
		if _, err := tx.Exec(`DELETE FROM findings WHERE node_id=$1`, fid); err != nil {
			return out, err
		}
	}

	// Delete the nodes (edges are cleaned up via CASCADE). Delete one by one and
	// verify row counts to guard against concurrent changes.
	var removed int64
	for _, nid := range ids {
		res, err := tx.Exec(`DELETE FROM exploration_nodes WHERE id=$1 AND exploration_id=$2`, nid, s.expID)
		if err != nil {
			return out, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			removed += n
		}
	}
	if removed != int64(len(ids)) {
		return out, fmt.Errorf("intent cleanup changed concurrently")
	}
	return out, tx.Commit()
}

// cancelIntentDeletionSet expands downward from id along yields/derived_from and
// returns the nodes exclusively supported by id (excluding goals, origin facts,
// Dreamer relations with downstream work, and findings only re-reported via
// BranchReported).
func cancelIntentDeletionSet(
	id int64,
	kind map[int64]string,
	protected, relation map[int64]bool,
	reReported map[[2]int64]bool,
	parentsOf, downOf map[int64][]int64,
) map[int64]bool {
	del := map[int64]bool{id: true}
	for changed := true; changed; {
		changed = false
		for src := range del {
			for _, dst := range downOf[src] {
				// A finding that src only re-reported (BranchReported) — either explicitly
				// tracked as a proof-attribution edge or, for legacy edges written before
				// tracking existed, older than src — is preserved regardless of ID order.
				if del[dst] || protected[dst] || kind[dst] == KindFinding && (reReported[[2]int64{src, dst}] || dst < src) {
					continue
				}
				// A relation is a guess of Dreamer, so work opened from it is not
				// supported only by the facts that it links.
				if relation[dst] && len(downOf[dst]) > 0 {
					continue
				}
				exclusive := true
				for _, p := range parentsOf[dst] {
					if !del[p] {
						exclusive = false
						break
					}
				}
				if exclusive {
					del[dst] = true
					changed = true
				}
			}
		}
	}
	return del
}

type tokenUsageBucket struct {
	Day   time.Time
	Usage TokenUsage
}

// intentTokenRollup returns exactly-once usage grouped by its original UTC day.
// Each result terminates one run. A result carrying usage is authoritative; an
// older error/cancel result without usage falls back to the latest cumulative
// usage frame since the previous result. A trailing frame represents a run that
// was interrupted before its terminal result could be persisted.
func intentTokenRollup(tx *sql.Tx, explorationID, intentID int64) ([]tokenUsageBucket, error) {
	rows, err := tx.Query(`SELECT kind, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, created_at
		FROM activity
		WHERE exploration_id=$1 AND node_id=$2 AND kind IN ('usage','result')
		ORDER BY id`, explorationID, intentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	byDay := make(map[time.Time]TokenUsage)
	add := func(at time.Time, usage TokenUsage) {
		if usage.InputTokens == 0 && usage.OutputTokens == 0 &&
			usage.CacheReadTokens == 0 && usage.CacheWriteTokens == 0 {
			return
		}
		utc := at.UTC()
		day := time.Date(utc.Year(), utc.Month(), utc.Day(), 0, 0, 0, 0, time.UTC)
		total := byDay[day]
		total.add(usage)
		byDay[day] = total
	}

	var pending TokenUsage
	var pendingAt time.Time
	hasPending := false
	for rows.Next() {
		var kind string
		var input, output, read, write sql.NullInt64
		var createdAt time.Time
		if err := rows.Scan(&kind, &input, &output, &read, &write, &createdAt); err != nil {
			return nil, err
		}
		current := TokenUsage{
			InputTokens:      int(input.Int64),
			OutputTokens:     int(output.Int64),
			CacheReadTokens:  int(read.Int64),
			CacheWriteTokens: int(write.Int64),
		}
		hasCurrent := input.Valid || output.Valid || read.Valid || write.Valid
		if kind == "usage" {
			if hasCurrent {
				pending, pendingAt, hasPending = current, createdAt, true
			}
			continue
		}

		if hasCurrent {
			// Preserve a partially populated legacy terminal row by filling only its
			// missing dimensions from the latest cumulative usage frame.
			if hasPending {
				if !input.Valid {
					current.InputTokens = pending.InputTokens
				}
				if !output.Valid {
					current.OutputTokens = pending.OutputTokens
				}
				if !read.Valid {
					current.CacheReadTokens = pending.CacheReadTokens
				}
				if !write.Valid {
					current.CacheWriteTokens = pending.CacheWriteTokens
				}
			}
			add(createdAt, current)
		} else if hasPending {
			add(createdAt, pending)
		}
		pending, pendingAt, hasPending = TokenUsage{}, time.Time{}, false
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if hasPending {
		add(pendingAt, pending)
	}

	buckets := make([]tokenUsageBucket, 0, len(byDay))
	for day, usage := range byDay {
		buckets = append(buckets, tokenUsageBucket{Day: day, Usage: usage})
	}
	sort.Slice(buckets, func(i, j int) bool { return buckets[i].Day.Before(buckets[j].Day) })
	return buckets, nil
}

func (u *TokenUsage) add(other TokenUsage) {
	u.InputTokens += other.InputTokens
	u.OutputTokens += other.OutputTokens
	u.CacheReadTokens += other.CacheReadTokens
	u.CacheWriteTokens += other.CacheWriteTokens
}

const nodeCols = `id, kind, payload, priority, state, COALESCE(origin,''), COALESCE(owner,''), COALESCE(blocked_reason,''), COALESCE(delete_reason,''), created_at`

func scanNode(sc interface{ Scan(...any) error }) (*Node, error) {
	var n Node
	var payload []byte
	if err := sc.Scan(&n.ID, &n.Kind, &payload, &n.Priority, &n.State, &n.Origin, &n.Owner, &n.BlockedReason, &n.DeleteReason, &n.CreatedAt); err != nil {
		return nil, err
	}
	n.Payload = json.RawMessage(payload)
	if n.Kind == KindIntent {
		n.Payload = withoutIntentRecord(payload)
	}
	return &n, nil
}

func scanNodes(rows *sql.Rows) ([]*Node, error) {
	var out []*Node
	for rows.Next() {
		n, err := scanNode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// ListByKind lists nodes of a kind (newest first).
func (s *ExplorationStore) ListByKind(kind string, limit int) ([]*Node, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := s.db.Query(`SELECT `+nodeCols+` FROM exploration_nodes
WHERE exploration_id=$1 AND kind=$2 ORDER BY id DESC LIMIT $3`, s.expID, kind, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanNodes(rows)
}

// NodesInState lists this exploration's nodes of a kind in one state, oldest first.
func (s *ExplorationStore) NodesInState(kind, state string, limit int) ([]*Node, error) {
	rows, err := s.db.Query(`SELECT `+nodeCols+` FROM exploration_nodes
WHERE exploration_id=$1 AND kind=$2 AND state=$3 ORDER BY id LIMIT $4`, s.expID, kind, state, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanNodes(rows)
}

// lastSteps is how far LastStep looks back: more than the calls an agent makes at once.
const lastSteps = 40

// LastStep returns the current step of an intent's worker, or with a nil nodeID of
// the named agent: of several tool calls at once the newest that still runs, else the
// latest visible step. It returns nil when there is none.
func (s *ExplorationStore) LastStep(nodeID *int64, worker string) (*Activity, error) {
	where, arg := "node_id=$2", any(worker)
	if nodeID != nil {
		arg = *nodeID
	} else {
		where = "worker=$2"
	}
	rows, err := s.db.Query(`SELECT id, COALESCE(kind,''), COALESCE(tool,''), COALESCE(tool_use_id,''), is_error, COALESCE(summary,''), created_at FROM activity
WHERE exploration_id=$1 AND `+where+` AND kind IN ('tool_use','tool_result','text','thinking','result','usage') ORDER BY id DESC LIMIT $3`, s.expID, arg, lastSteps)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var last *Activity
	finished, turnOver := map[string]bool{}, false
	for rows.Next() {
		var a Activity
		if err := rows.Scan(&a.ID, &a.Kind, &a.Tool, &a.ToolUseID, &a.IsError, &a.Summary, &a.CreatedAt); err != nil {
			return nil, err
		}
		if a.Kind == "usage" { // written when all calls of a turn are back
			if last != nil {
				break
			}
			turnOver = true
			continue
		}
		if last == nil {
			last = &a
		}
		if a.Kind == "tool_result" && !turnOver {
			finished[a.ToolUseID] = true
			continue
		}
		if a.Kind != "tool_use" || turnOver {
			break
		}
		if a.ToolUseID != "" && !finished[a.ToolUseID] {
			return &a, nil
		}
	}
	return last, rows.Err()
}

// ListByKindPage returns one newest-first page of nodes of a kind for reverse
// pagination: up to `limit` nodes with id < `before` (before<=0 = the newest page).
// hasMore reports whether still-older nodes exist, so a client (e.g. the worker
// session list) can page past the old fixed cap instead of losing older intents.
func (s *ExplorationStore) ListByKindPage(kind string, before int64, limit int) ([]*Node, bool, error) {
	if limit <= 0 {
		limit = 300
	}
	rows, err := s.db.Query(`SELECT `+nodeCols+` FROM exploration_nodes
WHERE exploration_id=$1 AND kind=$2 AND ($3 <= 0 OR id < $3)
ORDER BY id DESC LIMIT $4`, s.expID, kind, before, limit+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	nodes, err := scanNodes(rows)
	if err != nil {
		return nil, false, err
	}
	hasMore := len(nodes) > limit
	if hasMore {
		nodes = nodes[:limit]
	}
	return nodes, hasMore, nil
}

// CollectKindPages accumulates every newest-first page returned by fetch until
// no older pages remain.
func CollectKindPages(fetch func(before int64) ([]*Node, bool, error)) ([]*Node, error) {
	var all []*Node
	var before int64
	for {
		page, hasMore, err := fetch(before)
		if err != nil {
			return nil, err
		}
		all = append(all, page...)
		if !hasMore || len(page) == 0 {
			return all, nil
		}
		nextBefore := page[len(page)-1].ID
		if nextBefore <= 0 || (before > 0 && nextBefore >= before) {
			return all, nil
		}
		before = nextBefore
	}
}

// ListAllByKind returns every node of a kind (newest-first) by paging through
// ListByKindPage instead of stopping at a single fixed limit.
func (s *ExplorationStore) ListAllByKind(kind string, pageSize int) ([]*Node, error) {
	return CollectKindPages(func(before int64) ([]*Node, bool, error) {
		return s.ListByKindPage(kind, before, pageSize)
	})
}

// listByKindPageFiltered is ListByKindPage with an optional summary keyword
// filter (payload->>'summary' ILIKE %q%). Fetches one extra row so the caller can
// probe hasMore. Empty q = no filter. Newest-first by id.
func (s *ExplorationStore) listByKindPageFiltered(kind string, before int64, limit int, q string) ([]*Node, error) {
	where := `exploration_id=$1 AND kind=$2 AND ($3 <= 0 OR id < $3)`
	args := []any{s.expID, kind, before}
	if q != "" {
		args = append(args, likeContains(q))
		where += fmt.Sprintf(` AND payload->>'summary' ILIKE $%d`, len(args))
	}
	args = append(args, limit+1)
	rows, err := s.db.Query(`SELECT `+nodeCols+` FROM exploration_nodes
WHERE `+where+` ORDER BY id DESC LIMIT $`+fmt.Sprintf("%d", len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanNodes(rows)
}

// countByKindFiltered counts nodes of a kind under the same summary filter, for a
// page's total. Empty q = count all of that kind.
func (s *ExplorationStore) countByKindFiltered(kind, q string) (int, error) {
	where := `exploration_id=$1 AND kind=$2`
	args := []any{s.expID, kind}
	if q != "" {
		args = append(args, likeContains(q))
		where += fmt.Sprintf(` AND payload->>'summary' ILIKE $%d`, len(args))
	}
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM exploration_nodes WHERE `+where, args...).Scan(&n)
	return n, err
}

// CountFinishedIntents counts this exploration's intents in a terminal explored
// state (done/blocked/exhausted) — graph_overview's done_intents_total, so the planner
// knows recent_done_intents (capped at a recent window) is a truncated view and
// stays cautious about "already tried" dedup. Excludes 'stopped' (killed/deleted),
// matching exactly what recent_done_intents surfaces.
func (s *ExplorationStore) CountFinishedIntents() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent' AND state IN ('done','blocked','exhausted')`, s.expID).Scan(&n)
	return n, err
}

// CountOpenIntents counts this exploration's open intents — graph_overview's
// frontier_open, so the planner knows open_intents (capped at the top-N by
// priority) is a truncated view and there may be more claimable work.
func (s *ExplorationStore) CountOpenIntents() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent' AND state='open'`, s.expID).Scan(&n)
	return n, err
}

// GetNode returns one node of this exploration by id (nil, nil if not found).
func (s *ExplorationStore) GetNode(id int64) (*Node, error) {
	return s.GetNodeContext(context.Background(), id)
}

func (s *ExplorationStore) GetNodeContext(ctx context.Context, id int64) (*Node, error) {
	n, err := scanNode(s.db.QueryRowContext(ctx, `SELECT `+nodeCols+` FROM exploration_nodes WHERE id=$1 AND exploration_id=$2`, id, s.expID))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return n, err
}

// Small ordered pages let PostgreSQL stop at the limit without sorting an
// entire graph of potentially large payloads.
const nodesReadPageSize = 2000

// Nodes lists nodes in ascending ID order (for graph viz).
func (s *ExplorationStore) Nodes(limit int) ([]*Node, error) {
	if limit <= 0 {
		limit = nodesReadPageSize
	}
	const first = `SELECT ` + nodeCols + ` FROM exploration_nodes WHERE exploration_id=$1 ORDER BY id LIMIT $2`
	const next = `SELECT ` + nodeCols + ` FROM exploration_nodes WHERE exploration_id=$1 AND id>$2 ORDER BY id LIMIT $3`
	ctx := context.Background()
	read := func(q contextQuerier, query string, args ...any) ([]*Node, error) {
		rows, err := q.QueryContext(ctx, query, args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		return scanNodes(rows)
	}
	if limit <= nodesReadPageSize {
		return read(s.db, first, s.expID, limit)
	}
	// All pages must see the same nodes and payloads as a single SELECT.
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	out, err := read(tx, first, s.expID, nodesReadPageSize)
	if err != nil {
		return nil, err
	}
	for n := len(out); n == nodesReadPageSize && len(out) < limit; {
		page, err := read(tx, next, s.expID, out[len(out)-1].ID, min(nodesReadPageSize, limit-len(out)))
		if err != nil {
			return nil, err
		}
		out = append(out, page...)
		n = len(page)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}

// NodeFilter narrows a NodesPage query. Empty fields include every value.
type NodeFilter struct {
	Kinds  []string // exploration_nodes.kind
	States []string // exploration_nodes.state
	Query  string   // case-insensitive substring over payload text / origin
	Asc    bool     // true = oldest first (replay); default newest first (broadcast)

	Blockers string // not empty: also what is or was a blocker; ask of Blockers (autoar_blockers.go)
}

// NodesPage returns one 1-based page of this exploration's nodes plus the total
// matching count. The broadcast board reads the graph as a time series, so it
// pages in SQL rather than pulling the whole graph like Nodes does. Ordering is
// by id, which is BIGSERIAL and therefore creation order — stable when several
// nodes share a created_at second.
func (s *ExplorationStore) NodesPage(f NodeFilter, page, size int) ([]*Node, int, error) {
	if page < 1 {
		page = 1
	}
	if size <= 0 {
		size = 20
	}
	if size > 200 {
		size = 200
	}
	offset := (page - 1) * size

	conds := []string{"exploration_id=$1"}
	args := []any{s.expID}
	addIn := func(column string, values []string) {
		if len(values) == 0 {
			return
		}
		marks := make([]string, 0, len(values))
		for _, v := range values {
			args = append(args, v)
			marks = append(marks, "$"+fmt.Sprint(len(args)))
		}
		conds = append(conds, column+" IN ("+strings.Join(marks, ",")+")")
	}
	addIn("kind", f.Kinds)
	if f.Blockers != "" {
		args = append(args, f.Blockers)
		kind := fmt.Sprintf(blockerNodes, len(args))
		if len(f.Kinds) > 0 {
			kind = "(" + conds[1] + " OR " + kind + ")"
		}
		conds = append(conds[:1], kind)
	}
	addIn("state", f.States)
	if q := strings.TrimSpace(f.Query); q != "" {
		args = append(args, likeContainsJSON(q), likeContains(q))
		ors := []string{
			"payload::text ILIKE ANY($" + fmt.Sprint(len(args)-1) + "::text[])",
			"COALESCE(origin,'') ILIKE $" + fmt.Sprint(len(args)),
		}
		// A bare number (or the "#"-prefixed form the UI shows, e.g. "#41") is
		// treated as an exact node-id match, making it easy to jump to a node.
		if idStr := strings.TrimPrefix(q, "#"); idStr != "" {
			if id, err := strconv.ParseInt(idStr, 10, 64); err == nil {
				args = append(args, id)
				ors = append(ors, "id = $"+fmt.Sprint(len(args)))
			}
		}
		conds = append(conds, "("+strings.Join(ors, " OR ")+")")
	}
	where, args, err := s.shownNodes(" WHERE "+strings.Join(conds, " AND "), args, f.Query)
	if err != nil {
		return nil, 0, err
	}

	var total int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM exploration_nodes`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	order := "DESC"
	if f.Asc {
		order = "ASC"
	}
	args = append(args, size, offset)
	rows, err := s.db.Query(`SELECT `+nodeCols+` FROM exploration_nodes`+where+
		` ORDER BY id `+order+
		` LIMIT $`+fmt.Sprint(len(args)-1)+` OFFSET $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	nodes, err := scanNodes(rows)
	if err != nil {
		return nil, 0, err
	}
	return nodes, total, nil
}

// NodesByIDs loads the given nodes of this exploration in id order. Used to
// resolve the neighbours of a broadcast-board page without fetching the whole
// graph.
func (s *ExplorationStore) NodesByIDs(ids []int64) ([]*Node, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	marks, args := inListArgs(s.expID, ids)
	rows, err := s.db.Query(`SELECT `+nodeCols+` FROM exploration_nodes
WHERE exploration_id=$1 AND id IN (`+marks+`) ORDER BY id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanNodes(rows)
}

// EdgesTouching returns every edge with one end among ids — the broadcast board
// uses it to spell out where a node came from and what it produced.
func (s *ExplorationStore) EdgesTouching(ids []int64) ([]Edge, error) {
	return s.EdgesTouchingContext(context.Background(), ids)
}

func (s *ExplorationStore) EdgesTouchingContext(ctx context.Context, ids []int64) ([]Edge, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	list, args := inListArgs(s.expID, ids)
	return queryListContext(ctx, s.db, scanEdge, `SELECT src_id, rel, dst_id FROM exploration_edges
WHERE exploration_id=$1 AND (src_id IN (`+list+`) OR dst_id IN (`+list+`))`, args...)
}

func scanEdge(rows *sql.Rows) (Edge, error) {
	var e Edge
	err := rows.Scan(&e.From, &e.Rel, &e.To)
	return e, err
}

// Edge is one row from exploration_edges.
type Edge struct {
	From int64
	Rel  string
	To   int64
}

// Edges lists exploration edges (for graph viz).
func (s *ExplorationStore) Edges(limit int) ([]Edge, error) {
	if limit <= 0 {
		limit = 5000
	}
	return queryList(s.db, scanEdge, `SELECT src_id, rel, dst_id FROM exploration_edges WHERE exploration_id=$1 LIMIT $2`, s.expID, limit)
}

// FactsYielded returns the ids of fact nodes an intent produced (intent --yields-->
// fact), oldest first. Used to spell out the round's incremental facts to the planner
// alongside the finished worker's output. Best-effort: returns nil for an intent with
// no facts (or a missing one).
func (s *ExplorationStore) FactsYielded(intentID int64) ([]int64, error) {
	rows, err := s.db.Query(`SELECT n.id
		FROM exploration_edges e
		JOIN exploration_nodes n ON n.id=e.dst_id AND n.exploration_id=e.exploration_id
		WHERE e.exploration_id=$1 AND e.src_id=$2 AND e.rel=$3 AND n.kind=$4
		ORDER BY n.id`, s.expID, intentID, RelYields, KindFact)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// FindingLineage returns the sub-DAG that leads FROM the exploration root TO the
// given node: the node itself plus all its ancestors (nodes reverse-reachable by
// following edges backward), and every edge whose both endpoints are in that set.
// Used to render "how this finding was reached" — origin → … → finding. Returns
// empty (not error) for a nonexistent node.
func (s *ExplorationStore) FindingLineage(nodeID int64) ([]*Node, []Edge, error) {
	// anc = the node + everything that can reach it via edges (walk src<-dst).
	nodeRows, err := s.db.Query(lineageAncestorsCTE+`
SELECT `+nodeCols+`
FROM exploration_nodes
WHERE exploration_id = $1 AND id IN (SELECT id FROM anc)
ORDER BY id`, s.expID, nodeID)
	if err != nil {
		return nil, nil, err
	}
	nodes, err := scanNodes(nodeRows)
	if err != nil {
		return nil, nil, err
	}
	if len(nodes) == 0 {
		return nil, nil, nil
	}
	// edges among the ancestor set only (the lineage's internal relations).
	edges, err := queryList(s.db, scanEdge, lineageAncestorsCTE+`
SELECT src_id, rel, dst_id
FROM exploration_edges
WHERE exploration_id = $1
  AND src_id IN (SELECT id FROM anc)
  AND dst_id IN (SELECT id FROM anc)`, s.expID, nodeID)
	if err != nil {
		return nil, nil, err
	}
	return nodes, edges, nil
}

const lineageAncestorsCTE = `
WITH RECURSIVE anc(id) AS (
    SELECT $2::bigint
  UNION
    SELECT e.src_id
    FROM exploration_edges e
    JOIN anc ON e.dst_id = anc.id
    WHERE e.exploration_id = $1
)`

// FindingIntents maps each finding id to the intent that produced it (the
// intent --yields--> finding edge; report_finding links it; the last report counts, see
// BranchReported). Findings with no
// producing intent are absent. Precise (JOIN, no edge-scan limit).
func (s *ExplorationStore) FindingIntents() (map[int64]int64, error) {
	return queryIDMap(s.db, `SELECT e.dst_id, e.src_id
FROM exploration_edges e
JOIN exploration_nodes n ON n.id = e.dst_id AND n.exploration_id = e.exploration_id
WHERE e.exploration_id=$1 AND e.rel=$2 AND n.kind='finding'
ORDER BY e.created_at, e.src_id`, s.expID, RelYields)
}

// FactOnlyIntent is one intent that yielded facts and no finding — the measurable
// form of «proved but not registered».
type FactOnlyIntent struct {
	IntentID int64
	Summary  string
	Facts    int
}

// FactOnlyIntents returns the intents of this exploration that yielded at least one
// fact node and zero finding nodes, newest first, capped at limit.
//
// Why it exists: on the run record, three runs out of twelve had EVERY
// fact-producing intent register nothing (3/3, 3/3, 2/2 — llm/agent logs of the
// 2026-11-22 stand). Facts were proven, findings never reached the registry, and
// nothing in the graph connected the two, so the planner could not notice.
// The counter is deliberately about the intent, not the fact: a fact carries no
// "this is a defect" flag, while an intent that produced facts has finished work
// whose result the planner can judge.
//
// limit<=0 falls back to 10: a planner round acts on a handful, and the whole
// point is a nudge, not an inventory.
func (s *ExplorationStore) FactOnlyIntents(limit int) ([]FactOnlyIntent, error) {
	if limit <= 0 {
		limit = 10
	}
	return queryList(s.db, func(rows *sql.Rows) (FactOnlyIntent, error) {
		var r FactOnlyIntent
		err := rows.Scan(&r.IntentID, &r.Summary, &r.Facts)
		return r, err
	}, factOnlyIntentsSQL, s.expID, RelYields, KindFact, limit)
}

// factOnlyIntentsSQL is the query of FactOnlyIntents. Parameters: exploration, RelYields,
// KindFact, limit.
//
// PostgreSQL expects one row of a task that its statistics do not know yet. The index on
// the exploration then looks as good as the one on the node id, and each lookup reads the
// whole task. So a node is found by its id alone: PostgreSQL moves no condition into or out
// of a sub-select with OFFSET 0. The exploration is compared outside, because inside its
// index could be used again. The intents are sorted before their edges are looked up, so
// that the query can stop at the limit.
const factOnlyIntentsSQL = `SELECT i.id, COALESCE(i.payload->>'summary',''), y.facts
FROM (
  SELECT id, payload FROM exploration_nodes
  WHERE exploration_id=$1 AND kind='intent' AND state IN ('done','blocked','exhausted','stopped')
  ORDER BY id DESC
) i
CROSS JOIN LATERAL (
  SELECT count(*) FILTER (WHERE n.kind=$3) AS facts, count(*) FILTER (WHERE n.kind='finding') AS findings
  FROM exploration_edges e
  JOIN LATERAL (SELECT * FROM exploration_nodes WHERE id=e.dst_id OFFSET 0) n ON n.exploration_id=e.exploration_id
  WHERE e.exploration_id=$1 AND e.src_id=i.id AND e.rel=$2
) y
WHERE y.facts>0 AND y.findings=0
ORDER BY i.id DESC
LIMIT $4`

// FindingIntentsTerminal is the inherited-history variant: it returns finding
// lineage only when the producing intent has reached an immutable terminal
// state. This keeps a source task's live worker topology private.
func (s *ExplorationStore) FindingIntentsTerminal() (map[int64]int64, error) {
	return queryIDMap(s.db, `SELECT e.dst_id, e.src_id
	FROM exploration_edges e
	JOIN exploration_nodes finding ON finding.id=e.dst_id AND finding.exploration_id=e.exploration_id
	JOIN exploration_nodes intent ON intent.id=e.src_id AND intent.exploration_id=e.exploration_id
	WHERE e.exploration_id=$1 AND e.rel=$2 AND finding.kind='finding'
	  AND intent.kind='intent' AND intent.state IN ('done','blocked','exhausted','stopped')`, s.expID, RelYields)
}

// Frontier returns open intents ordered by priority desc then id (FIFO tiebreak).
func (s *ExplorationStore) Frontier(limit int) ([]*Node, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.Query(`SELECT `+nodeCols+` FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent' AND state='open'
ORDER BY priority DESC, id ASC LIMIT $2`, s.expID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanNodes(rows)
}

// FrontierAfter returns the next page of open intents strictly after
// (afterPriority, afterID) in frontier order (priority DESC, id ASC).
func (s *ExplorationStore) FrontierAfter(afterPriority int, afterID int64, limit int) ([]*Node, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.Query(`SELECT `+nodeCols+` FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent' AND state='open'
AND (priority < $2 OR (priority = $2 AND id > $3))
ORDER BY priority DESC, id ASC LIMIT $4`, s.expID, afterPriority, afterID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanNodes(rows)
}

// HasActiveIntent reports whether this exploration has any intent still in play:
// open, running or paused. plannerLoop uses it to decide whether a task with no
// open goal is finished. A paused intent waits for the operator, and a done task
// refuses the reply, so it keeps the task open until it is resumed or deleted.
func (s *ExplorationStore) HasActiveIntent() (bool, error) {
	var exists bool
	err := s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent' AND state IN ('open','running','paused'))`, s.expID).Scan(&exists)
	return exists, err
}

// ActiveIntents returns every intent that HasActiveIntent counts, newest first.
// It has no limit, so a caller that acts on each of them does not miss old ones.
func (s *ExplorationStore) ActiveIntents() ([]*Node, error) {
	rows, err := s.db.Query(`SELECT `+nodeCols+` FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent' AND state IN ('open','running','paused') ORDER BY id DESC`, s.expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanNodes(rows)
}

// HasOpenGoal reports whether this exploration still has any goal in state 'open'.
// false ⇒ all goals are met/abandoned (or the task has no goals) ⇒ enter the
// goalless (human-dispatched) branch: the planner stops, and whether the task
// ends is instead decided by whether the frontier is drained. Both met and
// abandoned count as "settled".
func (s *ExplorationStore) HasOpenGoal() (bool, error) {
	var exists bool
	err := s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM exploration_nodes
WHERE exploration_id=$1 AND kind='goal' AND state='open')`, s.expID).Scan(&exists)
	return exists, err
}

// OpenGoalFingerprint returns a stable fingerprint of the open-goal set: the
// sorted goal ids joined by commas, "" when none. Planner quiet-mode (#79) uses
// it to tell "the goal set changed since the last planning round" apart from
// "nothing the plan depends on changed".
func (s *ExplorationStore) OpenGoalFingerprint() (string, error) {
	rows, err := s.db.Query(`SELECT id FROM exploration_nodes
WHERE exploration_id=$1 AND kind='goal' AND state='open' ORDER BY id`, s.expID)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return "", err
		}
		ids = append(ids, strconv.FormatInt(id, 10))
	}
	return strings.Join(ids, ","), rows.Err()
}

// ClaimIntent atomically moves an open intent to running. Returns true if claimed.
func (s *ExplorationStore) ClaimIntent(id int64, owner string) (bool, error) {
	token, err := s.ClaimIntentToken(id, owner)
	return token != "", err
}

// ClaimIntentToken is ClaimIntent returning the claim's unclaim token ("" when
// the intent was not claimable). Every claim gets a fresh random token and
// starts its lease (last_heartbeat_at) in the same statement; the claimer must
// present the token to HeartbeatIntentClaim and to the SettleIntentClaim* writes.
func (s *ExplorationStore) ClaimIntentToken(id int64, owner string) (string, error) {
	token, err := newUnclaimToken()
	if err != nil {
		return "", err
	}
	res, err := s.db.Exec(`UPDATE exploration_nodes SET state='running', owner=$1, unclaim_token=$4, last_heartbeat_at=now()
WHERE id=$2 AND exploration_id=$3 AND kind='intent' AND state='open' AND `+intentReadySQL, owner, id, s.expID, token)
	if err != nil {
		return "", err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return "", nil
	}
	return token, nil
}

// ClaimPausedIntentToken is the paused->running counterpart of ClaimIntentToken
// (the human-message path, which never goes through 'open'). It applies the same
// column updates as CompareAndSetIntentState(id, "paused", "running") and starts
// a claim with a fresh token. Returns "" when the intent is no longer paused.
func (s *ExplorationStore) ClaimPausedIntentToken(id int64) (string, error) {
	token, err := newUnclaimToken()
	if err != nil {
		return "", err
	}
	res, err := s.db.Exec(`UPDATE exploration_nodes
SET state='running', blocked_reason=NULL, content_version=content_version+1, completed_at=NULL, unclaim_token=$3, last_heartbeat_at=now()
WHERE id=$1 AND exploration_id=$2 AND kind='intent' AND state='paused'`, id, s.expID, token)
	if err != nil {
		return "", err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return "", nil
	}
	return token, nil
}

// HeartbeatIntentClaim renews the lease of the claim identified by token. It
// touches the row only while token is the running intent's current unclaim
// token; otherwise it returns ErrIntentClaimLost and writes nothing.
func (s *ExplorationStore) HeartbeatIntentClaim(id int64, token string) error {
	return s.HeartbeatIntentClaimContext(context.Background(), id, token)
}

// HeartbeatIntentClaimContext is HeartbeatIntentClaim bounded by ctx, so a
// hung statement cannot stall the caller past its deadline.
func (s *ExplorationStore) HeartbeatIntentClaimContext(ctx context.Context, id int64, token string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE exploration_nodes SET last_heartbeat_at=now()
WHERE id=$1 AND exploration_id=$2 AND kind='intent' AND state='running' AND unclaim_token=$3`, id, s.expID, token)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fmt.Errorf("%w: heartbeat for intent %d rejected", ErrIntentClaimLost, id)
	}
	return nil
}

// SettleIntentClaim is the fenced write of a worker's intent result: it moves
// the running intent to state and releases the claim, but only while token is
// still the intent's current unclaim token. A worker whose claim was taken over
// gets ErrIntentClaimLost and nothing is written. ErrIntentStateConflict means
// the claim is still the caller's but the intent left 'running' concurrently.
func (s *ExplorationStore) SettleIntentClaim(id int64, token, state string) error {
	terminal := state == "done" || state == "blocked" || state == "exhausted" || state == "stopped"
	res, err := s.db.Exec(`UPDATE exploration_nodes
SET state=$1, blocked_reason=NULL, content_version=content_version+1, completed_at = CASE WHEN $5 THEN now() ELSE NULL END, unclaim_token=NULL
WHERE id=$2 AND exploration_id=$3 AND kind='intent' AND state='running' AND unclaim_token=$4`, state, id, s.expID, token, terminal)
	return s.settleIntentClaimResult(id, token, res, err)
}

// SettleIntentClaimBlocked is the fenced counterpart of SetIntentBlockedReason:
// it settles the running intent as blocked with reason under the same token
// check as SettleIntentClaim.
func (s *ExplorationStore) SettleIntentClaimBlocked(id int64, token, reason string) error {
	res, err := s.db.Exec(`UPDATE exploration_nodes
SET state='blocked', blocked_reason=NULLIF($1,''), completed_at=now(), unclaim_token=NULL
WHERE id=$2 AND exploration_id=$3 AND kind='intent' AND state='running' AND unclaim_token=$4`, reason, id, s.expID, token)
	return s.settleIntentClaimResult(id, token, res, err)
}

// settleIntentClaimResult turns a fenced settle that matched no row into the
// explicit rejection: claim lost unless the token is still the current one.
func (s *ExplorationStore) settleIntentClaimResult(id int64, token string, res sql.Result, err error) error {
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 1 {
		return nil
	}
	var current sql.NullString
	err = s.db.QueryRow(`SELECT unclaim_token FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='intent'`, id, s.expID).Scan(&current)
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	if current.Valid && current.String == token {
		return fmt.Errorf("%w: intent %d is no longer in the running state", ErrIntentStateConflict, id)
	}
	return fmt.Errorf("%w: result write for intent %d rejected", ErrIntentClaimLost, id)
}

// Stats returns node counts grouped by kind (for dashboard).
func (s *ExplorationStore) Stats() (map[string]int, error) {
	rows, err := s.db.Query(`SELECT kind, count(*) FROM exploration_nodes WHERE exploration_id=$1 GROUP BY kind`, s.expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var k string
		var c int
		if err := rows.Scan(&k, &c); err != nil {
			return nil, err
		}
		out[k] = c
	}
	return out, rows.Err()
}

// --- activity (poll by global id cursor) ---

// queryRower is the subset of *sql.DB and *sql.Tx that AppendActivity needs,
// so a replay can insert the activity and delete the outbox row together.
type queryRower interface {
	QueryRow(query string, args ...any) *sql.Row
}

// AppendActivity records one worker step and returns its id.
func (s *ExplorationStore) AppendActivity(a Activity) (int64, error) {
	return s.appendActivity(s.db, a)
}

func (s *ExplorationStore) appendActivity(q queryRower, a Activity) (int64, error) {
	metadata := a.Metadata
	if len(metadata) == 0 {
		metadata = json.RawMessage(`{}`)
	}
	var id int64
	err := q.QueryRow(`
INSERT INTO activity(exploration_id, node_id, worker, kind, tool, tool_use_id, is_error, summary, detail, metadata, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, main_seg)
VALUES ($1,$2,NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),NULLIF($6,''),$7,NULLIF($8,''),NULLIF($9,''),$10,$11,$12,$13,$14,$15)
RETURNING id`, s.expID, a.NodeID, utf8Clean(a.Worker), utf8Clean(a.Kind), utf8Clean(a.Tool), utf8Clean(a.ToolUseID), a.IsError, utf8Clean(a.Summary), utf8Clean(a.Detail),
		jsonbClean(metadata), a.InputTokens, a.OutputTokens, a.CacheReadTokens, a.CacheWriteTokens, a.MainSeg).Scan(&id)
	return id, err
}

func (s *ExplorationStore) appendActivityCtx(ctx context.Context, tx *sql.Tx, a Activity) (int64, error) {
	metadata := a.Metadata
	if len(metadata) == 0 {
		metadata = json.RawMessage(`{}`)
	}
	var id int64
	err := tx.QueryRowContext(ctx, `
INSERT INTO activity(exploration_id, node_id, worker, kind, tool, tool_use_id, is_error, summary, detail, metadata, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, main_seg)
VALUES ($1,$2,NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),NULLIF($6,''),$7,NULLIF($8,''),NULLIF($9,''),$10,$11,$12,$13,$14,$15)
RETURNING id`, s.expID, a.NodeID, utf8Clean(a.Worker), utf8Clean(a.Kind), utf8Clean(a.Tool), utf8Clean(a.ToolUseID), a.IsError, utf8Clean(a.Summary), utf8Clean(a.Detail),
		jsonbClean(metadata), a.InputTokens, a.OutputTokens, a.CacheReadTokens, a.CacheWriteTokens, a.MainSeg).Scan(&id)
	return id, err
}

func (s *ExplorationStore) taskActiveForOOBTx(ctx context.Context, tx *sql.Tx, taskID int64, forShare bool) (bool, error) {
	query := `SELECT status, paused, queued, deleted_at IS NULL
FROM tasks
WHERE id=$1 AND exploration_id=$2
FOR KEY SHARE`
	if forShare {
		query = `SELECT status, paused, queued, deleted_at IS NULL
FROM tasks
WHERE id=$1 AND exploration_id=$2
FOR SHARE`
	}
	var status string
	var paused, queued, alive bool
	err := tx.QueryRowContext(ctx, query, taskID, s.expID).Scan(&status, &paused, &queued, &alive)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !alive || paused || queued {
		return false, nil
	}
	return status == "created" || status == "running", nil
}

// RecordDNSLogOOBTx atomically writes an asynchronous DNSLog OOB callback
// activity, its observed target_response fact, and optional intent link inside
// one transaction. It verifies that the owning task row is still active both
// before writing (FOR KEY SHARE, so concurrent pause is not blocked while a
// write waits on another lock) and right before commit (FOR SHARE, observing
// any concurrent pause, terminal transition, or deletion). When commitFn is
// non-nil, it is invoked right before commit to check in-memory pause/delete
// barriers and call txCommit; returning (false, nil) rolls back all writes.
func (s *ExplorationStore) RecordDNSLogOOBTx(
	ctx context.Context,
	taskID int64,
	act Activity,
	factPayload map[string]any,
	intentID int64,
	commitFn func(actID, factID int64, txCommit func() error) (bool, error),
) (actID int64, factID int64, committed bool, err error) {
	if s == nil || s.db == nil || taskID <= 0 {
		return 0, 0, false, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return 0, 0, false, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, false, err
	}
	defer tx.Rollback()

	active, err := s.taskActiveForOOBTx(ctx, tx, taskID, false)
	if err != nil || !active {
		return 0, 0, false, err
	}

	linkIntent := false
	if intentID > 0 {
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM exploration_nodes WHERE id=$1 AND exploration_id=$2)`, intentID, s.expID).Scan(&linkIntent); err != nil {
			return 0, 0, false, err
		}
		if linkIntent {
			iid := intentID
			act.NodeID = &iid
		} else {
			act.NodeID = nil
		}
	}

	actID, err = s.appendActivityCtx(ctx, tx, act)
	if err != nil {
		return 0, 0, false, err
	}

	payload := make(map[string]any, len(factPayload))
	for k, v := range factPayload {
		payload[k] = v
	}
	if actID > 0 {
		payload["provenance"] = "recorded_activity"
		payload["provenance_activity_id"] = actID
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return 0, 0, false, err
	}
	if err := tx.QueryRowContext(ctx, `
INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
		s.expID, KindFact, string(jsonbClean(raw)), 0, "confirmed", "dnslog").Scan(&factID); err != nil {
		return 0, 0, false, err
	}

	if linkIntent {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id) VALUES ($1,$2,$3,$4)
ON CONFLICT (exploration_id, src_id, rel, dst_id) DO NOTHING`,
			s.expID, intentID, RelYields, factID); err != nil {
			return 0, 0, false, err
		}
	}

	active, err = s.taskActiveForOOBTx(ctx, tx, taskID, true)
	if err != nil || !active {
		return 0, 0, false, err
	}
	if err := ctx.Err(); err != nil {
		return 0, 0, false, err
	}

	if commitFn != nil {
		ok, err := commitFn(actID, factID, tx.Commit)
		if err != nil || !ok {
			return 0, 0, false, err
		}
		return actID, factID, true, nil
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, false, err
	}
	return actID, factID, true, nil
}

// ExplorationDiag probes, at the moment of an activity FK violation (23503), why the
// parent row is unreachable. It reports whether the exploration row still exists, how
// many task rows reference it (a live task should keep exactly 1 — and RESTRICT on
// tasks.exploration_id means the exploration CANNOT be deleted while that row lives),
// and the current MAX(explorations.id). Together these tell apart the failure modes:
//   - expExists=false, taskRefs=0 → the whole row set is gone (DB reset / wrong DB).
//   - expExists=false, taskRefs=1 → impossible under RESTRICT; would mean a broken FK.
//   - expExists=true              → the write's expID is NOT this exploration (stale/
//     wrong id in the in-memory store); compare against Store.ID().
func (d *DB) ExplorationDiag(expID int64) (expExists bool, taskRefs int, maxExpID int64, err error) {
	err = d.QueryRow(`SELECT
		EXISTS(SELECT 1 FROM explorations WHERE id=$1),
		(SELECT COUNT(*) FROM tasks WHERE exploration_id=$1),
		COALESCE((SELECT MAX(id) FROM explorations),0)`, expID).Scan(&expExists, &taskRefs, &maxExpID)
	return
}

// TokenTotal sums token usage across ALL workers for this exploration (whole-task
// total). Same source as TokenStatsByWorker (kind='result' rows), just ungrouped.
func (s *ExplorationStore) TokenTotal() (TokenUsage, error) {
	var u TokenUsage
	err := s.db.QueryRow(`SELECT
		COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
		COALESCE(SUM(cache_read_tokens),0), COALESCE(SUM(cache_write_tokens),0)
	FROM activity WHERE exploration_id=$1 AND kind='result'`, s.expID).
		Scan(&u.InputTokens, &u.OutputTokens, &u.CacheReadTokens, &u.CacheWriteTokens)
	return u, err
}

// TokenTotalsAll returns the whole-task token total for every exploration in one
// query (exploration_id → total), so the task list can show per-task consumption
// without a query per row.
func (d *DB) TokenTotalsAll() (map[int64]TokenUsage, error) {
	rows, err := d.Query(`SELECT exploration_id,
		COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
		COALESCE(SUM(cache_read_tokens),0), COALESCE(SUM(cache_write_tokens),0)
	FROM activity WHERE kind='result' GROUP BY exploration_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]TokenUsage{}
	for rows.Next() {
		var eid int64
		var u TokenUsage
		if err := rows.Scan(&eid, &u.InputTokens, &u.OutputTokens, &u.CacheReadTokens, &u.CacheWriteTokens); err != nil {
			return nil, err
		}
		out[eid] = u
	}
	return out, rows.Err()
}

// LastActivityAll returns the unix time of the most recent activity per
// exploration (exploration_id → max created_at epoch), one query for all tasks.
// Persisted (unlike Engine.LastActivity's in-memory map), so it survives restarts
// and gives terminal-state tasks a stable "ran until" time for computing run
// duration.
func (d *DB) LastActivityAll() (map[int64]int64, error) {
	// Probe each exploration through idx_act_latest(exploration_id, created_at DESC)
	// instead of scanning and grouping the entire activity table.
	rows, err := d.Query(`SELECT e.id, EXTRACT(EPOCH FROM a.created_at)::bigint
FROM explorations e
JOIN LATERAL (
    SELECT created_at
    FROM activity
    WHERE exploration_id = e.id
    ORDER BY created_at DESC
    LIMIT 1
) a ON true`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]int64{}
	for rows.Next() {
		var eid, ts int64
		if err := rows.Scan(&eid, &ts); err != nil {
			return nil, err
		}
		out[eid] = ts
	}
	return out, rows.Err()
}

// GoalCounts is the goal summary for one exploration.
type GoalCounts struct{ Total, Met int }

// FindingSeverityCounts breaks a task's findings down by severity for the task
// list (records outside the severity whitelist or with an empty severity are
// not counted in any bucket).
type FindingSeverityCounts struct{ Critical, High, Medium, Low int }

// TaskListMetrics contains the aggregates rendered in task lists.
type TaskListMetrics struct {
	Tokens         TokenUsage
	LastActivity   int64
	Goals          GoalCounts
	RunningIntents int                   // number of rows with kind='intent' and state='running', i.e. the number of running Workers
	Findings       FindingSeverityCounts // this task's vulnerability count in the findings table (bucketed by severity)
}

// taskListMetricsQuery is the select shared by TaskListMetricsAll and
// TaskListMetrics; each appends its own WHERE on task. The lateral lookups use
// the per-exploration indexes instead of grouping the complete activity history
// on every poll. latest_activity orders by the column activity.created_at, so
// idx_act_latest (exploration_id, created_at DESC) serves the LIMIT 1; ordering
// by the output alias would sort every activity row of the task.
const taskListMetricsQuery = `
		SELECT task.exploration_id,
		       COALESCE(token_metrics.input_tokens,0),
		       COALESCE(token_metrics.output_tokens,0),
		       COALESCE(token_metrics.cache_read_tokens,0),
		       COALESCE(token_metrics.cache_write_tokens,0),
		       COALESCE(latest_activity.created_at,0),
		       COALESCE(goal_metrics.total,0),
		       COALESCE(goal_metrics.met,0),
		       COALESCE(intent_metrics.running,0),
		       COALESCE(finding_metrics.critical,0),
		       COALESCE(finding_metrics.high,0),
		       COALESCE(finding_metrics.medium,0),
		       COALESCE(finding_metrics.low,0)
		FROM tasks task
		LEFT JOIN LATERAL (
			SELECT SUM(input_tokens) AS input_tokens,
			       SUM(output_tokens) AS output_tokens,
			       SUM(cache_read_tokens) AS cache_read_tokens,
			       SUM(cache_write_tokens) AS cache_write_tokens
			FROM activity
			WHERE exploration_id=task.exploration_id AND kind='result'
		) token_metrics ON true
		LEFT JOIN LATERAL (
			SELECT EXTRACT(EPOCH FROM activity.created_at)::bigint AS created_at
			FROM activity
			WHERE activity.exploration_id=task.exploration_id
			ORDER BY activity.created_at DESC
			LIMIT 1
		) latest_activity ON true
		LEFT JOIN LATERAL (
			SELECT COUNT(*) AS total,
			       COUNT(*) FILTER (WHERE state='met') AS met
			FROM exploration_nodes
			WHERE exploration_id=task.exploration_id AND kind='goal'
		) goal_metrics ON true
		LEFT JOIN LATERAL (
			SELECT COUNT(*) AS running
			FROM exploration_nodes
			WHERE exploration_id=task.exploration_id AND kind='intent' AND state='running'
		) intent_metrics ON true
		LEFT JOIN LATERAL (
			SELECT COUNT(*) FILTER (WHERE (CASE lower(regexp_replace(severity, '^[[:space:]]+|[[:space:]]+$', '', 'g')) WHEN 'moderate' THEN 'medium' ELSE lower(regexp_replace(severity, '^[[:space:]]+|[[:space:]]+$', '', 'g')) END)='critical') AS critical,
			       COUNT(*) FILTER (WHERE (CASE lower(regexp_replace(severity, '^[[:space:]]+|[[:space:]]+$', '', 'g')) WHEN 'moderate' THEN 'medium' ELSE lower(regexp_replace(severity, '^[[:space:]]+|[[:space:]]+$', '', 'g')) END)='high')     AS high,
			       COUNT(*) FILTER (WHERE (CASE lower(regexp_replace(severity, '^[[:space:]]+|[[:space:]]+$', '', 'g')) WHEN 'moderate' THEN 'medium' ELSE lower(regexp_replace(severity, '^[[:space:]]+|[[:space:]]+$', '', 'g')) END)='medium')   AS medium,
			       COUNT(*) FILTER (WHERE (CASE lower(regexp_replace(severity, '^[[:space:]]+|[[:space:]]+$', '', 'g')) WHEN 'moderate' THEN 'medium' ELSE lower(regexp_replace(severity, '^[[:space:]]+|[[:space:]]+$', '', 'g')) END)='low')      AS low
			FROM findings
			WHERE task_id=task.id
		) finding_metrics ON true
		WHERE task.deleted_at IS NULL`

// scanTaskListMetrics reads one row of taskListMetricsQuery.
func scanTaskListMetrics(row interface{ Scan(...any) error }) (int64, TaskListMetrics, error) {
	var explorationID int64
	var metrics TaskListMetrics
	err := row.Scan(
		&explorationID,
		&metrics.Tokens.InputTokens,
		&metrics.Tokens.OutputTokens,
		&metrics.Tokens.CacheReadTokens,
		&metrics.Tokens.CacheWriteTokens,
		&metrics.LastActivity,
		&metrics.Goals.Total,
		&metrics.Goals.Met,
		&metrics.RunningIntents,
		&metrics.Findings.Critical,
		&metrics.Findings.High,
		&metrics.Findings.Medium,
		&metrics.Findings.Low,
	)
	return explorationID, metrics, err
}

// TaskListMetricsAll returns list aggregates for every live task in one query.
func (d *DB) TaskListMetricsAll() (map[int64]TaskListMetrics, error) {
	rows, err := d.Query(taskListMetricsQuery)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]TaskListMetrics{}
	for rows.Next() {
		explorationID, metrics, err := scanTaskListMetrics(rows)
		if err != nil {
			return nil, err
		}
		out[explorationID] = metrics
	}
	return out, rows.Err()
}

// TaskListMetrics returns the same aggregates for the one live task of
// exploration expID, with the same laterals as TaskListMetricsAll. A missing or
// deleted task gives zero metrics, as a missing key of TaskListMetricsAll does.
func (d *DB) TaskListMetrics(expID int64) (TaskListMetrics, error) {
	_, metrics, err := scanTaskListMetrics(d.QueryRow(taskListMetricsQuery+` AND task.exploration_id=$1`, expID))
	if errors.Is(err, sql.ErrNoRows) {
		return TaskListMetrics{}, nil
	}
	return metrics, err
}

// GoalCountsAll returns goal totals (total / met) per exploration id, one query
// for all tasks — used by listTasks so the task list shows progress for every task.
func (d *DB) GoalCountsAll() (map[int64]GoalCounts, error) {
	rows, err := d.Query(`
		SELECT exploration_id,
		       COUNT(*) AS total,
		       COUNT(*) FILTER (WHERE state = 'met') AS met
		FROM exploration_nodes
		WHERE kind = 'goal'
		GROUP BY exploration_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]GoalCounts{}
	for rows.Next() {
		var eid int64
		var gc GoalCounts
		if err := rows.Scan(&eid, &gc.Total, &gc.Met); err != nil {
			return nil, err
		}
		out[eid] = gc
	}
	return out, rows.Err()
}

// TokenStatsByWorker sums token usage per worker for this exploration (from the
// kind='result' records that carry usage). Used by the per-agent token display.
func (s *ExplorationStore) TokenStatsByWorker() ([]TokenUsage, error) {
	return queryList(s.db, func(rows *sql.Rows) (TokenUsage, error) {
		var u TokenUsage
		err := rows.Scan(&u.Worker, &u.InputTokens, &u.OutputTokens, &u.CacheReadTokens, &u.CacheWriteTokens)
		return u, err
	}, `SELECT COALESCE(worker,''),
		COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
		COALESCE(SUM(cache_read_tokens),0), COALESCE(SUM(cache_write_tokens),0)
	FROM activity WHERE exploration_id=$1 AND kind='result'
	GROUP BY worker ORDER BY worker`, s.expID)
}

// TokenStatsBySession aggregates every persisted completed run, independent of
// activity-history pagination. Main/planner use fixed keys; Worker executions use
// their intent node id, even when a different work#N process handled a retry.
func (s *ExplorationStore) TokenStatsBySession() ([]SessionTokenUsage, error) {
	return queryList(s.db, func(rows *sql.Rows) (SessionTokenUsage, error) {
		var u SessionTokenUsage
		err := rows.Scan(&u.Session, &u.InputTokens, &u.OutputTokens, &u.CacheReadTokens, &u.CacheWriteTokens)
		return u, err
	}, `SELECT
		CASE
			WHEN COALESCE(a.worker,'')='mainagent' THEN 'main:' || COALESCE(a.main_seg,0)::text
			WHEN COALESCE(a.worker,'')='planner' THEN 'plan'
			WHEN n.id IS NOT NULL THEN 'intent:' || n.id::text
			ELSE ''
		END AS session_key,
		COALESCE(SUM(a.input_tokens),0), COALESCE(SUM(a.output_tokens),0),
		COALESCE(SUM(a.cache_read_tokens),0), COALESCE(SUM(a.cache_write_tokens),0)
	FROM activity a
	LEFT JOIN exploration_nodes n
	  ON n.id=a.node_id AND n.exploration_id=a.exploration_id AND n.kind='intent'
	WHERE a.exploration_id=$1 AND a.kind='result'
	  AND (COALESCE(a.worker,'') IN ('mainagent','planner') OR n.id IS NOT NULL)
	GROUP BY session_key
	ORDER BY session_key`, s.expID)
}

// ActivityList returns steps after sinceID (exclusive), optionally filtered by node.
// Returns items and the new cursor (max id seen).
func (s *ExplorationStore) ActivityList(nodeID *int64, sinceID int64, limit int) ([]Activity, int64, error) {
	return s.ActivityListContext(context.Background(), nodeID, sinceID, limit)
}

// ActivityListContext is ActivityList with a query that ends when ctx does.
func (s *ExplorationStore) ActivityListContext(ctx context.Context, nodeID *int64, sinceID int64, limit int) ([]Activity, int64, error) {
	if limit <= 0 {
		limit = 300
	}
	const cols = `id, node_id, COALESCE(worker,''), COALESCE(kind,''), COALESCE(tool,''), COALESCE(tool_use_id,''), is_error, COALESCE(summary,''), metadata, created_at, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, main_seg`
	q, args := `SELECT `+cols+`
FROM activity WHERE exploration_id=$1 AND id>$2 ORDER BY id LIMIT $3`, []any{s.expID, sinceID, limit}
	if nodeID != nil {
		q, args = `SELECT `+cols+`
FROM activity WHERE exploration_id=$1 AND node_id=$2 AND id>$3 ORDER BY id LIMIT $4`, []any{s.expID, *nodeID, sinceID, limit}
	}
	out, err := queryListContext(ctx, s.db, scanActivity, q, args...)
	if err != nil {
		return nil, sinceID, err
	}
	return out, activityCursor(out, sinceID), nil
}

func scanActivity(rows *sql.Rows) (Activity, error) {
	var a Activity
	err := rows.Scan(&a.ID, &a.NodeID, &a.Worker, &a.Kind, &a.Tool, &a.ToolUseID, &a.IsError, &a.Summary, &a.Metadata, &a.CreatedAt,
		&a.InputTokens, &a.OutputTokens, &a.CacheReadTokens, &a.CacheWriteTokens, &a.MainSeg)
	return a, err
}

func scanTerminalActivity(rows *sql.Rows) (Activity, error) {
	var a Activity
	err := rows.Scan(&a.ID, &a.NodeID, &a.Worker, &a.Kind, &a.Tool, &a.ToolUseID, &a.IsError, &a.Summary, &a.CreatedAt,
		&a.InputTokens, &a.OutputTokens, &a.CacheReadTokens, &a.CacheWriteTokens)
	return a, err
}

func scanTerminalActivityDebrief(rows *sql.Rows) (Activity, error) {
	var a Activity
	err := rows.Scan(&a.ID, &a.NodeID, &a.Worker, &a.Kind, &a.Tool, &a.ToolUseID, &a.IsError, &a.Summary, &a.Metadata, &a.CreatedAt,
		&a.InputTokens, &a.OutputTokens, &a.CacheReadTokens, &a.CacheWriteTokens)
	return a, err
}

func activityCursor(items []Activity, sinceID int64) int64 {
	cursor := sinceID
	for _, a := range items {
		cursor = max(cursor, a.ID)
	}
	return cursor
}

// LatestWorkerOutput returns the newest result and newest text activity of one
// node, using two bounded indexed queries instead of scanning the entire
// activity history.
func (s *ExplorationStore) LatestWorkerOutput(nodeID int64) (result, text *Activity, err error) {
	if s == nil || s.db == nil || nodeID <= 0 {
		return nil, nil, nil
	}
	const cols = `id, node_id, COALESCE(worker,''), COALESCE(kind,''), COALESCE(tool,''), COALESCE(tool_use_id,''), is_error, COALESCE(summary,''), metadata, created_at, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, main_seg`
	queryKind := func(kind string) (*Activity, error) {
		items, err := queryList(s.db, scanActivity, `SELECT `+cols+`
FROM activity WHERE exploration_id=$1 AND node_id=$2 AND kind=$3
ORDER BY id DESC LIMIT 1`, s.expID, nodeID, kind)
		if err != nil {
			return nil, err
		}
		if len(items) == 0 {
			return nil, nil
		}
		return &items[0], nil
	}
	result, err = queryKind("result")
	if err != nil {
		return nil, nil, err
	}
	text, err = queryKind("text")
	if err != nil {
		return nil, nil, err
	}
	return result, text, nil
}

// ActivityContainingEvidence returns the newest activity recorded for nodeID
// whose summary or full detail contains one of the given evidence lines (#124
// row 1). ok is false when no recorded activity carries any of them. The match
// is literal and case-sensitive: evidence has to quote the recorded output, not
// paraphrase it. Callers pass only substantive lines, so a command name alone
// cannot tie a claim to an activity.
func (s *ExplorationStore) ActivityContainingEvidence(nodeID int64, lines []string) (id int64, createdAt time.Time, ok bool, err error) {
	if nodeID <= 0 || len(lines) == 0 {
		return 0, time.Time{}, false, nil
	}
	// One query across all lines: the newest matching activity wins, not the
	// newest match for whichever line came first.
	err = s.db.QueryRow(`SELECT id, created_at FROM activity a
WHERE exploration_id=$1 AND node_id=$2
  AND EXISTS (SELECT 1 FROM unnest($3::text[]) AS line
              WHERE strpos(COALESCE(a.detail,''), line) > 0
                 OR strpos(COALESCE(a.summary,''), line) > 0)
ORDER BY id DESC LIMIT 1`, s.expID, nodeID, lines).Scan(&id, &createdAt)
	if err == sql.ErrNoRows {
		return 0, time.Time{}, false, nil
	}
	if err != nil {
		return 0, time.Time{}, false, err
	}
	return id, createdAt, true, nil
}

// authoritativeToolResultFilter matches only authoritative tool_result rows,
// excluding non-authoritative external OOB callback receipts (including legacy
// kind='tool_result' rows emitted before OOB receipts moved to kind='oob_callback').
const authoritativeToolResultFilter = `kind='tool_result'
  AND COALESCE(worker,'') <> 'dnslog'
  AND COALESCE(metadata->>'source','') <> 'target_response'
  AND COALESCE(metadata->>'oob_callback','') <> 'true'
  AND COALESCE(metadata->>'kind','') NOT IN ('oob_callback','dnslog_oob_callback')
  AND NOT (
    COALESCE(tool,'') = 'dnslog'
    AND (
      COALESCE(summary,'') LIKE 'OOB DNSLog callback %'
      OR strpos(COALESCE(detail,''), 'dnslog_oob ') > 0
      OR strpos(COALESCE(detail,''), 'dnslog_oob_callback') > 0
    )
  )`

// evidenceMaxToolResults bounds the tool_result rows one evidence lookup
// examines, newest first.
const evidenceMaxToolResults = 20

// evidenceMaxToolInputs bounds the earlier tool_use rows one evidence lookup
// reads to check that the quoted lines were not the agent's own input. A
// lookup with more candidate rows refuses every result.
const evidenceMaxToolInputs = 500

// ToolResultActivityContainingEvidence returns the newest tool_result activity
// recorded for nodeID in THIS exploration whose summary or detail contains one
// of the given verbatim evidence lines, provided that none of the lines it
// contains occurs in the input of a tool call of this exploration recorded
// before it (its own call, with the same tool_use_id, included). Text the
// agent wrote into a tool's input (a heredoc, echo, printf, or a file written
// by one call and read back by another) is not an observation. echoed is true
// when a result contained a line but every such result was refused that way.
// Restricting to kind='tool_result' ensures assistant prose or thinking rows
// cannot corroborate tool_output facts.
//
// The result returned must also hold every quoted line of the evidence
// (EvidenceLinesIn), so free text cannot ride along with one real output line:
// all of them in that one result, the one recorded as provenance. incomplete
// is true when no result qualified and one that was not refused as an echo
// lacked a quoted line.
func (s *ExplorationStore) ToolResultActivityContainingEvidence(nodeID int64, lines, quoted []string) (id int64, createdAt time.Time, ok, echoed, incomplete bool, err error) {
	if nodeID <= 0 || len(lines) == 0 {
		return 0, time.Time{}, false, false, false, nil
	}
	type result struct {
		id        int64
		createdAt time.Time
		matched   []string
	}
	rows, err := s.db.Query(`SELECT id, created_at,
       array_to_string(ARRAY(SELECT line FROM unnest($3::text[]) AS line
                             WHERE strpos(COALESCE(a.detail,''), line) > 0
                                OR strpos(COALESCE(a.summary,''), line) > 0), E'\n')
FROM activity a
WHERE exploration_id=$1 AND node_id=$2 AND `+authoritativeToolResultFilter+`
  AND EXISTS (SELECT 1 FROM unnest($3::text[]) AS line
              WHERE strpos(COALESCE(a.detail,''), line) > 0
                 OR strpos(COALESCE(a.summary,''), line) > 0)
ORDER BY id DESC LIMIT $4`, s.expID, nodeID, lines, evidenceMaxToolResults)
	if err != nil {
		return 0, time.Time{}, false, false, false, err
	}
	var results []result
	for rows.Next() {
		var r result
		var matched string
		if err := rows.Scan(&r.id, &r.createdAt, &matched); err != nil {
			rows.Close()
			return 0, time.Time{}, false, false, false, err
		}
		r.matched = strings.Split(matched, "\n")
		results = append(results, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, time.Time{}, false, false, false, err
	}
	if len(results) == 0 {
		return 0, time.Time{}, false, false, false, nil
	}
	inputs, complete, err := s.toolInputsQuoting(results[0].id, lines)
	if err != nil {
		return 0, time.Time{}, false, false, false, err
	}
	if !complete {
		return 0, time.Time{}, false, true, false, nil
	}
	for _, r := range results {
		if linesInToolInputs(r.matched, inputs, r.id) {
			echoed = true
			continue
		}
		holds, err := s.ToolResultContainsQuotedLines(r.id, quoted)
		if err != nil {
			return 0, time.Time{}, false, false, false, err
		}
		if holds {
			return r.id, r.createdAt, true, false, false, nil
		}
		incomplete = true
	}
	return 0, time.Time{}, false, echoed && !incomplete, incomplete, nil
}

// evidenceWholeLineRunes is the length below which a quoted evidence line must
// equal a whole output line; agent.factEvidenceMinRunes uses the same value.
const evidenceWholeLineRunes = 12

// EvidenceLinesIn reports whether output holds every quoted line. A line is
// compared without its leading and trailing whitespace, and a blank line is
// skipped. A line of evidenceWholeLineRunes runes or more may be any part of
// the output; a shorter line ("ok", "}") must equal a whole output line, also
// trimmed, so a short fragment cannot be found inside a longer word.
func EvidenceLinesIn(output string, quoted []string) bool {
	var whole map[string]bool
	for _, q := range quoted {
		q = strings.TrimSpace(q)
		if q == "" {
			continue
		}
		if len([]rune(q)) >= evidenceWholeLineRunes {
			if !strings.Contains(output, q) {
				return false
			}
			continue
		}
		if whole == nil {
			whole = map[string]bool{}
			for line := range strings.SplitSeq(output, "\n") {
				whole[strings.TrimSpace(line)] = true
			}
		}
		if !whole[q] {
			return false
		}
	}
	return true
}

// ToolResultContainsQuotedLines reports whether activityID is a tool_result of
// THIS exploration whose detail, or else whose summary, holds every quoted
// line (EvidenceLinesIn).
func (s *ExplorationStore) ToolResultContainsQuotedLines(activityID int64, quoted []string) (bool, error) {
	return s.ToolResultContainsQuotedLinesContext(context.Background(), activityID, quoted)
}

func (s *ExplorationStore) ToolResultContainsQuotedLinesContext(ctx context.Context, activityID int64, quoted []string) (bool, error) {
	var summary, detail string
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(summary,''), COALESCE(detail,'') FROM activity
WHERE exploration_id=$1 AND id=$2 AND `+authoritativeToolResultFilter, s.expID, activityID).Scan(&summary, &detail)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return EvidenceLinesIn(detail, quoted) || EvidenceLinesIn(summary, quoted), nil
}

// toolInput is the text of a recorded tool call's input.
type toolInput struct {
	id   int64
	text string
}

// toolInputsQuoting returns the tool_use rows of this exploration recorded
// before activity beforeID that may contain one of lines: the SQL filter keeps
// a row that holds the longest run of each line's characters that JSON never
// escapes, so it cannot drop a row whose decoded input holds the line. Each
// row's text is its decoded JSON strings and its input as written. complete
// is false when more than evidenceMaxToolInputs rows qualify.
func (s *ExplorationStore) toolInputsQuoting(beforeID int64, lines []string) (inputs []toolInput, complete bool, err error) {
	anchors := make([]string, len(lines))
	for i, line := range lines {
		anchors[i] = jsonSafeRun(line)
	}
	rows, err := s.db.Query(`SELECT id, COALESCE(detail,'') FROM activity a
WHERE exploration_id=$1 AND kind='tool_use' AND id < $2
  AND EXISTS (SELECT 1 FROM unnest($3::text[]) AS anchor WHERE strpos(COALESCE(a.detail,''), anchor) > 0)
ORDER BY id DESC LIMIT $4`, s.expID, beforeID, anchors, evidenceMaxToolInputs+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	for rows.Next() {
		var in toolInput
		var detail string
		if err := rows.Scan(&in.id, &detail); err != nil {
			return nil, false, err
		}
		in.text = detail + "\n" + jsonStrings(detail)
		inputs = append(inputs, in)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	if len(inputs) > evidenceMaxToolInputs {
		return nil, false, nil
	}
	return inputs, true, nil
}

// linesInToolInputs reports whether one of lines occurs in a tool input
// recorded before activity beforeID.
func linesInToolInputs(lines []string, inputs []toolInput, beforeID int64) bool {
	for _, in := range inputs {
		if in.id >= beforeID {
			continue
		}
		for _, line := range lines {
			if line != "" && strings.Contains(in.text, line) {
				return true
			}
		}
	}
	return false
}

// jsonSafeRun returns the longest run of s made of printable ASCII that no JSON
// encoder escapes (everything but " \ / < > &). Any JSON text whose decoded
// strings hold s holds that run verbatim.
func jsonSafeRun(s string) string {
	best, start := "", -1
	for i := 0; i <= len(s); i++ {
		safe := i < len(s) && s[i] >= 0x20 && s[i] < 0x7f && !strings.ContainsRune(`"\/<>&`, rune(s[i]))
		if safe && start < 0 {
			start = i
		}
		if !safe && start >= 0 {
			if i-start > len(best) {
				best = s[start:i]
			}
			start = -1
		}
	}
	return best
}

// jsonStrings returns every string value of a JSON document, one per line, or
// "" when detail is not JSON.
func jsonStrings(detail string) string {
	var v any
	if json.Unmarshal([]byte(detail), &v) != nil {
		return ""
	}
	var sb strings.Builder
	var walk func(any)
	walk = func(x any) {
		switch t := x.(type) {
		case string:
			sb.WriteString(t)
			sb.WriteByte('\n')
		case []any:
			for _, e := range t {
				walk(e)
			}
		case map[string]any:
			for _, e := range t {
				walk(e)
			}
		}
	}
	walk(v)
	return sb.String()
}

// hookRefusalsMax bounds how many refusals of one intent are read back.
const hookRefusalsMax = 200

// HookRefusals returns the refusals the platform gave nodeID in THIS
// exploration: for each authoritative tool_result recorded as an error with the
// harness-owned hook_refused metadata marker and detail starting with prefix,
// the first line of what follows it, newest first. Requiring the metadata
// marker binds the lookup to real PreToolUse refusals even when
// ARTEX_UNTRUSTED_BOUNDARY=0 disables output framing on failed tool commands.
func (s *ExplorationStore) HookRefusals(nodeID int64, prefix string) ([]string, error) {
	if nodeID <= 0 || prefix == "" {
		return nil, nil
	}
	rows, err := s.db.Query(`SELECT btrim(split_part(substr(detail, char_length($3::text)+1), E'\n', 1))
FROM activity
WHERE exploration_id=$1 AND node_id=$2 AND `+authoritativeToolResultFilter+` AND is_error
  AND COALESCE(metadata->>'hook_refused','') = 'true'
  AND strpos(COALESCE(detail,''), $3) = 1
ORDER BY id DESC LIMIT $4`, s.expID, nodeID, prefix, hookRefusalsMax)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			return nil, err
		}
		out = append(out, strings.TrimRight(line, "\r"))
	}
	return out, rows.Err()
}

// WebFetchPlatformRefusals returns platform-control refusal lines emitted by
// WebFetch's own dial/redirect policy (recorded via harness-owned
// platform_refused metadata) for nodeID in THIS exploration, newest first.
// Binding recognition to metadata ensures neither target HTTP responses nor
// malformed redirect headers can spoof a WebFetch target-gate refusal.
func (s *ExplorationStore) WebFetchPlatformRefusals(nodeID int64, marker string) ([]string, error) {
	if nodeID <= 0 || marker == "" {
		return nil, nil
	}
	rows, err := s.db.Query(`SELECT btrim(split_part(COALESCE(metadata->>'platform_refusal',''), E'\n', 1))
FROM activity
WHERE exploration_id=$1 AND node_id=$2 AND `+authoritativeToolResultFilter+` AND is_error
  AND tool='WebFetch'
  AND COALESCE(metadata->>'platform_refused','') = 'true'
  AND strpos(COALESCE(metadata->>'platform_refusal',''), $3) = 1
ORDER BY id DESC LIMIT $4`, s.expID, nodeID, marker, hookRefusalsMax)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			return nil, err
		}
		line = strings.TrimRight(line, "\r")
		if line != "" {
			out = append(out, line)
		}
	}
	return out, rows.Err()
}

// ActivityMatchesProvenance checks that activityID exists in THIS task's
// exploration with the expected provenance kind: when wantOperator is true,
// the row must be a human turn (worker='user' AND kind='user'); otherwise it
// must be a recorded tool_result row.
func (s *ExplorationStore) ActivityMatchesProvenance(activityID int64, wantOperator bool) (bool, error) {
	return s.ActivityMatchesProvenanceContext(context.Background(), activityID, wantOperator)
}

func (s *ExplorationStore) ActivityMatchesProvenanceContext(ctx context.Context, activityID int64, wantOperator bool) (bool, error) {
	if activityID <= 0 {
		return false, nil
	}
	var ok bool
	var err error
	if wantOperator {
		err = s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM activity
WHERE exploration_id=$1 AND id=$2 AND worker='user' AND kind='user')`, s.expID, activityID).Scan(&ok)
	} else {
		err = s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM activity
WHERE exploration_id=$1 AND id=$2 AND `+authoritativeToolResultFilter+`)`, s.expID, activityID).Scan(&ok)
	}
	return ok, err
}

// OperatorActivityContainingQuote matches the full quote in a human turn on
// this intent. A worker can also emit kind=user when it asks for help.
func (s *ExplorationStore) OperatorActivityContainingQuote(nodeID int64, quote string) (id int64, err error) {
	if nodeID <= 0 || quote == "" {
		return 0, nil
	}
	err = s.db.QueryRow(`SELECT id FROM activity
WHERE exploration_id=$1 AND node_id=$2 AND worker='user' AND kind='user'
  AND (strpos(summary,$3)>0 OR strpos(detail,$3)>0)
ORDER BY id DESC LIMIT 1`, s.expID, nodeID, quote).Scan(&id)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	return id, err
}

// ActivityListForTerminalIntent is the inherited, incremental-read boundary.
// The intent state check and activity read happen in one statement so a source
// intent reopened between API-level checks cannot expose its new in-flight trace.
// Model reasoning and accounting rows are never inherited.
func (s *ExplorationStore) ActivityListForTerminalIntent(nodeID, sinceID int64, limit int) ([]Activity, int64, error) {
	if limit <= 0 {
		limit = 300
	}
	out, err := queryList(s.db, scanTerminalActivityDebrief, `SELECT a.id, a.node_id, COALESCE(a.worker,''), COALESCE(a.kind,''),
		COALESCE(a.tool,''), COALESCE(a.tool_use_id,''), a.is_error, COALESCE(a.summary,''),
		CASE WHEN a.kind='result' AND a.metadata ? 'debrief' THEN jsonb_build_object('debrief', a.metadata->'debrief') ELSE '{}'::jsonb END,
		a.created_at, a.input_tokens, a.output_tokens, a.cache_read_tokens, a.cache_write_tokens
	FROM activity a
	JOIN exploration_nodes n ON n.id=a.node_id AND n.exploration_id=a.exploration_id
	WHERE a.exploration_id=$1 AND a.node_id=$2 AND a.id>$3
	  AND n.kind='intent' AND n.state IN ('done','blocked','exhausted','stopped')
	  AND a.kind NOT IN ('thinking','usage')
	ORDER BY a.id LIMIT $4`, s.expID, nodeID, sinceID, limit)
	if err != nil {
		return nil, sinceID, err
	}
	return out, activityCursor(out, sinceID), nil
}

// ActivitySessionFilter selects one UI "session" within a task's activity stream.
// Exactly one field is meaningful:
//   - Main == true  → the main-agent session (worker="mainagent") for one segment
//     (MainSeg; nil/0 = the original segment, which also matches legacy NULL rows).
//   - Worker != ""  → filter by worker name (Plan = "planner").
//     The Goal Agent's round-0 decomposition is also persisted with
//     worker="planner", so the Plan session fully covers Goal+Planner.
//   - NodeID != nil → a Worker session, filtered by node_id (= intent id).
//
// A zero value (all empty) matches the whole task (no session filter).
type ActivitySessionFilter struct {
	Worker  string
	NodeID  *int64
	Main    bool // main-agent session
	MainSeg *int // segment for the main session (nil == current, resolved by caller; 0 == original)
}

func (f ActivitySessionFilter) cond(argStart int) (string, []any) {
	switch {
	case f.NodeID != nil:
		return fmt.Sprintf(" AND node_id=$%d", argStart), []any{*f.NodeID}
	case f.Main:
		seg := 0
		if f.MainSeg != nil {
			seg = *f.MainSeg
		}
		if seg == 0 { // original segment also owns legacy rows with NULL main_seg
			return " AND worker='mainagent' AND COALESCE(main_seg,0)=0", nil
		}
		return fmt.Sprintf(" AND worker='mainagent' AND main_seg=$%d", argStart), []any{seg}
	case f.Worker != "":
		return fmt.Sprintf(" AND worker=$%d", argStart), []any{f.Worker}
	default:
		return "", nil
	}
}

// ActivityPage returns one page for reverse (newest-first) pagination of a session:
// up to `limit` steps ending before id `before` (exclusive; before<=0 = the latest
// page), returned in ASCENDING id order for direct display. hasMore reports whether
// still-older steps exist before the returned window (so the client can stop loading
// on scroll-up). Summary-only columns — detail is lazy-loaded via ActivityDetail.
func (s *ExplorationStore) ActivityPage(f ActivitySessionFilter, before int64, limit int) ([]Activity, bool, error) {
	if limit <= 0 {
		limit = 200
	}
	const cols = `id, node_id, COALESCE(worker,''), COALESCE(kind,''), COALESCE(tool,''), COALESCE(tool_use_id,''), is_error, COALESCE(summary,''), metadata, created_at, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, main_seg`
	args := []any{s.expID}
	cond, cargs := f.cond(len(args) + 1)
	args = append(args, cargs...)
	beforeArg := len(args) + 1
	args = append(args, before)
	limitArg := len(args) + 1
	args = append(args, limit+1) // one extra row to detect older history
	q := fmt.Sprintf(`SELECT `+cols+`
FROM activity WHERE exploration_id=$1%s AND ($%d <= 0 OR id < $%d)
ORDER BY id DESC LIMIT $%d`, cond, beforeArg, beforeArg, limitArg)
	desc, err := queryList(s.db, scanActivity, q, args...)
	if err != nil {
		return nil, false, err
	}
	hasMore := len(desc) > limit
	if hasMore {
		desc = desc[:limit]
	}
	// reverse the newest-first window into ascending id order for display.
	out := make([]Activity, len(desc))
	for i, a := range desc {
		out[len(desc)-1-i] = a
	}
	return out, hasMore, nil
}

// ActivityPageForTerminalIntent is the inherited session-history boundary. It
// combines ownership, terminal-state and row-kind checks in one query, closing
// the race where a previously completed source intent is reopened before paging.
func (s *ExplorationStore) ActivityPageForTerminalIntent(nodeID, before int64, limit int) ([]Activity, bool, error) {
	if limit <= 0 {
		limit = 200
	}
	desc, err := queryList(s.db, scanTerminalActivity, `SELECT a.id, a.node_id, COALESCE(a.worker,''), COALESCE(a.kind,''),
		COALESCE(a.tool,''), COALESCE(a.tool_use_id,''), a.is_error, COALESCE(a.summary,''),
		a.created_at, a.input_tokens, a.output_tokens, a.cache_read_tokens, a.cache_write_tokens
	FROM activity a
	JOIN exploration_nodes n ON n.id=a.node_id AND n.exploration_id=a.exploration_id
	WHERE a.exploration_id=$1 AND a.node_id=$2
	  AND n.kind='intent' AND n.state IN ('done','blocked','exhausted','stopped')
	  AND a.kind NOT IN ('thinking','usage')
	  AND ($3 <= 0 OR a.id < $3)
	ORDER BY a.id DESC LIMIT $4`, s.expID, nodeID, before, limit+1)
	if err != nil {
		return nil, false, err
	}
	hasMore := len(desc) > limit
	if hasMore {
		desc = desc[:limit]
	}
	out := make([]Activity, len(desc))
	for i, a := range desc {
		out[len(desc)-1-i] = a
	}
	return out, hasMore, nil
}

// ActivityMaxID returns the task's current maximum activity id (0 when empty). It is
// the task-level snapshot cursor handed to the SSE stream so history (id<=cursor) and
// the live tail (id>cursor) meet with no gap — deliberately task-level, not per
// session, since one SSE covers the whole task.
func (s *ExplorationStore) ActivityMaxID() (int64, error) {
	var max sql.NullInt64
	err := s.db.QueryRow(`SELECT MAX(id) FROM activity WHERE exploration_id=$1`, s.expID).Scan(&max)
	if err != nil {
		return 0, err
	}
	return max.Int64, nil
}

// MainSession is one resettable main-agent conversation segment of a task. Segment 0
// is the original session (implicit, never stored); further segments are created by
// "New conversation" to start the main agent on a clean transcript while the
// task's graph, assets and goal stay shared.
type MainSession struct {
	Seq       int       `json:"seq"`
	CreatedAt time.Time `json:"created_at"`
}

// CurrentMainSeg returns the highest main-session segment (0 when none created yet).
func (s *ExplorationStore) CurrentMainSeg() (int, error) {
	var seg int
	err := s.db.QueryRow(`SELECT COALESCE(MAX(seq),0) FROM main_sessions WHERE exploration_id=$1`, s.expID).Scan(&seg)
	return seg, err
}

// ListMainSessions returns every main-session segment newest-first, always including
// the implicit original segment 0. Segment 0 carries no stored timestamp.
func (s *ExplorationStore) ListMainSessions() ([]MainSession, error) {
	rows, err := s.db.Query(`SELECT seq, created_at FROM main_sessions WHERE exploration_id=$1 ORDER BY seq DESC`, s.expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MainSession{}
	for rows.Next() {
		var m MainSession
		if err := rows.Scan(&m.Seq, &m.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out = append(out, MainSession{Seq: 0}) // implicit original session (oldest)
	return out, nil
}

// NewMainSession creates the next main-session segment (seq = current+1) and returns
// it. It touches only main_sessions — the task's exploration graph/assets/goal are
// untouched, so the new session starts with a clean transcript over the same task.
func (s *ExplorationStore) NewMainSession() (MainSession, error) {
	var m MainSession
	err := s.db.QueryRow(`
INSERT INTO main_sessions(exploration_id, seq)
VALUES ($1, COALESCE((SELECT MAX(seq) FROM main_sessions WHERE exploration_id=$1),0)+1)
RETURNING seq, created_at`, s.expID).Scan(&m.Seq, &m.CreatedAt)
	return m, err
}

// ActivityDetail lazily returns the full detail blob for one step.
func (s *ExplorationStore) ActivityDetail(id int64) (string, error) {
	var d sql.NullString
	err := s.db.QueryRow(`SELECT detail FROM activity WHERE id=$1 AND exploration_id=$2`, id, s.expID).Scan(&d)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return d.String, err
}

// scanTrace reads the summary-only column set shared by the worker-trace tools
// (ActivityTrace / ActivityTraceSearch). Detail is never selected here — it is
// pulled separately, on demand, via ActivityByIDs.
func scanTrace(rows *sql.Rows) ([]Activity, error) {
	out := []Activity{}
	for rows.Next() {
		var a Activity
		if err := rows.Scan(&a.ID, &a.NodeID, &a.Worker, &a.Kind, &a.Tool, &a.IsError, &a.Summary); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

const traceCols = `id, node_id, COALESCE(worker,''), COALESCE(kind,''), COALESCE(tool,''), is_error, COALESCE(summary,'')`

// ActivityTrace lists one work's steps (by intent/node id) for the trace tools:
// summaries only (detail is lazy — fetch via ActivityByIDs). thinking/usage rows
// are dropped so the caller sees the work's actions + observations, not the
// model's internal reasoning or token-accounting noise.
func (s *ExplorationStore) ActivityTrace(nodeID int64, limit int) ([]Activity, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := s.db.Query(`SELECT `+traceCols+`
FROM activity WHERE exploration_id=$1 AND node_id=$2 AND kind NOT IN ('thinking','usage')
ORDER BY id LIMIT $3`, s.expID, nodeID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanTrace(rows)
}

// ActivityTraceForTerminalIntent returns one inherited work trace only while its
// source intent is still terminal at query time.
func (s *ExplorationStore) ActivityTraceForTerminalIntent(nodeID int64, limit int) ([]Activity, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := s.db.Query(`SELECT a.id, a.node_id, COALESCE(a.worker,''), COALESCE(a.kind,''), COALESCE(a.tool,''), a.is_error, COALESCE(a.summary,'')
	FROM activity a
	JOIN exploration_nodes n ON n.id=a.node_id AND n.exploration_id=a.exploration_id
	WHERE a.exploration_id=$1 AND a.node_id=$2 AND n.kind='intent'
	  AND n.state IN ('done','blocked','exhausted','stopped')
	  AND a.kind NOT IN ('thinking','usage')
	ORDER BY a.id LIMIT $3`, s.expID, nodeID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanTrace(rows)
}

// traceSearchWhere returns the ILIKE predicate for worker-trace searches.
// summary-only is the fast default for global trace search; detail search is
// opt-in because detail is large (TOAST) and its trigram matches are expensive.
func traceSearchWhere(alias string, includeDetail bool, placeholder string) string {
	if includeDetail {
		return fmt.Sprintf("(%ssummary ILIKE %s OR %sdetail ILIKE %s)", alias, placeholder, alias, placeholder)
	}
	return fmt.Sprintf("%ssummary ILIKE %s", alias, placeholder)
}

// ActivityTraceSearch finds steps whose summary OR detail matches q
// (case-insensitive), returning summaries only. nodeID != nil scopes to one work;
// nil searches across ALL works (node_id IS NOT NULL — planner/main steps have no
// node_id, so this cleanly means "worker traces"). thinking/usage rows dropped.
func (s *ExplorationStore) ActivityTraceSearch(nodeID *int64, q string, limit int) ([]Activity, error) {
	return s.ActivityTraceSearchContext(context.Background(), nodeID, q, limit)
}

// ActivityTraceSearchContext is ActivityTraceSearch with a caller-controlled
// context deadline for bounded tool searches.
func (s *ExplorationStore) ActivityTraceSearchContext(ctx context.Context, nodeID *int64, q string, limit int) ([]Activity, error) {
	return s.activityTraceSearch(ctx, nodeID, q, limit, true)
}

func (s *ExplorationStore) activityTraceSearch(ctx context.Context, nodeID *int64, q string, limit int, includeDetail bool) ([]Activity, error) {
	if limit <= 0 {
		limit = 100
	}
	like := likeContains(q)
	var rows *sql.Rows
	var err error
	if nodeID != nil {
		rows, err = s.db.QueryContext(ctx, `SELECT `+traceCols+`
FROM activity WHERE exploration_id=$1 AND node_id=$2 AND kind NOT IN ('thinking','usage')
AND `+traceSearchWhere("", includeDetail, "$3")+` ORDER BY id LIMIT $4`, s.expID, *nodeID, like, limit)
	} else {
		rows, err = s.db.QueryContext(ctx, `SELECT `+traceCols+`
FROM activity WHERE exploration_id=$1 AND node_id IS NOT NULL AND kind NOT IN ('thinking','usage')
AND `+traceSearchWhere("", includeDetail, "$2")+` ORDER BY id LIMIT $3`, s.expID, like, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanTrace(rows)
}

// ActivityTraceSearchForTerminalIntent is the scoped inherited search variant;
// terminal eligibility is evaluated by the same statement that reads the rows.
func (s *ExplorationStore) ActivityTraceSearchForTerminalIntent(nodeID int64, q string, limit int) ([]Activity, error) {
	return s.ActivityTraceSearchForTerminalIntentContext(context.Background(), nodeID, q, limit)
}

// ActivityTraceSearchForTerminalIntentContext is ActivityTraceSearchForTerminalIntent
// with a caller-controlled context deadline.
func (s *ExplorationStore) ActivityTraceSearchForTerminalIntentContext(ctx context.Context, nodeID int64, q string, limit int) ([]Activity, error) {
	return s.activityTraceSearchForTerminalIntent(ctx, nodeID, q, limit, true)
}

func (s *ExplorationStore) activityTraceSearchForTerminalIntent(ctx context.Context, nodeID int64, q string, limit int, includeDetail bool) ([]Activity, error) {
	if limit <= 0 {
		limit = 100
	}
	like := likeContains(q)
	rows, err := s.db.QueryContext(ctx, `SELECT a.id, a.node_id, COALESCE(a.worker,''), COALESCE(a.kind,''), COALESCE(a.tool,''), a.is_error, COALESCE(a.summary,'')
	FROM activity a
	JOIN exploration_nodes n ON n.id=a.node_id AND n.exploration_id=a.exploration_id
	WHERE a.exploration_id=$1 AND a.node_id=$2 AND n.kind='intent'
	  AND n.state IN ('done','blocked','exhausted','stopped')
	  AND a.kind NOT IN ('thinking','usage')
	  AND `+traceSearchWhere("a.", includeDetail, "$3")+`
	ORDER BY a.id LIMIT $4`, s.expID, nodeID, like, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanTrace(rows)
}

// ActivityTraceSearchTerminalIntents searches inherited worker history without
// exposing planner/main rows or work that is still open/running in the source.
func (s *ExplorationStore) ActivityTraceSearchTerminalIntents(q string, limit int) ([]Activity, error) {
	return s.ActivityTraceSearchTerminalIntentsContext(context.Background(), q, limit, true)
}

// ActivityTraceSearchTerminalIntentsContext is ActivityTraceSearchTerminalIntents
// with a caller-controlled context deadline and summary-only option.
func (s *ExplorationStore) ActivityTraceSearchTerminalIntentsContext(ctx context.Context, q string, limit int, includeDetail bool) ([]Activity, error) {
	return (traceScope{expID: s.expID, inherited: true}).search(ctx, s.db, q, limit, includeDetail, 0)
}

// AssetRef is a compact exploration node (intent/fact/finding) that references an
// asset via an anchor — for the coverage graph's node drawer.
type AssetRef struct {
	ID           int64  `json:"id"`
	Kind         string `json:"kind"`
	State        string `json:"state"`
	Summary      string `json:"summary"`
	SourceTaskID int64  `json:"source_task_id,omitempty"`
	Inherited    bool   `json:"inherited,omitempty"`
}

// AssetRefs returns the intents / facts / findings in THIS exploration anchored to
// the given asset id (newest first) — what this task tested / concluded about it.
func (s *ExplorationStore) AssetRefs(assetID int64) ([]AssetRef, error) {
	if assetID <= 0 {
		return []AssetRef{}, nil
	}
	rows, err := s.db.Query(`
SELECT en.id, en.kind, en.state, en.payload
FROM exploration_anchors ea
JOIN exploration_nodes en ON en.id = ea.node_id
WHERE ea.asset_id = $1 AND en.exploration_id = $2 AND en.kind IN ('intent','fact','finding')
ORDER BY en.id DESC`, assetID, s.expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AssetRef{}
	for rows.Next() {
		var r AssetRef
		var payload []byte
		if err := rows.Scan(&r.ID, &r.Kind, &r.State, &payload); err != nil {
			return nil, err
		}
		var p map[string]any
		_ = json.Unmarshal(payload, &p)
		for _, k := range []string{"summary", "text"} {
			if v, ok := p[k].(string); ok && strings.TrimSpace(v) != "" {
				r.Summary = v
				break
			}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// NodeIDsAnchoredToAssets returns the set of fact/finding node IDs in this
// exploration anchored to any of assetIDs.
func (s *ExplorationStore) NodeIDsAnchoredToAssets(assetIDs []int64) (map[int64]bool, error) {
	out := make(map[int64]bool)
	if s == nil || s.db == nil || len(assetIDs) == 0 {
		return out, nil
	}
	clean := make([]int64, 0, len(assetIDs))
	for _, id := range assetIDs {
		if id > 0 {
			clean = append(clean, id)
		}
	}
	if len(clean) == 0 {
		return out, nil
	}
	rows, err := s.db.Query(`
SELECT DISTINCT ea.node_id
FROM exploration_anchors ea
JOIN exploration_nodes en ON en.id = ea.node_id
WHERE ea.asset_id = ANY($1::bigint[]) AND en.exploration_id = $2 AND en.kind IN ('fact','finding')`,
		clean, s.expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

// ActivityTraceSearchExcluding keyword-searches every node's steps in this
// exploration EXCEPT one node's own (excludeNodeID) — so a worker's
// search_all_worker_traces doesn't return its own in-progress trace (which is
// already in its context). excludeNodeID<=0 → no exclusion (searches all nodes).
func (s *ExplorationStore) ActivityTraceSearchExcluding(excludeNodeID int64, q string, limit int) ([]Activity, error) {
	return s.ActivityTraceSearchExcludingContext(context.Background(), excludeNodeID, q, limit, true)
}

// ActivityTraceSearchExcludingContext is ActivityTraceSearchExcluding with a
// caller-controlled context deadline and summary-only option.
func (s *ExplorationStore) ActivityTraceSearchExcludingContext(ctx context.Context, excludeNodeID int64, q string, limit int, includeDetail bool) ([]Activity, error) {
	return (traceScope{expID: s.expID, excludeNodeID: excludeNodeID}).search(ctx, s.db, q, limit, includeDetail, 0)
}

// ActivityByIDs loads full detail for specific step ids (the trace drill-down),
// scoped to this exploration. thinking rows are skipped (never returned, even if
// their id is asked for). Order is ascending id, not the input order.
func (s *ExplorationStore) ActivityByIDs(ids []int64) ([]Activity, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	marks, args := inListArgs(s.expID, ids)
	return queryList(s.db, scanActivityDetail, `SELECT id, node_id, COALESCE(kind,''), COALESCE(tool,''), is_error, COALESCE(detail,'')
FROM activity WHERE exploration_id=$1 AND kind<>'thinking' AND id IN (`+marks+`) ORDER BY id`, args...)
}

func scanActivityDetail(rows *sql.Rows) (Activity, error) {
	var a Activity
	err := rows.Scan(&a.ID, &a.NodeID, &a.Kind, &a.Tool, &a.IsError, &a.Detail)
	return a, err
}

// ActivityByIDsForTerminalIntents is the inherited-detail read boundary. It
// deliberately excludes node-less planner/main rows, non-intent activities, live
// source work, and thinking. Local callers that need legacy behavior use
// ActivityByIDs instead.
func (s *ExplorationStore) ActivityByIDsForTerminalIntents(ids []int64) ([]Activity, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	marks, args := inListArgs(s.expID, ids)
	return queryList(s.db, scanActivityDetail, `SELECT a.id, a.node_id, COALESCE(a.kind,''), COALESCE(a.tool,''), a.is_error, COALESCE(a.detail,'')
	FROM activity a
	JOIN exploration_nodes n ON n.id=a.node_id AND n.exploration_id=a.exploration_id
		WHERE a.exploration_id=$1 AND a.kind NOT IN ('thinking','usage') AND n.kind='intent'
	  AND n.state IN ('done','blocked','exhausted','stopped')
	  AND a.id IN (`+marks+`) ORDER BY a.id`, args...)
}

// AddStandaloneFinding writes a finding to the standalone findings table, which
// persists across task deletion (task_id / node_id become NULL when the task or
// exploration node is deleted). taskID and nodeID may be 0 (stored as NULL).
func (s *ExplorationStore) AddStandaloneFinding(taskID, nodeID int64, vulnclass, name, severity, summary, evidence, worker string, assetIDs []int64) (int64, error) {
	return s.db.AddFinding(taskID, nodeID, vulnclass, name, severity, summary, evidence, worker, assetIDs)
}

// UpdateNodePayload updates a node's JSON payload and bumps content_version.
func (s *ExplorationStore) UpdateNodePayload(id int64, raw json.RawMessage) error {
	_, err := s.db.Exec(`UPDATE exploration_nodes SET payload=$1, content_version=content_version+1 WHERE id=$2 AND exploration_id=$3`, string(raw), id, s.expID)
	return err
}
