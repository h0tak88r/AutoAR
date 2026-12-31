package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
)

// Activity timestamps deliberately do not participate: an empty model response
// is not a graph change and cannot reset the recovery allowance.
//
// Nodes the planner writes itself (origin 'planner') do not participate either,
// so a failing planner cannot re-arm its own breaker by recording a fact or a
// hint each round. A planner intent counts once it has left 'open': a worker,
// a human or the scheduler moved it. Task scope and task assets do participate:
// a scope row added or removed by a human or the system (source 'manual' or
// 'auto'; the planner's add_task_scope writes 'agent'), and an asset linked to
// or unlinked from the task, are new input that reopens planning. Asset field
// updates are left out: a planner company-scope claim rewrites them too, and a
// worker that changes an asset records a fact that counts. So are the assets that
// AutoAR put into the task (AddKnownHosts): they are looked up when they are needed.
//
// A task credential counts by its row and by how long its password is, so that
// a hash or a ticket that is added to an account counts, not by the password: it
// is sealed with a fresh nonce on every save, so saving the same credential again
// would otherwise look like new input and re-arm the breaker.
type PlanningSnapshot struct {
	OpenGoals   int    `json:"open_goals"`
	Ready       int    `json:"ready"`
	Running     int    `json:"running"`
	Done        int    `json:"done"`
	Fingerprint string `json:"fingerprint"`
}

func (s *ExplorationStore) PlanningSnapshot(ctx context.Context) (PlanningSnapshot, error) {
	var out PlanningSnapshot
	err := s.db.QueryRowContext(ctx, `SELECT
        count(*) FILTER(WHERE kind='goal' AND state='open'),
        count(*) FILTER(WHERE kind='intent' AND state='open' AND `+intentReadySQL+`),
        count(*) FILTER(WHERE kind='intent' AND state='running'),
        count(*) FILTER(WHERE kind='intent' AND state='done'),
        encode(sha256(convert_to(COALESCE(string_agg(id::text||':'||kind||':'||state||':'||encode(sha256(convert_to(payload::text,'UTF8')),'hex')||':'||COALESCE(blocked_reason,''),'|' ORDER BY id)
            FILTER(WHERE COALESCE(origin,'')<>'planner' OR (kind='intent' AND state<>'open')),'')
          ||COALESCE((SELECT goal||description||COALESCE(active_llm_profile_id::text,'')||llm_chain_revision::text FROM tasks WHERE exploration_id=$1),'')
          ||COALESCE((SELECT jsonb_agg(to_jsonb(c) ORDER BY c.id)::text FROM task_constraints c WHERE exploration_id=$1),'')
 ||COALESCE((SELECT jsonb_agg(jsonb_build_array(c.id,c.domain,c.username,c.source,c.note,length(c.password)) ORDER BY c.id)::text FROM task_credentials c JOIN tasks t ON t.id=c.task_id WHERE t.exploration_id=$1),'')
 ||'|scope:'||COALESCE((SELECT jsonb_agg(jsonb_build_array(sc.id,sc.kind,sc.company_id,sc.domain,sc.net::text,sc.value,sc.port,sc.source,sc.expanded) ORDER BY sc.id)::text FROM task_scope sc JOIN tasks t ON t.id=sc.task_id WHERE t.exploration_id=$1 AND sc.source<>'agent'),'')
 ||'|assets:'||COALESCE((SELECT (count(*)-(SELECT count(*) FROM task_asset_links l JOIN tasks t ON t.id=l.task_id WHERE t.exploration_id=$1 AND l.source='autoar'))::text
   FROM tasks t JOIN assets a ON a.task_ids @> ARRAY[t.id] WHERE t.exploration_id=$1),'')
 ||'|links:'||COALESCE((SELECT count(*)::text||':'||COALESCE(max(l.updated_at)::text,'') FROM task_asset_links l JOIN tasks t ON t.id=l.task_id WHERE t.exploration_id=$1 AND l.source<>'autoar'),''),'UTF8')),'hex')
        FROM exploration_nodes WHERE exploration_id=$1 AND kind IN ('goal','intent','fact','finding','hint')`, s.expID).
		Scan(&out.OpenGoals, &out.Ready, &out.Running, &out.Done, &out.Fingerprint)
	return out, err
}

type PlanningProgress struct {
	State       string     `json:"state"`
	Reason      string     `json:"reason"`
	Fingerprint string     `json:"fingerprint"`
	Failures    int        `json:"failures"`
	NextCheck   *time.Time `json:"next_check,omitempty"`
}

func (s *ExplorationStore) PlanningProgress(ctx context.Context) (PlanningProgress, error) {
	var out PlanningProgress
	err := s.db.QueryRowContext(ctx, `SELECT state,reason,fingerprint,failures,next_check_at FROM planner_progress WHERE exploration_id=$1`, s.expID).
		Scan(&out.State, &out.Reason, &out.Fingerprint, &out.Failures, &out.NextCheck)
	if err == sql.ErrNoRows {
		err = nil
	}
	return out, err
}

// PersistedTaskRunState is the task row's lifecycle state as stored, read
// fresh from PostgreSQL. The planner gate consults it before every round so
// a stop recorded only in the database (an operator emergency pause, a
// terminal status written by another process) is honoured by a running
// process whose in-memory lifecycle never saw the change (#2035).
type PersistedTaskRunState struct {
	Status  string
	Paused  bool
	Queued  bool
	Deleted bool
	// QueuedAt is the stored queue-entry time as Unix nanoseconds, the same
	// ordering key the in-memory lifecycle carries. Zero when the row is not
	// queued or predates queued_at.
	QueuedAt int64
}

// Runnable reports whether the persisted state allows autonomous planning:
// the task exists, is not paused or queued, and is in a live status.
func (p PersistedTaskRunState) Runnable() bool {
	return !p.Deleted && !p.Paused && !p.Queued && (p.Status == "created" || p.Status == "running")
}

func (s *ExplorationStore) PersistedTaskRunState(ctx context.Context) (PersistedTaskRunState, error) {
	var out PersistedTaskRunState
	var queuedAt sql.NullTime
	err := s.db.QueryRowContext(ctx, `SELECT status,paused,queued,deleted_at IS NOT NULL,queued_at FROM tasks WHERE exploration_id=$1`, s.expID).
		Scan(&out.Status, &out.Paused, &out.Queued, &out.Deleted, &queuedAt)
	if err == sql.ErrNoRows {
		return PersistedTaskRunState{Deleted: true}, nil
	}
	if err == nil && queuedAt.Valid {
		out.QueuedAt = queuedAt.Time.UnixNano()
	}
	return out, err
}

func (s *ExplorationStore) ResetPlanningProgress(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM planner_progress WHERE exploration_id=$1`, s.expID)
	return err
}

// SavePlanningProgress records a round outcome. A provider, storage or timeout
// error (retrying) is recorded by RecordPlanningRetry, which owns its backoff.
func (s *ExplorationStore) SavePlanningProgress(ctx context.Context, snapshot PlanningSnapshot, state, reason string, next *time.Time) error {
	if state == "retrying" {
		return fmt.Errorf("a retrying round is recorded by RecordPlanningRetry")
	}
	if state != "active" && state != "waiting" && state != "stalled" && state != "needs_attention" {
		return fmt.Errorf("invalid planning progress state")
	}
	if _, err := s.upsertPlanningProgress(ctx, snapshot, state, reason, next); err != nil {
		return err
	}
	// At most MaxPlanningFailures failed recovery cycles for unchanged input.
	// Only actual new graph input or an explicit Resume resets this circuit;
	// never mark done.
	_, err := s.db.ExecContext(ctx, `UPDATE planner_progress SET state='needs_attention',next_check_at=NULL WHERE exploration_id=$1 AND state='stalled' AND failures>=$2`, s.expID, MaxPlanningFailures)
	return err
}

// RecordPlanningRetry records a round that failed with a provider, storage or
// timeout error at now. The next attempt waits PlanningRetryDelay of the
// failures now recorded on unchanged input: 30 s, then 5 min, then 30 min.
// The failure after the 30 min wait moves the task to needs_attention, so a
// persistent error costs MaxPlanningFailures+1 attempts in all, never more.
//
// The retry row and its schedule are committed together: a row in retrying
// whose next_check_at was lost (an interrupted second statement) would leave
// the engine with no timer to wake the task, and PlanningAllowed rejects
// heartbeat rounds on unchanged input. One transaction makes that state
// unrepresentable instead of leaving it to be repaired later.
func (s *ExplorationStore) RecordPlanningRetry(ctx context.Context, snapshot PlanningSnapshot, reason string, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	failures, err := s.upsertPlanningProgressTx(ctx, tx, snapshot, "retrying", reason, nil)
	if err != nil {
		return err
	}
	delay, ok := PlanningRetryDelay(failures)
	var next *time.Time
	if ok {
		at := now.Add(delay)
		next = &at
	}
	if _, err = tx.ExecContext(ctx, `UPDATE planner_progress SET state=CASE WHEN $2 THEN 'retrying' ELSE 'needs_attention' END,next_check_at=$3 WHERE exploration_id=$1`, s.expID, ok, next); err != nil {
		return err
	}
	return tx.Commit()
}

// SaveStaticPlanningWait atomically records a static-blocker waiting round
// (no future not_before scheduled intent) at now. Consecutive static waits on
// unchanged input back off across planningWaitBackoff (10 min, 30 min, 60 min)
// and then transition to needs_attention with next_check_at = NULL; repeating
// the write while the fingerprint remains unchanged keeps needs_attention intact.
// Because the counter only increments while state='waiting' on the same
// fingerprint, prior provider/storage retries do not consume static-wait budget.
func (s *ExplorationStore) SaveStaticPlanningWait(ctx context.Context, snapshot PlanningSnapshot, reason string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO planner_progress(exploration_id,state,reason,fingerprint,failures,next_check_at)
        VALUES($1,'waiting',$2,$3,1,$4)
        ON CONFLICT(exploration_id) DO UPDATE SET
            reason=CASE
                WHEN planner_progress.fingerprint=EXCLUDED.fingerprint AND planner_progress.state='needs_attention'
                THEN planner_progress.reason
                ELSE EXCLUDED.reason
            END,
            fingerprint=EXCLUDED.fingerprint,
            failures=CASE
                WHEN planner_progress.fingerprint=EXCLUDED.fingerprint AND planner_progress.state='needs_attention'
                THEN planner_progress.failures
                WHEN planner_progress.fingerprint=EXCLUDED.fingerprint AND planner_progress.state='waiting'
                THEN planner_progress.failures+1
                ELSE 1
            END,
            state=CASE
                WHEN planner_progress.fingerprint=EXCLUDED.fingerprint AND (planner_progress.state='needs_attention' OR (planner_progress.state='waiting' AND planner_progress.failures>=$7))
                THEN 'needs_attention'
                ELSE 'waiting'
            END,
            next_check_at=CASE
                WHEN planner_progress.fingerprint=EXCLUDED.fingerprint AND planner_progress.state='needs_attention'
                THEN NULL::timestamptz
                WHEN planner_progress.fingerprint=EXCLUDED.fingerprint AND planner_progress.state='waiting' THEN
                    CASE planner_progress.failures
                        WHEN 0 THEN $4::timestamptz
                        WHEN 1 THEN $5::timestamptz
                        WHEN 2 THEN $6::timestamptz
                        ELSE NULL::timestamptz
                    END
                ELSE $4::timestamptz
            END,
            updated_at=now()`,
		s.expID, reason, snapshot.Fingerprint,
		now.Add(planningWaitBackoff[0]),
		now.Add(planningWaitBackoff[1]),
		now.Add(planningWaitBackoff[2]),
		MaxPlanningFailures,
	)
	return err
}

// upsertPlanningProgress writes the row and returns the failures it now holds.
// Every failed round counts, an empty one (stalled) and a provider, storage or
// timeout error (retrying) alike: a retrying upsert keeps counting rather than
// resetting the circuit, so a persistent error cannot retry forever.
func (s *ExplorationStore) upsertPlanningProgress(ctx context.Context, snapshot PlanningSnapshot, state, reason string, next *time.Time) (int, error) {
	return s.upsertPlanningProgressTx(ctx, s.db, snapshot, state, reason, next)
}

// upsertPlanningProgressTx is upsertPlanningProgress on a caller's handle (a
// transaction when the row and its schedule must commit together).
func (s *ExplorationStore) upsertPlanningProgressTx(ctx context.Context, q sqlExecQuerier, snapshot PlanningSnapshot, state, reason string, next *time.Time) (int, error) {
	var failures int
	err := q.QueryRowContext(ctx, `INSERT INTO planner_progress(exploration_id,state,reason,fingerprint,failures,next_check_at)
        VALUES($1,$2,$3,$4,CASE WHEN $2 IN ('stalled','needs_attention','retrying') THEN 1 ELSE 0 END,$5)
        ON CONFLICT(exploration_id) DO UPDATE SET state=EXCLUDED.state,reason=EXCLUDED.reason,fingerprint=EXCLUDED.fingerprint,
        failures=CASE WHEN EXCLUDED.state IN ('stalled','needs_attention','retrying') THEN
           CASE WHEN planner_progress.fingerprint=EXCLUDED.fingerprint AND planner_progress.state IN ('stalled','needs_attention','retrying') THEN planner_progress.failures+1 ELSE 1 END ELSE 0 END,
        next_check_at=EXCLUDED.next_check_at,updated_at=now()
        RETURNING failures`, s.expID, state, reason, snapshot.Fingerprint, next).Scan(&failures)
	return failures, err
}

// MaxPlanningFailures bounds the consecutive failed planning cycles on
// unchanged input before a task needs attention: empty rounds (stalled) stop
// at the MaxPlanningFailures-th; provider, storage or timeout errors
// (retrying) get MaxPlanningFailures retries with backoff, and stop at the
// failure that follows the last wait.
const MaxPlanningFailures = 3

// planningRetryBackoff is the wait after the 1st, 2nd and 3rd consecutive
// retrying failure on unchanged input.
var planningRetryBackoff = [MaxPlanningFailures]time.Duration{30 * time.Second, 5 * time.Minute, 30 * time.Minute}

// PlanningRetryDelay returns the wait before the next attempt after failures
// consecutive retrying failures, and false once the retries are spent.
func PlanningRetryDelay(failures int) (time.Duration, bool) {
	if failures < 1 || failures > len(planningRetryBackoff) {
		return 0, false
	}
	return planningRetryBackoff[failures-1], true
}

// planningWaitBackoff is the wait after the 1st, 2nd and 3rd consecutive
// static-blocker waiting rounds on unchanged input (no future not_before
// scheduled intent).
var planningWaitBackoff = [MaxPlanningFailures]time.Duration{10 * time.Minute, 30 * time.Minute, 60 * time.Minute}

// PlanningWaitDelay returns the wait before the next recheck after count
// consecutive static-blocker waiting rounds on unchanged input, and false once
// the recheck budget is spent and the task should move to needs_attention.
func PlanningWaitDelay(count int) (time.Duration, bool) {
	if count < 1 || count > len(planningWaitBackoff) {
		return 0, false
	}
	return planningWaitBackoff[count-1], true
}

func (s *ExplorationStore) PlanningAllowed(ctx context.Context, now time.Time) (bool, error) {
	p, err := s.PlanningProgress(ctx)
	if err != nil {
		return false, err
	}
	if p.State == "" || p.State == "active" {
		return true, nil
	}
	snap, err := s.PlanningSnapshot(ctx)
	if err != nil {
		return false, err
	}
	if snap.Fingerprint != p.Fingerprint || snap.Ready > 0 || snap.Running > 0 {
		return true, nil
	}
	return p.NextCheck != nil && !now.Before(*p.NextCheck), nil
}

var (
	waitQuotedPlatformVoiceMarkers = []string{
		"(quoted text) blocked by hook -",
		"(quoted text) blocked by platform notice -",
		"(quoted text) artex platform control -",
		"(quoted text) budget reached -",
		"(quoted text) egress proxy -",
		"(quoted text) resource exhaustion -",
		"(quoted text) scope guard -",
	}
	waitPlannerControlDirectiveRe = regexp.MustCompile(`(?i)\b(?:kill_work|report_planning_wait|running_intents|steer_work|add_intent)\b`)
)

func normalizeWaitMarkerText(s string) string {
	runes := []rune(s)
	isWord := func(r rune) bool {
		return unicode.IsLetter(r) || unicode.IsDigit(r)
	}
	var sb strings.Builder
	sb.Grow(len(s))
	for i, r := range runes {
		if unicode.Is(unicode.Cf, r) || (r >= 0xfe00 && r <= 0xfe0f) || (r >= 0xe0100 && r <= 0xe01ef) || r == 0x034f || r == 0x180e {
			continue
		}
		if r == '*' || r == '`' || r == '~' {
			continue
		}
		if r == '_' {
			prevWord := i > 0 && isWord(runes[i-1])
			nextWord := i+1 < len(runes) && isWord(runes[i+1])
			if !prevWord || !nextWord {
				continue
			}
		}
		if unicode.Is(unicode.Zs, r) {
			sb.WriteByte(' ')
			continue
		}
		sb.WriteRune(unicode.ToLower(r))
	}
	return sb.String()
}

func factContainsDisallowedWaitMarker(fields ...string) bool {
	for _, f := range fields {
		if strings.TrimSpace(f) == "" {
			continue
		}
		norm := normalizeWaitMarkerText(f)
		for _, marker := range waitQuotedPlatformVoiceMarkers {
			if strings.Contains(norm, marker) {
				return true
			}
		}
		if waitPlannerControlDirectiveRe.MatchString(norm) {
			return true
		}
	}
	return false
}

// A wait declaration must cite real, same-task prerequisites. Prose alone never
// constitutes a wait, and exhausted work is not a prerequisite or completion.
// This checks the existence of the blocker; its relevance is still a planning
// judgment, so waiting is periodically reconsidered even without graph changes.
func (s *ExplorationStore) ValidatePlanningWait(ctx context.Context, ids []int64, reason string, now time.Time) (time.Time, error) {
	next, _, err := s.ValidatePlanningWaitKind(ctx, ids, reason, now)
	return next, err
}

// PlanningWaitCandidate identifies a validated prerequisite without exposing its payload.
type PlanningWaitCandidate struct {
	NodeID       int64      `json:"node_id"`
	Kind         string     `json:"kind"`
	State        string     `json:"state"`
	ReasonCode   string     `json:"reason_code"`
	NextCheckAt  *time.Time `json:"next_check_at,omitempty"`
	HasScheduled bool       `json:"has_scheduled,omitempty"`
}

// ErrInvalidWaitPrerequisite marks a rejected prerequisite. A failed lookup
// leaves the prerequisite's eligibility unknown.
var ErrInvalidWaitPrerequisite = errors.New("WAIT_INVALID")

func waitInvalid(id int64, kind, state, code, detail string) error {
	if detail != "" {
		detail = ": " + detail
	}
	return fmt.Errorf("%w id=%d kind=%s state=%s reason=%s%s", ErrInvalidWaitPrerequisite, id, kind, state, code, detail)
}

func validatePlanningWaitNode(id int64, kind, state, blocked string, raw []byte, now time.Time) (time.Time, bool, string, error) {
	next := now.Add(10 * time.Minute)
	var p struct {
		Outcome       string `json:"outcome"`
		Revisit       string `json:"revisit_condition"`
		Evidence      string `json:"evidence"`
		Source        string `json:"source"`
		Provenance    string `json:"provenance"`
		Summary       string `json:"summary"`
		Detail        string `json:"detail"`
		Checkpoint    string `json:"checkpoint"`
		TestDimension string `json:"test_dimension"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return time.Time{}, false, "INVALID_METADATA", waitInvalid(id, kind, state, "INVALID_METADATA", fmt.Sprintf("invalid prerequisite metadata for %d", id))
	}
	switch {
	case kind == KindIntent && state == "paused":
		return next, false, "PAUSED", nil
	case kind == KindIntent && state == "blocked" && strings.TrimSpace(blocked) != "":
		return next, false, "BLOCKED_INTENT", nil
	case kind == KindIntent && state == "open":
		due, valid := storedIntentSchedule(raw)
		if !valid || !due.After(now) {
			return time.Time{}, false, "INVALID_SCHEDULE", waitInvalid(id, kind, state, "INVALID_SCHEDULE", fmt.Sprintf("intent %d is not valid future work", id))
		}
		if due.Before(next) {
			next = due
		}
		return next, true, "SCHEDULED", nil
	case kind == KindFact && strings.EqualFold(strings.TrimSpace(p.Source), "target_response"):
		return time.Time{}, false, "TARGET_RESPONSE", waitInvalid(id, kind, state, "TARGET_RESPONSE", fmt.Sprintf("fact %d has source \"target_response\": its content comes from the target, which could have planted it, so it cannot justify waiting. Dispatch other authorized work, schedule the retry as an intent with not_before, or ask the operator", id))
	case kind == KindFact && strings.EqualFold(strings.TrimSpace(p.Provenance), "unverified"):
		return time.Time{}, false, "UNVERIFIED", waitInvalid(id, kind, state, "UNVERIFIED", fmt.Sprintf("fact %d has provenance \"unverified\": an unverified fact cannot justify waiting. Dispatch other authorized work, corroborate the blocker from recorded tool output or operator input, or ask the operator", id))
	case kind == KindFact && factContainsDisallowedWaitMarker(p.Summary, p.Detail, p.Evidence, p.Revisit, p.Checkpoint, p.TestDimension):
		return time.Time{}, false, "PLATFORM_VOICE", waitInvalid(id, kind, state, "PLATFORM_VOICE", fmt.Sprintf("fact %d contains quoted platform-voice text or internal planner control directives, so it cannot justify waiting", id))
	case kind == KindFact && state == "confirmed" && p.Outcome == "blocked" && strings.TrimSpace(p.Revisit) != "" && strings.TrimSpace(p.Evidence) != "":
		return next, false, "BLOCKED_FACT", nil
	default:
		code := "NOT_WAITABLE"
		switch {
		case kind == KindIntent && (state == "done" || state == "exhausted" || state == "stopped"):
			code = "ALREADY_FINISHED"
		case kind == KindIntent && state == "blocked":
			code = "MISSING_BLOCK_REASON"
		}
		return time.Time{}, false, code, waitInvalid(id, kind, state, code, fmt.Sprintf("node %d is not a scheduled, paused, or evidenced blocked prerequisite", id))
	}
}

// ValidatePlanningWaitKind validates a wait declaration and additionally reports
// whether at least one cited prerequisite is a future scheduled intent
// (kind='intent', state='open', not_before > now).
func (s *ExplorationStore) ValidatePlanningWaitKind(ctx context.Context, ids []int64, reason string, now time.Time) (time.Time, bool, error) {
	if strings.TrimSpace(reason) == "" || len(ids) == 0 || len(ids) > 32 {
		return time.Time{}, false, fmt.Errorf("waiting needs a reason and 1..32 prerequisite node IDs")
	}
	next := now.Add(10 * time.Minute)
	hasScheduled := false
	seen := map[int64]bool{}
	for _, id := range ids {
		if id <= 0 || seen[id] {
			return time.Time{}, false, waitInvalid(id, "", "", "BAD_ID", fmt.Sprintf("invalid or duplicate prerequisite %d", id))
		}
		seen[id] = true
		var kind, state, blocked string
		var raw []byte
		err := s.db.QueryRowContext(ctx, `SELECT kind,state,COALESCE(blocked_reason,''),payload FROM exploration_nodes WHERE exploration_id=$1 AND id=$2`, s.expID, id).Scan(&kind, &state, &blocked, &raw)
		if err != nil {
			if err == sql.ErrNoRows {
				return time.Time{}, false, waitInvalid(id, "", "", "NOT_FOUND", "prerequisite not available in this task")
			}
			return time.Time{}, false, fmt.Errorf("prerequisite %d not available in this task: %w", id, err)
		}
		due, scheduled, _, verr := validatePlanningWaitNode(id, kind, state, blocked, raw, now)
		if verr != nil {
			return time.Time{}, false, verr
		}
		if scheduled {
			hasScheduled = true
		}
		if due.Before(next) {
			next = due
		}
	}
	return next, hasScheduled, nil
}

// PlanningWaitCandidates returns at most five same-task prerequisites.
// The overview is a snapshot. The round-end check still validates the IDs.
func (s *ExplorationStore) PlanningWaitCandidates(ctx context.Context, now time.Time, limit int) ([]PlanningWaitCandidate, bool, error) {
	if limit <= 0 || limit > 5 {
		limit = 5
	}
	out := make([]PlanningWaitCandidate, 0, limit)
	// Bound the work spent decoding rejected rows. Read one extra row to
	// distinguish a complete result at the limit from an incomplete lookup.
	remaining := 512
	var before any
	for page := limit + 1; ; page = min(100, 2*page) {
		page = min(page, remaining+1)
		// Filter obvious misses before transferring potentially large payloads.
		// Of these keys only revisit_condition has a non-ASCII case fold
		// in encoding/json (U+017F to s). Use C for locale-independent ASCII.
		rows, err := s.db.QueryContext(ctx, `SELECT id,kind,state,COALESCE(blocked_reason,''),payload
FROM exploration_nodes
WHERE exploration_id=$1 AND ($2::bigint IS NULL OR id < $2)
AND ((kind='intent' AND state IN ('paused','blocked','open')) OR
     (kind='fact' AND state='confirmed'))
AND CASE
    WHEN state='paused' THEN true
    WHEN state='blocked' THEN btrim(blocked_reason)<>''
    WHEN jsonb_typeof(payload)<>'object' THEN false
    WHEN state='open' AND jsonb_typeof(payload->'not_before_unix')='number'
        AND payload->'not_before_unix' > to_jsonb($3::bigint)
        AND jsonb_typeof(payload->'not_before')='string' THEN true
    WHEN kind='fact' AND payload->>'outcome'='blocked' AND btrim(payload->>'evidence')<>''
        AND btrim(payload->>'revisit_condition')<>'' THEN true
    WHEN kind='intent' THEN false
    ELSE EXISTS (SELECT FROM (
        SELECT k, replace(lower(k COLLATE "C"), chr(383), 's') AS folded
        FROM jsonb_object_keys(payload) k
    ) keys WHERE k<>folded AND folded IN ('outcome','evidence','revisit_condition'))
END
ORDER BY id DESC LIMIT $4`, s.expID, before, now.Unix(), page)
		if err != nil {
			return nil, false, err
		}
		scanned := 0
		for rows.Next() {
			if remaining == 0 {
				rows.Close()
				return nil, false, errors.New("wait candidate scan limit exceeded")
			}
			remaining--
			scanned++
			var c PlanningWaitCandidate
			var blocked string
			var raw []byte
			if err := rows.Scan(&c.NodeID, &c.Kind, &c.State, &blocked, &raw); err != nil {
				rows.Close()
				return nil, false, err
			}
			before = c.NodeID
			next, scheduled, code, err := validatePlanningWaitNode(c.NodeID, c.Kind, c.State, blocked, raw, now)
			if err != nil {
				continue
			}
			if len(out) == limit {
				rows.Close()
				return out, true, nil
			}
			c.ReasonCode, c.HasScheduled = code, scheduled
			if scheduled {
				c.NextCheckAt = &next
			}
			out = append(out, c)
		}
		if err := rows.Err(); err != nil {
			return nil, false, err
		}
		if scanned < page {
			return out, false, nil
		}
	}
}
