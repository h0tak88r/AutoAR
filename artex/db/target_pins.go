package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"time"
)

// TargetScopeRef names what a target pin or a target approval request is bound
// to: one task or one conversation, never both.
type TargetScopeRef struct {
	TaskID         int64
	ConversationID int64
}

func (s TargetScopeRef) check() error {
	if (s.TaskID > 0) == (s.ConversationID > 0) {
		return fmt.Errorf("target scope must name one task or one conversation, got task %d and conversation %d", s.TaskID, s.ConversationID)
	}
	return nil
}

// pendingScope is the scope as intercept_pending stores it: task_id is TEXT
// there, and the column of the other kind is NULL.
func (s TargetScopeRef) pendingScope() (taskID *string, convID *int64) {
	if s.TaskID > 0 {
		v := strconv.FormatInt(s.TaskID, 10)
		return &v, nil
	}
	return nil, &s.ConversationID
}

// TargetKey is the key of an asset target inside its scope: host and port. The
// port is always the part after the last colon, so the key stays unambiguous
// for IPv6 literals and CIDRs.
func TargetKey(host string, port int) string {
	return host + ":" + strconv.Itoa(port)
}

// Target pin states and revocation reasons. The columns carry no CHECK; these
// are the only values written.
const (
	TargetPinActive     = "active"
	TargetPinSuperseded = "superseded"
	TargetPinRevoked    = "revoked"

	TargetPinRevokedByOperator         = "operator"
	TargetPinRevokedTaskDeleted        = "task_deleted"
	TargetPinRevokedConversationDelete = "conversation_deleted"
)

// TargetPin is one row of target_pins: a host and port a human approved for one
// scope, with the addresses that were shown at approval time. Port 0 means the
// port was not declared and covers every port of the host.
type TargetPin struct {
	ID             int64     `json:"id"`
	TaskID         *int64    `json:"task_id"`
	ConversationID *int64    `json:"conversation_id"`
	Host           string    `json:"host"`
	Port           int       `json:"port"`
	Version        int       `json:"version"`
	PinnedIPs      []string  `json:"pinned_ips"`
	Resolver       string    `json:"resolver"`
	ResolvedAt     time.Time `json:"resolved_at"`
	Status         string    `json:"status"`
	InterceptID    *int64    `json:"intercept_id"`
	DecidedBy      string    `json:"decided_by"`
	DecidedFrom    string    `json:"decided_from"`
	// NameOnlyEffective: approved for traffic that went through a proxy. It is
	// a record of the approval only: whether a use compares the addresses is
	// decided per check, from the path of that check (a connection the
	// platform opens itself always compares them).
	NameOnlyEffective bool       `json:"name_only_effective"`
	RevokedAt         *time.Time `json:"revoked_at,omitempty"`
	RevokedReason     string     `json:"revoked_reason,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
}

const targetPinCols = `id, task_id, conversation_id, host, port, version, array_to_json(pinned_ips)::text, resolver, resolved_at, status, intercept_id, decided_by, decided_from, name_only_effective, revoked_at, revoked_reason, created_at`

// targetPinScope matches the expressions of uq_target_pins_active.
const targetPinScope = `COALESCE(task_id,0)=$1 AND COALESCE(conversation_id,0)=$2`

func scanTargetPin(row interface{ Scan(...any) error }) (*TargetPin, error) {
	var p TargetPin
	var ips string
	if err := row.Scan(&p.ID, &p.TaskID, &p.ConversationID, &p.Host, &p.Port, &p.Version, &ips, &p.Resolver, &p.ResolvedAt,
		&p.Status, &p.InterceptID, &p.DecidedBy, &p.DecidedFrom, &p.NameOnlyEffective, &p.RevokedAt, &p.RevokedReason, &p.CreatedAt); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(ips), &p.PinnedIPs); err != nil {
		return nil, err
	}
	return &p, nil
}

func queryTargetPinsContext(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, query string, args ...any) ([]*TargetPin, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*TargetPin{}
	for rows.Next() {
		p, err := scanTargetPin(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ActiveTargetPins returns the active pins that may cover the target
// (host, port) in scope, the pin on the exact port first. A target on a declared
// port has two candidates: the pin on that port and the pin on port 0. A target
// whose port is not declared (0) has one: a pin on a specific port never covers
// it. The address sets of two pins are never merged by the caller.
func (d *DB) ActiveTargetPins(scope TargetScopeRef, host string, port int) ([]*TargetPin, error) {
	return d.ActiveTargetPinsContext(context.Background(), scope, host, port)
}

// ActiveTargetPinsContext is ActiveTargetPins honoring ctx cancellation and
// deadlines.
func (d *DB) ActiveTargetPinsContext(ctx context.Context, scope TargetScopeRef, host string, port int) ([]*TargetPin, error) {
	if err := scope.check(); err != nil {
		return nil, err
	}
	return queryTargetPinsContext(ctx, d, `SELECT `+targetPinCols+` FROM target_pins
WHERE `+targetPinScope+` AND host=$3 AND port IN ($4, 0) AND status='active'
ORDER BY port DESC`, scope.TaskID, scope.ConversationID, host, port)
}

// ListTargetPins returns every pin of scope in any state, newest first.
func (d *DB) ListTargetPins(scope TargetScopeRef) ([]*TargetPin, error) {
	return d.ListTargetPinsContext(context.Background(), scope)
}

// ListTargetPinsContext is ListTargetPins honoring ctx cancellation and
// deadlines.
func (d *DB) ListTargetPinsContext(ctx context.Context, scope TargetScopeRef) ([]*TargetPin, error) {
	if err := scope.check(); err != nil {
		return nil, err
	}
	return queryTargetPinsContext(ctx, d, `SELECT `+targetPinCols+` FROM target_pins
WHERE `+targetPinScope+` ORDER BY id DESC`, scope.TaskID, scope.ConversationID)
}

// ScopeTargetPins is ListTargetPins of all that scope may use: its own pins, and
// for a retest also those of the hunt that found the bug. The retest's come first.
func (d *DB) ScopeTargetPins(scope TargetScopeRef) ([]*TargetPin, error) {
	return d.ScopeTargetPinsContext(context.Background(), scope)
}

// ScopeTargetPinsContext is ScopeTargetPins honoring ctx.
func (d *DB) ScopeTargetPinsContext(ctx context.Context, scope TargetScopeRef) ([]*TargetPin, error) {
	pins, err := d.ListTargetPinsContext(ctx, scope)
	if err != nil || scope.ConversationID == 0 {
		return pins, err
	}
	id, err := d.RetestSourceTaskContext(ctx, scope.ConversationID)
	if err != nil || id == 0 {
		return pins, err
	}
	hunt, err := d.ListTargetPinsContext(ctx, TargetScopeRef{TaskID: id})
	return append(pins, hunt...), err
}

// RevokeTargetPin revokes one active pin of scope on behalf of the operator and
// returns the pin as it is afterwards (nil when scope has no such pin). Revoking
// a pin that is no longer active changes nothing.
func (d *DB) RevokeTargetPin(scope TargetScopeRef, pinID int64) (*TargetPin, error) {
	if err := scope.check(); err != nil {
		return nil, err
	}
	if _, err := d.Exec(`UPDATE target_pins SET status='revoked', revoked_at=now(), revoked_reason=$4
WHERE `+targetPinScope+` AND id=$3 AND status='active'`, scope.TaskID, scope.ConversationID, pinID, TargetPinRevokedByOperator); err != nil {
		return nil, err
	}
	p, err := scanTargetPin(d.QueryRow(`SELECT `+targetPinCols+` FROM target_pins
WHERE `+targetPinScope+` AND id=$3`, scope.TaskID, scope.ConversationID, pinID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return p, err
}

// revokeTaskPins marks the active pins of a task that is being deleted as
// revoked. They stay as history; task ids are never reused, so a revoked pin
// can never match again.
func revokeTaskPins(tx *sql.Tx, taskID int64) error {
	_, err := tx.Exec(`UPDATE target_pins SET status='revoked', revoked_at=now(), revoked_reason=$2
WHERE task_id=$1 AND status='active'`, taskID, TargetPinRevokedTaskDeleted)
	return err
}

// revokeConversationPins is revokeTaskPins for deleted conversations.
func revokeConversationPins(tx *sql.Tx, convIDs []int64) error {
	_, err := tx.Exec(`UPDATE target_pins SET status='revoked', revoked_at=now(), revoked_reason=$2
WHERE conversation_id=ANY($1::bigint[]) AND status='active'`, convIDs, TargetPinRevokedConversationDelete)
	return err
}

// settleTaskTargetRequests closes the open target requests of a task that is
// being deleted: denied by the system, nothing pinned. Only target rows are
// touched. (A conversation needs no counterpart: its rows cascade.)
func settleTaskTargetRequests(tx *sql.Tx, taskID int64) error {
	_, err := tx.Exec(`UPDATE intercept_pending SET status='denied', decided_at=NOW(), decided_by='system',
	audit=CASE WHEN audit IS NULL THEN NULL ELSE audit ||
	'{"effective_action":"deny","decision_reason":"task deleted","execution_status":"not_executed"}'::jsonb END
WHERE COALESCE(task_id,'')=$1 AND status='pending' AND target_key IS NOT NULL`, strconv.FormatInt(taskID, 10))
	return err
}

// TargetGateDisabledReason is the audit reason used when disabling a task's
// target gate closes or refuses an approval request.
const TargetGateDisabledReason = "the target gate was switched off; nothing was pinned"

// ErrTargetGateDisabled reports an approval that was system-refused because
// the task's target gate was disabled before the decision committed.
var ErrTargetGateDisabled = errors.New("the target gate was disabled before the target approval was decided")

// systemDenyTargetRequest settles one locked target request without attributing
// the decision to a human. Its audit shape is shared by gate-off bulk closes and
// approvals refused after the task gate was disabled.
func systemDenyTargetRequest(tx *sql.Tx, id int64, reason string) error {
	return systemDenyTargetRequestContext(context.Background(), tx, id, reason)
}

func systemDenyTargetRequestContext(ctx context.Context, tx *sql.Tx, id int64, reason string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	_, err := tx.ExecContext(ctx, `UPDATE intercept_pending SET status='denied', decided_at=NOW(), decided_by='system',
	audit=CASE WHEN audit IS NULL THEN NULL ELSE (audit - 'approver' - 'approver_addr') ||
		jsonb_build_object(
			'effective_action', 'deny',
			'decision_reason', $2::text,
			'execution_status', 'not_executed',
			'targets', COALESCE((
				SELECT jsonb_agg(value || '{"outcome":"denied"}'::jsonb)
				FROM jsonb_array_elements(COALESCE(audit->'targets', '[]'::jsonb)) AS target(value)
			), '[]'::jsonb)
		) END
WHERE id=$1 AND status='pending' AND target_key IS NOT NULL`, id, reason)
	return err
}

// CloseTargetRequests settles every open target request in scope on behalf of
// the system and returns the ids that were closed. Classic asks and requests in
// other scopes are left untouched.
func (d *DB) CloseTargetRequests(scope TargetScopeRef, reason string) ([]int64, error) {
	return d.CloseTargetRequestsContext(context.Background(), scope, reason)
}

// CloseTargetRequestsContext is CloseTargetRequests honoring ctx cancellation
// and deadlines.
func (d *DB) CloseTargetRequestsContext(ctx context.Context, scope TargetScopeRef, reason string) ([]int64, error) {
	if err := scope.check(); err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	taskID, _ := scope.pendingScope()
	taskKey := ""
	if taskID != nil {
		taskKey = *taskID
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT id FROM intercept_pending
WHERE COALESCE(task_id,'')=$1 AND COALESCE(conversation_id,0)=$2
	AND status='pending' AND target_key IS NOT NULL AND tool_name<>$3
	ORDER BY id FOR UPDATE`, taskKey, scope.ConversationID, HostAskTool) // AutoAR: no call waits for those
	if err != nil {
		return nil, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	for _, id := range ids {
		if err := systemDenyTargetRequestContext(ctx, tx, id, reason); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return ids, nil
}

// TargetRequest is a new target approval request: the intercept_pending row a
// gated call asks for when one of its targets has no pin that covers it.
type TargetRequest struct {
	Scope     TargetScopeRef
	Host      string
	Port      int
	RuleID    int64 // owning rule of a merged ask; 0 otherwise
	AgentName string
	ToolName  string
	ToolInput []byte
	Reason    string
	Audit     *InterceptAudit
}

// FindOrCreateTargetRequest returns the open request for (scope, host, port),
// creating it when there is none. At most one such row is open at a time
// (uq_intercept_pending_target), across goroutines and across instances that
// share the database, so concurrent calls to one host share one request.
// created reports whether this call wrote the row. id == 0 means the request
// that was open got decided in between: the caller goes back to the pin lookup.
func (d *DB) FindOrCreateTargetRequest(r TargetRequest) (id int64, created bool, err error) {
	return d.FindOrCreateTargetRequestContext(context.Background(), r)
}

// FindOrCreateTargetRequestContext is FindOrCreateTargetRequest honoring ctx
// cancellation and deadlines.
func (d *DB) FindOrCreateTargetRequestContext(ctx context.Context, r TargetRequest) (id int64, created bool, err error) {
	if err := r.Scope.check(); err != nil {
		return 0, false, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var ruleID *int64
	if r.RuleID != 0 {
		ruleID = &r.RuleID
	}
	taskID, convID := r.Scope.pendingScope()
	key := TargetKey(interceptText(r.Host), r.Port)
	err = d.QueryRowContext(ctx, `
INSERT INTO intercept_pending(rule_id, conversation_id, task_id, agent_name, tool_name, tool_input, reason, decision_source, audit, target_key)
VALUES ($1, $2, $3, $4, $5, $6, $7, 'target', $8, $9)
ON CONFLICT (COALESCE(task_id,''), COALESCE(conversation_id,0), target_key)
    WHERE status = 'pending' AND target_key IS NOT NULL
DO NOTHING RETURNING id`,
		ruleID, convID, taskID, interceptText(r.AgentName), interceptText(r.ToolName), interceptInput(r.ToolInput), interceptText(r.Reason), firstAudit([]*InterceptAudit{r.Audit}), key).Scan(&id)
	if err == nil {
		return id, true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, false, err
	}
	taskKey := ""
	if taskID != nil {
		taskKey = *taskID
	}
	err = d.QueryRowContext(ctx, `SELECT id FROM intercept_pending
WHERE COALESCE(task_id,'')=$1 AND COALESCE(conversation_id,0)=$2 AND target_key=$3 AND status='pending'`,
		taskKey, r.Scope.ConversationID, key).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	return id, false, err
}

// TargetRequestKey returns the target key of an approval row: "" for a classic
// ask and for an id that does not exist.
func (d *DB) TargetRequestKey(id int64) (string, error) {
	return d.TargetRequestKeyContext(context.Background(), id)
}

// TargetRequestKeyContext is TargetRequestKey honoring ctx cancellation and
// deadlines.
func (d *DB) TargetRequestKeyContext(ctx context.Context, id int64) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var key sql.NullString
	err := d.QueryRowContext(ctx, `SELECT target_key FROM intercept_pending WHERE id=$1`, id).Scan(&key)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return key.String, err
}

// ResolveTargetRequest settles an open target request in one transaction.
// A task-scoped approval first locks the task and is refused with a system
// denial when the task is gone or its target gate is off, unless a person made the
// request (InterceptAudit.ByPerson) or the hunt asked for a host (HostAskTool). Otherwise, allowed
// pins the displayed addresses: the active pin of the same key, if any, becomes
// superseded and a new version holds its addresses plus the displayed ones
// (addresses leave only by revocation). Denied pins nothing. Human decisions
// record approver and remoteAddr in the pin and row audit; decided_by remains
// the actor class. ok is false when the row is not open. A system-refused
// approval returns ErrTargetGateDisabled after committing the denial. If the
// pin cannot be written the row stays pending.
func (d *DB) ResolveTargetRequest(id int64, allowed bool, approver, remoteAddr string) (pin *TargetPin, ok bool, err error) {
	return d.ResolveTargetRequestWith(id, allowed, approver, remoteAddr, nil, nil)
}

// TargetScopeGrant runs inside the decision transaction after the pin is written
// and before the request leaves pending. An error rolls the decision back, so a
// worker polling the row never sees an approval whose egress grant is missing.
type TargetScopeGrant func(tx *sql.Tx, taskID int64, target InterceptTarget) error

// TargetAddresses are the addresses resolved for a target request that was
// raised by name only, after a human approved it.
type TargetAddresses struct {
	IPs        []string
	Resolver   string
	ResolvedAt time.Time
}

// ResolveTargetRequestWith is ResolveTargetRequest for a request the gate
// raised by name only (a name nothing approved is not resolved before a human
// approves it): on approval, resolved gives the addresses to pin when the
// request displays none. A request that displays addresses ignores resolved.
func (d *DB) ResolveTargetRequestWith(id int64, allowed bool, approver, remoteAddr string, resolved *TargetAddresses, grant TargetScopeGrant) (pin *TargetPin, ok bool, err error) {
	return d.resolveTargetRequestContext(context.Background(), id, allowed, decisionActor{class: "human", approver: approver, remoteAddr: remoteAddr}, resolved, grant)
}

// ResolveTargetRequestWithContext is ResolveTargetRequestWith honoring ctx
// cancellation and deadlines.
func (d *DB) ResolveTargetRequestWithContext(ctx context.Context, id int64, allowed bool, approver, remoteAddr string, resolved *TargetAddresses, grant TargetScopeGrant) (pin *TargetPin, ok bool, err error) {
	return d.resolveTargetRequestContext(ctx, id, allowed, decisionActor{class: "human", approver: approver, remoteAddr: remoteAddr}, resolved, grant)
}

// decisionActor is who settles a target request: a human, named by the subject
// of the session token and the remote address of the request, or Turbo.
type decisionActor struct {
	class      string // human | turbo | automatic (AutoAR)
	approver   string
	remoteAddr string
}

// resolveTargetRequest is the one transaction that settles an open target
// request, for a human and for Turbo alike. Turbo only ever allows, and only
// while the task of the request is in Turbo mode: the task row is locked first,
// as a switch of the mode locks it, so a decision never commits after the
// switch off did. A request Turbo may not decide is left as it was
// (ErrTurboNotApplied).
func (d *DB) resolveTargetRequest(id int64, allowed bool, by decisionActor, resolved *TargetAddresses, grant TargetScopeGrant) (pin *TargetPin, ok bool, err error) {
	return d.resolveTargetRequestContext(context.Background(), id, allowed, by, resolved, grant)
}

func (d *DB) resolveTargetRequestContext(ctx context.Context, id int64, allowed bool, by decisionActor, resolved *TargetAddresses, grant TargetScopeGrant) (pin *TargetPin, ok bool, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	turbo := by.class == DecidedByTurbo
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, err
	}
	defer tx.Rollback()
	var initialTaskID sql.NullString
	var initialConvID sql.NullInt64
	err = tx.QueryRowContext(ctx, `SELECT task_id, conversation_id FROM intercept_pending
WHERE id=$1 AND status='pending' AND target_key IS NOT NULL`, id).Scan(&initialTaskID, &initialConvID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if turbo && !initialTaskID.Valid && !initialConvID.Valid {
		return nil, false, ErrTurboNotApplied
	}
	taskGateEnabled, taskTurbo, convTurbo, taskGone := true, false, false, false
	if allowed && initialTaskID.Valid {
		taskIDValue, parseErr := strconv.ParseInt(initialTaskID.String, 10, 64)
		if parseErr != nil {
			return nil, false, fmt.Errorf("target request %d: task id %q: %w", id, initialTaskID.String, parseErr)
		}
		// Lock task before pending, matching task deletion's lock order.
		lockErr := tx.QueryRowContext(ctx, `SELECT target_gate, turbo FROM tasks
WHERE id=$1 AND deleted_at IS NULL FOR UPDATE`, taskIDValue).Scan(&taskGateEnabled, &taskTurbo)
		if errors.Is(lockErr, sql.ErrNoRows) {
			taskGateEnabled, taskTurbo, taskGone = false, false, true
		} else if lockErr != nil {
			return nil, false, lockErr
		}
	} else if turbo && initialConvID.Valid {
		// Lock conversation before pending, matching conversation deletion's lock order.
		lockErr := tx.QueryRowContext(ctx, `SELECT turbo FROM conversations
WHERE id=$1 FOR UPDATE`, initialConvID.Int64).Scan(&convTurbo)
		if errors.Is(lockErr, sql.ErrNoRows) {
			convTurbo = false
		} else if lockErr != nil {
			return nil, false, lockErr
		}
	}
	var taskID sql.NullString
	var convID sql.NullInt64
	var tool string
	var raw []byte
	err = tx.QueryRowContext(ctx, `SELECT task_id, conversation_id, tool_name, audit FROM intercept_pending
WHERE id=$1 AND status='pending' AND target_key IS NOT NULL FOR UPDATE`, id).Scan(&taskID, &convID, &tool, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if turbo {
		if taskID.Valid {
			if !taskTurbo {
				return nil, false, ErrTurboNotApplied
			}
		} else if convID.Valid {
			if !convTurbo {
				return nil, false, ErrTurboNotApplied
			}
		} else {
			return nil, false, ErrTurboNotApplied
		}
	}
	var audit InterceptAudit
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &audit); err != nil {
			return nil, false, err
		}
	}
	if allowed && taskID.Valid && !taskGateEnabled && (taskGone || !audit.ByPerson && tool != HostAskTool) { // AutoAR
		if err := systemDenyTargetRequestContext(ctx, tx, id, TargetGateDisabledReason); err != nil {
			return nil, false, err
		}
		if err := tx.Commit(); err != nil {
			return nil, false, err
		}
		return nil, false, ErrTargetGateDisabled
	}
	if turbo && audit.HumanOnly {
		return nil, false, ErrTurboNotApplied
	}
	// who is the subject of the recorded reason; the approver of the pin is the
	// session subject of a human, and the actor class for Turbo.
	who, approver := "user", by.approver
	if turbo {
		who, approver = "Turbo", DecidedByTurbo
	}
	if by.class == DecidedAutomatically { // AutoAR
		who, approver = "The automatic approval of new hosts", DecidedAutomatically
	}
	status, action, reason, execution := "denied", "deny", "user rejected the target; nothing was pinned", "not_executed"
	if allowed {
		if len(audit.Targets) != 1 {
			return nil, false, fmt.Errorf("target request %d records %d targets, want 1", id, len(audit.Targets))
		}
		reason = who + " approved the target; the displayed addresses were pinned"
		// shown is the address list the request already displayed. A lookup
		// after the click, and addresses carried forward from an older pin,
		// may be pinned, but they were not on that list.
		shown := append([]string(nil), audit.Targets[0].ResolvedIPs...)
		if t := &audit.Targets[0]; len(t.ResolvedIPs) == 0 && resolved != nil {
			t.ResolvedIPs, t.Resolver, t.ResolvedAt = resolved.IPs, resolved.Resolver, resolved.ResolvedAt
			reason = who + " approved the target by name; the addresses it resolved to after the approval were pinned"
		}
		scope := TargetScopeRef{ConversationID: convID.Int64}
		if taskID.Valid {
			if scope.TaskID, err = strconv.ParseInt(taskID.String, 10, 64); err != nil {
				return nil, false, fmt.Errorf("target request %d: task id %q: %w", id, taskID.String, err)
			}
		}
		if pin, err = writeTargetPinContext(ctx, tx, scope, id, &audit.Targets[0], approver, by.remoteAddr); err != nil {
			return nil, false, err
		}
		if grant != nil {
			forGrant := audit.Targets[0]
			forGrant.PinnedIPs = append([]string(nil), shown...)
			if err = grant(tx, scope.TaskID, forGrant); err != nil {
				return nil, false, err
			}
		}
		if turbo && scope.TaskID > 0 {
			if err = promoteTargetForTurboTxContext(ctx, tx, scope.TaskID, &audit.Targets[0]); err != nil {
				return nil, false, err
			}
		}
		status, action = "allowed", "allow"
		// A plain target request is host-level: no single call owns its result.
		execution = "unknown"
		if audit.MergedAsk && audit.Correlation == "exact" {
			execution = "awaiting_result"
		}
	} else if len(audit.Targets) == 1 {
		audit.Targets[0].Outcome = "denied"
	}
	fields := map[string]any{
		"effective_action": action, "decision_reason": reason, "execution_status": execution,
		"targets": audit.Targets,
	}
	if by.approver != "" {
		fields["approver"] = by.approver
	}
	if by.remoteAddr != "" {
		fields["approver_addr"] = by.remoteAddr
	}
	patch, err := json.Marshal(fields)
	if err != nil {
		return nil, false, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE intercept_pending SET status=$2, decided_at=NOW(), decided_by=$4,
	audit=COALESCE(audit,'{}'::jsonb) || $3::jsonb WHERE id=$1`, id, status, jsonbClean(patch), by.class); err != nil {
		return nil, false, err
	}
	if err := tx.Commit(); err != nil {
		return nil, false, err
	}
	return pin, true, nil
}

// ErrTargetPinEmpty refuses an approval whose request displayed no address: a
// pin never holds zero addresses, whatever the previous pin of the key holds.
var ErrTargetPinEmpty = errors.New("the target request lists no resolved address; an approval never pins an empty address list")

// writeTargetPin inserts the pin an approved request creates and fills the
// request's target with what was pinned. The only writer of target_pins rows.
func writeTargetPin(tx *sql.Tx, scope TargetScopeRef, interceptID int64, t *InterceptTarget, approver, remoteAddr string) (*TargetPin, error) {
	return writeTargetPinContext(context.Background(), tx, scope, interceptID, t, approver, remoteAddr)
}

func writeTargetPinContext(ctx context.Context, tx *sql.Tx, scope TargetScopeRef, interceptID int64, t *InterceptTarget, approver, remoteAddr string) (*TargetPin, error) {
	if err := scope.check(); err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	// Versions count every pin the key ever had, revoked ones included, so a
	// version number names one pin of the key for good.
	var version int
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(max(version),0)+1 FROM target_pins
WHERE `+targetPinScope+` AND host=$3 AND port=$4`, scope.TaskID, scope.ConversationID, t.Host, t.Port).Scan(&version); err != nil {
		return nil, err
	}
	ips := map[string]bool{}
	for _, ip := range t.ResolvedIPs {
		if ip != "" {
			ips[ip] = true
		}
	}
	if len(ips) == 0 {
		return nil, ErrTargetPinEmpty
	}
	prev, err := scanTargetPin(tx.QueryRowContext(ctx, `SELECT `+targetPinCols+` FROM target_pins
WHERE `+targetPinScope+` AND host=$3 AND port=$4 AND status='active' FOR UPDATE`, scope.TaskID, scope.ConversationID, t.Host, t.Port))
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return nil, err
	default:
		for _, ip := range prev.PinnedIPs {
			ips[ip] = true
		}
		if _, err := tx.ExecContext(ctx, `UPDATE target_pins SET status='superseded' WHERE id=$1`, prev.ID); err != nil {
			return nil, err
		}
	}
	pinned := make([]string, 0, len(ips))
	for ip := range ips {
		pinned = append(pinned, ip)
	}
	sort.Strings(pinned)
	var taskID, convID *int64
	if scope.TaskID > 0 {
		taskID = &scope.TaskID
	} else {
		convID = &scope.ConversationID
	}
	resolvedAt := t.ResolvedAt
	if resolvedAt.IsZero() {
		resolvedAt = time.Now().UTC()
	}
	pin, err := scanTargetPin(tx.QueryRowContext(ctx, `
INSERT INTO target_pins(task_id, conversation_id, host, port, version, pinned_ips, resolver, resolved_at, intercept_id, decided_by, decided_from, name_only_effective)
VALUES ($1, $2, $3, $4, $5, $6::text[], $7, $8, $9, $10, $11, $12)
RETURNING `+targetPinCols,
		taskID, convID, t.Host, t.Port, version, pinned, t.Resolver, resolvedAt, interceptID, approver, remoteAddr, t.NameOnlyEffective))
	if err != nil {
		return nil, err
	}
	t.Outcome, t.PinID, t.PinVersion, t.PinnedIPs = "pinned", pin.ID, pin.Version, pin.PinnedIPs
	return pin, nil
}

// TargetDecision is an outcome of the target gate that no human took: a block,
// or the first use of an exemption or of a pin version.
type TargetDecision struct {
	Scope     TargetScopeRef
	AgentName string
	ToolName  string
	ToolInput []byte
	Status    string // allowed | denied
	Reason    string
	Audit     *InterceptAudit
}

// LogTargetDecision records a target-gate outcome as an already-decided row
// (decided_by = system, decision_source = target). It opens no request and
// never pins.
func (d *DB) LogTargetDecision(r TargetDecision) (int64, error) {
	return d.LogTargetDecisionContext(context.Background(), r)
}

// LogTargetDecisionContext is LogTargetDecision honoring ctx cancellation and
// deadlines.
func (d *DB) LogTargetDecisionContext(ctx context.Context, r TargetDecision) (int64, error) {
	if err := r.Scope.check(); err != nil {
		return 0, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	taskID, convID := r.Scope.pendingScope()
	var id int64
	err := d.QueryRowContext(ctx, `
INSERT INTO intercept_pending(conversation_id, task_id, agent_name, tool_name, tool_input, status, reason, decided_at, decision_source, audit, decided_by)
VALUES ($1, $2, $3, $4, $5, $6, $7, NOW(), 'target', $8, 'system') RETURNING id`,
		convID, taskID, interceptText(r.AgentName), interceptText(r.ToolName), interceptInput(r.ToolInput), r.Status, interceptText(r.Reason), firstAudit([]*InterceptAudit{r.Audit})).Scan(&id)
	return id, err
}

// SettingTargetExemptHosts is the settings key of the stored target-gate
// exemption list: a JSON array of TargetExemption.
const SettingTargetExemptHosts = "target_gate_exempt_hosts"

// TargetExemption is one entry of the target-gate exemption list: an exact
// host and port that needs no approval and no pin. It is configuration, not an
// approval.
type TargetExemption struct {
	Host string `json:"host"`
	Port int    `json:"port"`
	Note string `json:"note,omitempty"`
}

// TargetExemptions returns the stored exemption list and its raw settings
// value ("" when the list was never stored).
func (d *DB) TargetExemptions() (list []TargetExemption, raw string, err error) {
	return d.TargetExemptionsContext(context.Background())
}

// TargetExemptionsContext is TargetExemptions honoring ctx cancellation and
// deadlines.
func (d *DB) TargetExemptionsContext(ctx context.Context) (list []TargetExemption, raw string, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	err = d.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=$1`, SettingTargetExemptHosts).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	if c, secret := secretSetting(SettingTargetExemptHosts); secret {
		if raw, err = openSecret(c, raw); err != nil {
			return nil, "", err
		}
	}
	if err := json.Unmarshal([]byte(raw), &list); err != nil {
		return nil, raw, fmt.Errorf("stored target-gate exemption list: %w", err)
	}
	return list, raw, nil
}

// ReplaceTargetExemptions stores list as the exemption list and appends the
// change to target_gate_exemption_log, in one transaction. digest identifies
// the new list in the log and in the audit of the calls that use it.
func (d *DB) ReplaceTargetExemptions(list []TargetExemption, changedBy, digest string) error {
	if list == nil {
		list = []TargetExemption{}
	}
	after, err := json.Marshal(list)
	if err != nil {
		return err
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var before *string
	var stored string
	switch err := tx.QueryRow(`SELECT value FROM settings WHERE key=$1 FOR UPDATE`, SettingTargetExemptHosts).Scan(&stored); {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return err
	case json.Valid([]byte(stored)):
		stored = string(jsonbClean([]byte(stored)))
		before = &stored
	}
	if _, err := tx.Exec(`
INSERT INTO settings(key, value) VALUES ($1, $2)
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, SettingTargetExemptHosts, string(after)); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO target_gate_exemption_log(changed_by, before, after, digest)
VALUES ($1, $2::jsonb, $3::jsonb, $4)`, changedBy, before, string(jsonbClean(after)), digest); err != nil {
		return err
	}
	return tx.Commit()
}

// TargetExemptionChange is one row of target_gate_exemption_log.
type TargetExemptionChange struct {
	ID        int64           `json:"id"`
	ChangedAt time.Time       `json:"changed_at"`
	ChangedBy string          `json:"changed_by"`
	Before    json.RawMessage `json:"before"`
	After     json.RawMessage `json:"after"`
	Digest    string          `json:"digest"`
}

// ListTargetExemptionLog returns the most recent changes of the exemption
// list, newest first.
func (d *DB) ListTargetExemptionLog(limit int) ([]TargetExemptionChange, error) {
	rows, err := d.Query(`SELECT id, changed_at, changed_by, before, after, digest
FROM target_gate_exemption_log ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TargetExemptionChange{}
	for rows.Next() {
		var c TargetExemptionChange
		var before, after []byte
		if err := rows.Scan(&c.ID, &c.ChangedAt, &c.ChangedBy, &before, &after, &c.Digest); err != nil {
			return nil, err
		}
		c.Before, c.After = before, after
		out = append(out, c)
	}
	return out, rows.Err()
}

// seedTargetGateExemptions stores the initial exemption list once: the package
// sources of the runtime image, so that a package install does not ask for an
// approval. Gated by a settings flag like the rule seeds: the list is owned by
// the operator afterwards, and an entry they remove stays removed.
func (d *DB) seedTargetGateExemptions() error {
	if v, _, _ := d.GetSetting("target_gate_exempt_seed_v1"); v == "done" {
		return nil
	}
	raw, err := json.Marshal([]TargetExemption{
		{Host: "pypi.org", Port: 443, Note: "[built-in] Python package index"},
		{Host: "files.pythonhosted.org", Port: 443, Note: "[built-in] Python package files"},
		{Host: "registry.npmjs.org", Port: 443, Note: "[built-in] npm registry"},
		{Host: "deb.debian.org", Port: 80, Note: "[built-in] Debian packages"},
		{Host: "deb.debian.org", Port: 443, Note: "[built-in] Debian packages"},
	})
	if err != nil {
		return err
	}
	if _, err := d.InsertSettingIfAbsent(SettingTargetExemptHosts, string(raw)); err != nil {
		return err
	}
	return d.SetSetting("target_gate_exempt_seed_v1", "done")
}
