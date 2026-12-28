package intercept

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Block codes a target request can end with. They are carried in the
// model-facing text of the blocked call.
const (
	// TargetApprovalPending: no decision within the wait bound. The request
	// stays open, so a later approval still creates the pin.
	TargetApprovalPending = "TARGET_APPROVAL_PENDING"
	// TargetDenied: the request was closed without an approval.
	TargetDenied = "TARGET_DENIED"
	// TargetClosed: WebFetch of a hunt behind the scope guard, which asks nobody
	// (see fetchAsksNobody). No request was opened.
	TargetClosed = "TARGET_CLOSED"
	// TargetGateUnavailable: the request could not be written or read.
	TargetGateUnavailable = "TARGET_GATE_UNAVAILABLE"
)

// targetPollInterval is how often a waiter re-reads its request row. The poll
// covers a decision taken on another instance that shares the database.
var targetPollInterval = 2 * time.Second

// TargetRequest is one target of a gated call that no pin covers.
type TargetRequest struct {
	Host string // normalised name, IP literal or CIDR; with Port the key of the request
	Port int    // 0 = port not declared
	Kind string
	// ResolvedIPs are the addresses resolved for this request. They are what the
	// human reads and what an approval pins.
	ResolvedIPs []string
	Resolver    string
	ResolvedAt  time.Time
	Reason      string        // no_pin | new_ip | revoked
	Pin         *db.TargetPin // the active pin an approval would extend (new_ip); nil otherwise
	ExemptVoid  bool          // a stored exemption names the target and was void for this call
	// RedirectFrom is the origin (host:port) of the redirect that leads to the
	// target; empty when the call names the target itself.
	RedirectFrom string
	// NameOnly: the check that raised the request decides traffic a proxy
	// carries, so the proxy chooses the address. Never set for a connection
	// the platform opens itself.
	NameOnly bool
	// ByPerson: a person opens the host without having been asked (OpenRequest).
	ByPerson bool
}

// TargetResult is the outcome of RequestTargets. Code is empty when every
// request the call waited on was approved (or was decided in between): the
// caller then re-runs the pin lookup and executes only if every target is
// covered. Otherwise Code is the block code and Host, Port and PendingID name
// the request that stopped the call.
type TargetResult struct {
	Code      string
	Host      string
	Port      int
	PendingID int64
	Reason    string
	// AskMerged reports that the ask passed in was carried by a request this call
	// created, so its decision answered both. When false the caller still has to
	// raise the ask on its own.
	AskMerged bool
}

func (s TargetScope) ref() (db.TargetScopeRef, error) {
	ref := db.TargetScopeRef{}
	if s.TaskID != "" {
		if s.ConversationID != 0 {
			return ref, fmt.Errorf("target scope: task and conversation scopes cannot be combined")
		}
		id, err := strconv.ParseInt(s.TaskID, 10, 64)
		if err != nil {
			return ref, fmt.Errorf("target scope: task id %q: %w", s.TaskID, err)
		}
		if id <= 0 {
			return ref, fmt.Errorf("target scope: task id must be positive")
		}
		ref.TaskID = id
		return ref, nil
	}
	if s.ConversationID <= 0 {
		return ref, fmt.Errorf("target scope: a positive task id or conversation id is required")
	}
	ref.ConversationID = s.ConversationID
	return ref, nil
}

// turbo returns the live Turbo flag of a task or conversation scope, and nil
// when the scope names neither or carries no Turbo getter.
func (s TargetScope) turbo() func() bool {
	if s.TaskID == "" && s.ConversationID <= 0 {
		return nil
	}
	return s.Turbo
}

// scopeName is how a request text names what an approval is bound to.
func (s TargetScope) scopeName() string {
	if s.TaskID != "" {
		return "task " + s.TaskID
	}
	return "conversation " + strconv.FormatInt(s.ConversationID, 10)
}

// readName is scopeName in a text for people, who know a task as a hunt.
func (s TargetScope) readName() string { return strings.Replace(s.scopeName(), "task ", "hunt ", 1) }

// targetWaiter is one request row a call waits on.
type targetWaiter struct {
	target  TargetRequest
	id      int64 // 0 = the open request was decided in between: nothing to wait for
	created bool  // this call wrote the row
}

// RequestTargets asks a human to approve the targets of one gated call that no
// pin covers, and waits for the decisions up to the scope's wait bound.
//
// There is one open request per (scope, host, port). The first call writes the
// row and emits the approval card once; later calls for the same key attach to
// that row and wait on it. A request is durable and host-level: a call that
// stops waiting (bound elapsed, cancelled) leaves it open, and a later approval
// still creates the pin. Nothing here ever pins: only a decision does, a click
// (Decide) or, in a task in Turbo mode, the automatic acceptance of the request
// (turboAccept), which this call asks for as soon as the row is open and again
// if the mode is switched on while it waits.
//
// ask is the pending ask of a rule or of the judge for the same call, nil when
// there is none. It is merged into the first row this call creates, so one
// click answers both. A merged row is bound to its creating call like a classic
// ask: when that call leaves, the system settles it, and a rule timeout never
// allows it, because a timeout cannot pin.
func (i *Interceptor) RequestTargets(ctx context.Context, scope TargetScope, toolName string, input []byte, targets []TargetRequest, ask *Decision) TargetResult {
	ref, err := scope.ref()
	if err != nil {
		return TargetResult{Code: TargetGateUnavailable, Reason: err.Error()}
	}
	// An approval pins the addresses the request displays, so a request without
	// any is never opened: approving it would pin nothing. The one exception is
	// a name nothing approved, which the check does not resolve: it is requested
	// by name, and Decide resolves it once a human approved it.
	for _, t := range targets {
		if len(t.ResolvedIPs) == 0 && (t.Kind != TargetDomain || t.Pin != nil) {
			return TargetResult{Code: TargetResolveFailed, Host: t.Host, Port: t.Port,
				Reason: "no address was resolved for " + targetName(t) + ", and an approval never pins an empty address list"}
		}
	}
	if scope.WaitBound <= 0 {
		// A call that never waits cannot own a call-bound row.
		ask = nil
	}
	// The gate is read live: switched off since the call was checked, it no
	// longer applies, and switched off while the call waits, it releases the
	// call (#804).
	gateOn := scope.Enabled
	if gateOn != nil && !gateOn() {
		return TargetResult{}
	}
	if t, closed := i.fetchAsksNobody(scope, toolName, input, targets); closed {
		return i.closeTarget(ctx, ref, scope, toolName, input, t)
	}

	var res TargetResult
	var merged *targetWaiter
	var mergedAsk Decision
	// Whatever the way out, a merged row never outlives its creating call. This
	// is a no-op once the row is decided.
	defer func() {
		if merged != nil {
			i.settleMerged(merged.id, "denied", "the call left before a decision")
		}
	}()

	waiters := make([]*targetWaiter, 0, len(targets))
	for _, t := range targets {
		w, err := i.openTargetRequest(ctx, ref, scope, toolName, input, t, ask)
		if err != nil {
			res.Code, res.Host, res.Port, res.Reason = TargetGateUnavailable, t.Host, t.Port, err.Error()
			return res
		}
		if w.created && ask != nil {
			merged, mergedAsk, res.AskMerged = w, *ask, true
			ask = nil
		}
		waiters = append(waiters, w)
	}
	if len(waiters) == 0 {
		return res
	}

	blocked := func(w *targetWaiter, code, reason string) TargetResult {
		res.Code, res.Host, res.Port, res.PendingID, res.Reason = code, w.target.Host, w.target.Port, w.id, reason
		return res
	}
	const gateOffSettleReason = "the target gate was switched off while the call waited; nothing was pinned"
	const mergedGateOffReason = "the target gate was switched off while the call waited and the merged approval was not given; retry the call"
	settleGateOff := func() error {
		for _, w := range waiters {
			if w.id != 0 && !i.asksForHost(w.id) { // AutoAR: that one stays with the operator
				if _, err := i.settleTargetRequestContext(ctx, w.id, "denied", gateOffSettleReason); err != nil {
					return err
				}
			}
		}
		return nil
	}
	// Switched off while the rows were opened: the manager's close may have
	// run before them, so close them here, as a waiting call does.
	if gateOn != nil && !gateOn() {
		if err := settleGateOff(); err != nil {
			return blocked(waiters[0], TargetGateUnavailable, err.Error())
		}
		if merged != nil {
			return blocked(merged, TargetApprovalPending, mergedGateOffReason)
		}
		return res
	}
	// Turbo: the open requests of a task in Turbo mode are accepted now, by the
	// decision a click takes. A request it does not decide (a merged human-only
	// ask, or the mode switched off in between) is waited on as usual.
	turbo := scope.turbo()
	if i.scopeGuarded() {
		turbo = nil // the scope guard opens a host only when a person approved it
	}
	turboOn := turbo != nil && turbo()
	if turboOn {
		// The first request Turbo cannot accept blocks the call, but only after
		// the others were decided too: returning at once would leave them open
		// with no call waiting on them.
		var refused *TargetResult
		refuse := func(r TargetResult) {
			if refused == nil {
				refused = &r
			}
		}
		for _, w := range waiters {
			if w.id == 0 {
				continue
			}
			err := i.turboAcceptContext(ctx, w.id)
			switch {
			case err == nil, errors.Is(err, db.ErrTurboNotApplied):
			case errors.Is(err, ErrTargetAddressBlocked):
				// Closed as denied by the system: an asset block rule refuses an
				// address the name resolved to, in a Turbo task as in any other.
				refuse(blocked(w, TargetRuleBlocked, blockedAddressReason(w.target)))
			case errors.Is(err, db.ErrTargetPinEmpty):
				// Before ErrAlreadyDecided: a name that does not exist closes the
				// row as denied by the system and wraps both.
				refuse(blocked(w, TargetResolveFailed, unresolvedNameReason(w.target)))
			case errors.Is(err, ErrAlreadyDecided):
				// Decided in between, or closed with the gate: the wait reads it.
			default:
				refuse(blocked(w, TargetGateUnavailable, err.Error()))
				return *refused
			}
		}
		if refused != nil {
			return *refused
		}
	}
	if scope.WaitBound <= 0 {
		if ctx != nil && ctx.Err() != nil {
			return blocked(waiters[0], TargetGateUnavailable, ctx.Err().Error())
		}
		if turboOn && i.targetsAllowedContext(ctx, waiters) {
			return res
		}
		if ctx != nil && ctx.Err() != nil {
			return blocked(waiters[0], TargetGateUnavailable, ctx.Err().Error())
		}
		return blocked(waiters[0], TargetApprovalPending, "this call does not wait for approvals; the request stays open")
	}
	bound := time.NewTimer(scope.WaitBound)
	defer bound.Stop()

	// The merged row first: its rule timeout runs from the creation of the row.
	if merged != nil {
		var ruleTimeout <-chan time.Time
		if mergedAsk.TimeoutEnabled {
			secs := mergedAsk.TimeoutSeconds
			if secs <= 0 {
				secs = 60
			}
			timer := time.NewTimer(time.Duration(secs) * time.Second)
			defer timer.Stop()
			ruleTimeout = timer.C
		}
		status, reason := "", ""
		switch st := i.awaitTarget(ctx, merged.id, bound.C, ruleTimeout, gateOn, turbo); st {
		case "allowed":
		case waitGateOff:
			if err := settleGateOff(); err != nil {
				return blocked(merged, TargetGateUnavailable, err.Error())
			}
			if i.targetAllowedContext(ctx, merged.id) {
				break
			}
			return blocked(merged, TargetApprovalPending, mergedGateOffReason)
		case waitRuleTimeout:
			status, reason = "timeout", "approval timed out"
			if mergedAsk.TimeoutAction == "allow" {
				reason += `; the timeout action "allow" was overridden, because a timeout cannot pin a target`
			}
		case waitElapsed:
			status, reason = "timeout", "no approval within the wait bound"
		case waitCancelled:
			status, reason = "denied", "work cancelled"
		case waitGone:
			return blocked(merged, TargetGateUnavailable, "the approval request no longer exists")
		case waitRuleBlocked:
			return blocked(merged, TargetRuleBlocked, blockedAddressReason(merged.target))
		case waitResolveFailed:
			return blocked(merged, TargetResolveFailed, unresolvedNameReason(merged.target))
		default:
			return blocked(merged, TargetDenied, "the approval for this target was denied")
		}
		// A human decision that lands while the call is leaving still counts.
		if status != "" && (i.settleMerged(merged.id, status, reason) || !i.targetAllowed(merged.id)) {
			return blocked(merged, TargetDenied, reason)
		}
	}

	for n, w := range waiters {
		if w == merged || w.id == 0 {
			continue
		}
		st := i.awaitTarget(ctx, w.id, bound.C, nil, gateOn, turbo)
		if (st == "denied" || st == "timeout") && !w.created && i.wasMergedContext(ctx, w.id) {
			// The row this call attached to was bound to another call and closed
			// with it. That says nothing about the host: ask once more, with a
			// plain request.
			retry, err := i.openTargetRequest(ctx, ref, scope, toolName, input, w.target, nil)
			if err != nil {
				return blocked(w, TargetGateUnavailable, err.Error())
			}
			if retry.id == 0 {
				continue
			}
			// Kept in waiters, so a gate-off release closes it too.
			w, waiters[n] = retry, retry
			st = i.awaitTarget(ctx, w.id, bound.C, nil, gateOn, turbo)
		}
		switch st {
		case "allowed":
		case waitGateOff:
			if err := settleGateOff(); err != nil {
				return blocked(w, TargetGateUnavailable, err.Error())
			}
			if i.targetAllowedContext(ctx, w.id) {
				continue
			}
			return res
		case waitElapsed:
			return blocked(w, TargetApprovalPending, "no approval within the wait bound; the request stays open")
		case waitCancelled:
			return blocked(w, TargetApprovalPending, "work cancelled; the request stays open")
		case waitGone:
			return blocked(w, TargetGateUnavailable, "the approval request no longer exists")
		case waitRuleBlocked:
			return blocked(w, TargetRuleBlocked, blockedAddressReason(w.target))
		case waitResolveFailed:
			return blocked(w, TargetResolveFailed, unresolvedNameReason(w.target))
		default:
			return blocked(w, TargetDenied, "the approval for this target was denied")
		}
	}
	return res
}

// openTargetRequest finds or creates the request row for one target. When this
// call writes the row it emits the approval card; an attaching call writes and
// emits nothing, and never rewrites the addresses a human may be reading.
func (i *Interceptor) openTargetRequest(ctx context.Context, ref db.TargetScopeRef, scope TargetScope, toolName string, input []byte, t TargetRequest, ask *Decision) (*targetWaiter, error) {
	// Raised for traffic a proxy carries, the approval covers the name for that
	// traffic, and the row and the pin record it. Raised for a connection the
	// platform opens itself, it is never name-only.
	nameOnly := t.NameOnly

	dec := Decision{Action: "ask"}
	if ask != nil {
		dec = *ask
	}
	dec.Message = targetReasonForCall(scope, toolName, input, t, ask, nameOnly)
	audit := auditFor(ctx, dec, input, "pending")
	audit.MergedAsk = ask != nil
	audit.ByPerson, audit.HumanOnly = t.ByPerson, audit.HumanOnly || t.ByPerson
	target := db.InterceptTarget{
		Host: t.Host, Port: t.Port, Kind: t.Kind,
		ResolvedIPs: t.ResolvedIPs, Resolver: t.Resolver, ResolvedAt: t.ResolvedAt,
		Reason: t.Reason, Outcome: "requested", NameOnlyEffective: nameOnly, ExemptVoid: t.ExemptVoid,
		RedirectFrom: t.RedirectFrom,
	}
	if t.Pin != nil {
		target.PinID, target.PinVersion, target.PinnedIPs = t.Pin.ID, t.Pin.Version, t.Pin.PinnedIPs
	}
	audit.Targets = []db.InterceptTarget{target}

	_, agentName := taskInfoFromCtx(ctx)
	id, created, err := i.db.FindOrCreateTargetRequestContext(ctx, db.TargetRequest{
		Scope: ref, Host: t.Host, Port: t.Port, RuleID: dec.RuleID,
		AgentName: agentName, ToolName: toolName, ToolInput: input, Reason: dec.Message, Audit: audit,
	})
	if err != nil {
		return nil, err
	}
	w := &targetWaiter{target: t, id: id, created: created}
	if !created {
		return w, nil
	}
	if ask != nil {
		// Call-bound like a classic ask: the result of this call belongs to the row.
		i.bindResult(ctx, id, audit)
	}
	detail, _ := json.Marshal(map[string]any{
		"pending_id": id,
		"tool":       toolName,
		"input":      json.RawMessage(input),
	})
	activity := db.Activity{
		Kind:    "intercept_request",
		Summary: fmt.Sprintf("tool %s requests approval for target %s (#%d)", toolName, targetName(t), id),
		Detail:  string(detail),
	}
	if scope.ConversationID != 0 {
		_, _ = i.db.AppendConvActivityContext(ctx, scope.ConversationID, activity)
	} else if emit := taskEmitFromCtx(ctx); emit != nil {
		emit(activity)
	}
	return w, nil
}

// Ways a wait ends without a decision on the row.
const (
	waitElapsed     = "wait_elapsed"      // the scope's wait bound
	waitRuleTimeout = "wait_rule_timeout" // the timeout of a merged ask
	waitCancelled   = "wait_cancelled"    // the call's context
	waitGone        = "wait_gone"         // the row no longer exists (its conversation was deleted)
	// waitGateOff means the scope's target gate was switched off while waiting.
	waitGateOff = "wait_gate_off"
	// waitRuleBlocked means Turbo asked for the acceptance of the row while the
	// call waited, and an asset block rule refuses an address its name resolved
	// to: the row is closed as denied by the system.
	waitRuleBlocked = "wait_rule_blocked"
	// waitResolveFailed means Turbo asked for the acceptance of the row while
	// the call waited, and its name does not exist: the row is closed as
	// denied by the system.
	waitResolveFailed = "wait_resolve_failed"
)

// awaitTarget waits for the decision on one request row and returns its status
// (allowed | denied | timeout) or the way the wait ended. It never settles the
// row. The row is re-read before each wait: that covers a decision taken before
// the waiter registered, and one taken on another instance.
//
// turbo is the live Turbo flag of the scope, nil when it has none. The first
// time the wait sees it on, it asks once for the automatic acceptance of the
// row (turboAccept): that covers a mode switched on while the call waits, and a
// row this call attached to after it was opened. A row Turbo does not decide
// keeps waiting for a human.
func (i *Interceptor) awaitTarget(ctx context.Context, id int64, bound, ruleTimeout <-chan time.Time, enabled, turbo func() bool) string {
	ctx = normalizeContext(ctx)
	ch := i.pending.add(id)
	defer i.pending.remove(id, ch)
	poll := time.NewTicker(targetPollInterval)
	defer poll.Stop()
	turboTried := false
	for {
		row, err := i.db.GetInterceptPendingContext(ctx, id)
		if err != nil && ctx.Err() != nil {
			return waitCancelled
		}
		if err == nil && row == nil {
			return waitGone
		}
		if err == nil && row.Status != "pending" {
			// A human decision that won the race still counts.
			if row.DecidedBy != "system" {
				return row.Status
			}
			if enabled != nil && !enabled() {
				return waitGateOff
			}
			// The persisted reason wins when another instance closed the row
			// before this instance observed the gate flag change.
			detail, detailErr := i.db.GetInterceptDetailContext(ctx, id)
			if detailErr != nil && ctx.Err() != nil {
				return waitCancelled
			}
			if detailErr == nil && detail != nil && detail.Audit != nil && detail.Audit.DecisionReason == db.TargetGateDisabledReason {
				return waitGateOff
			}
			return row.Status
		}
		if enabled != nil && !enabled() {
			return waitGateOff
		}
		if turbo != nil && !turboTried && turbo() {
			turboTried = true
			switch err := i.turboAcceptContext(ctx, id); {
			case err == nil:
				continue // decided: the next read returns it
			case ctx.Err() != nil:
				return waitCancelled
			case errors.Is(err, ErrTargetAddressBlocked):
				return waitRuleBlocked
			case errors.Is(err, ErrAlreadyDecided) && errors.Is(err, db.ErrTargetPinEmpty):
				// The name does not exist and the row was closed. Any other
				// lookup failure leaves the row open for a human.
				return waitResolveFailed
			}
		}
		select {
		case <-ch:
		case <-poll.C:
		case <-bound:
			return waitElapsed
		case <-ruleTimeout:
			return waitRuleTimeout
		case <-ctx.Done():
			return waitCancelled
		}
	}
}

// AwaitTargetRequest waits up to the wait bound of scope for the decision on the open
// request id, for a call that was refused elsewhere and left it open. It returns
// "allowed" or "denied", or "" while nobody has decided.
func (i *Interceptor) AwaitTargetRequest(ctx context.Context, scope TargetScope, id int64) string {
	bound := time.NewTimer(scope.WaitBound)
	defer bound.Stop()
	switch st := i.awaitTarget(ctx, id, bound.C, nil, scope.Enabled, nil); st {
	case "allowed":
		return st
	case waitElapsed, waitCancelled:
		return ""
	}
	return "denied"
}

// turboAcceptContext is turboAccept honoring ctx cancellation and deadlines.
func (i *Interceptor) turboAcceptContext(ctx context.Context, pendingID int64) error {
	ctx = normalizeContext(ctx)
	covers, err := i.db.TurboCoversContext(ctx, pendingID)
	if err != nil {
		return err
	}
	if !covers {
		return db.ErrTurboNotApplied
	}
	targetKey, err := i.db.TargetRequestKeyContext(ctx, pendingID)
	if err != nil {
		return err
	}
	var resolved bool
	if targetKey != "" {
		addrs, err := i.resolveApprovedNameContext(ctx, pendingID)
		if err != nil {
			return err
		}
		_, resolved, err = i.db.ResolveTargetRequestTurboContext(ctx, pendingID, addrs)
	} else {
		resolved, err = i.db.ResolveInterceptTurboContext(ctx, pendingID)
	}
	if errors.Is(err, db.ErrTargetGateDisabled) {
		i.pending.resolve(pendingID, false)
		return fmt.Errorf("%w: %w", ErrAlreadyDecided, err)
	}
	if err != nil {
		return err
	}
	if !resolved {
		return ErrAlreadyDecided
	}
	i.pending.resolve(pendingID, true)
	return nil
}

// resolveApprovedNameContext is resolveApprovedName honoring ctx cancellation
// and deadlines for DNS resolution and database operations.
func (i *Interceptor) resolveApprovedNameContext(ctx context.Context, pendingID int64) (*db.TargetAddresses, error) {
	ctx = normalizeContext(ctx)
	detail, err := i.db.GetInterceptDetailContext(ctx, pendingID)
	if err != nil || detail == nil || detail.Audit == nil || len(detail.Audit.Targets) != 1 {
		return nil, err
	}
	t := detail.Audit.Targets[0]
	if t.Kind != TargetDomain || len(t.ResolvedIPs) != 0 {
		return nil, nil
	}
	if detail.Status != "pending" {
		return nil, ErrAlreadyDecided
	}
	res, err := i.resolve.lookup(ctx, t.Host, true)
	if err != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil && !errors.Is(err, errNoSuchHost) {
		return nil, fmt.Errorf("%w: %s did not resolve after the approval (%v)", db.ErrTargetPinEmpty, t.Host, err)
	}
	if err != nil {
		reason := fmt.Sprintf("%s did not resolve on approval (%v), so nothing was pinned",
			Target{Kind: t.Kind, Host: t.Host, Port: t.Port}, err)
		settled, err := i.settleTargetRequestContext(ctx, pendingID, "denied", reason)
		if err != nil {
			return nil, err
		}
		if !settled {
			return nil, ErrAlreadyDecided
		}
		return nil, fmt.Errorf("%w: %w: %s", ErrAlreadyDecided, db.ErrTargetPinEmpty, reason)
	}
	ref, err := detailScope(detail)
	if err != nil {
		return nil, err
	}
	rules, err := i.blockRules(ctx, ref)
	if err != nil {
		return nil, fmt.Errorf("the asset rules could not be read: %w", err)
	}
	ct := &checkedTarget{Target: Target{Kind: t.Kind, Host: t.Host, Port: t.Port}, ips: res.ips}
	if rule, hit := blockRule(rules, ct); hit {
		reason := fmt.Sprintf("%s resolved on approval to %s, and an asset rule blocks it, so nothing was pinned. %s",
			ct.Target, strings.Join(res.ips, ", "), rule.Reason())
		settled, err := i.settleTargetRequestContext(ctx, pendingID, "denied", reason)
		if err != nil {
			return nil, err
		}
		if !settled {
			return nil, ErrAlreadyDecided
		}
		return nil, fmt.Errorf("%w: %w: %s", ErrAlreadyDecided, ErrTargetAddressBlocked, reason)
	}
	return &db.TargetAddresses{IPs: res.ips, Resolver: i.resolve.name(), ResolvedAt: res.at}, nil
}

// settleMerged closes a merged row on behalf of its creating call, which is
// leaving, and wakes the calls attached to it. It reports whether the row was
// still open; a merged row closed this way never pins.
func (i *Interceptor) settleMerged(id int64, status, reason string) bool {
	resolved, _ := i.settleTargetRequest(id, status, reason)
	return resolved
}

// settleTargetRequest closes one target request on behalf of the system and
// wakes every local call waiting on it.
func (i *Interceptor) settleTargetRequest(id int64, status, reason string) (bool, error) {
	return i.settleTargetRequestContext(context.Background(), id, status, reason)
}

func (i *Interceptor) settleTargetRequestContext(ctx context.Context, id int64, status, reason string) (bool, error) {
	resolved, err := i.db.ResolveInterceptContext(ctx, id, status, "deny", reason, "system")
	if err != nil || !resolved {
		return false, err
	}
	i.pending.resolve(id, false)
	return true, nil
}

// CloseTargetRequests closes every open target request in scope and wakes the
// local calls waiting on the rows. Calls on other instances wake on their poll.
func (i *Interceptor) CloseTargetRequests(scope db.TargetScopeRef, reason string) error {
	return i.CloseTargetRequestsContext(context.Background(), scope, reason)
}

// CloseTargetRequestsContext is CloseTargetRequests honoring ctx cancellation
// and deadlines.
func (i *Interceptor) CloseTargetRequestsContext(ctx context.Context, scope db.TargetScopeRef, reason string) error {
	ids, err := i.db.CloseTargetRequestsContext(ctx, scope, reason)
	if err != nil {
		return err
	}
	for _, id := range ids {
		i.pending.resolve(id, false)
	}
	return nil
}

func (i *Interceptor) targetAllowed(id int64) bool {
	return i.targetAllowedContext(context.Background(), id)
}

func (i *Interceptor) targetAllowedContext(ctx context.Context, id int64) bool {
	row, err := i.db.GetInterceptPendingContext(ctx, id)
	return err == nil && row != nil && row.Status == "allowed"
}

// blockedAddressReason is the model-facing reason of a request Turbo could not
// accept because an asset block rule refuses an address of its name.
func blockedAddressReason(t TargetRequest) string {
	return targetName(t) + " resolved to an address an asset rule blocks; nothing was pinned"
}

// unresolvedNameReason is the model-facing reason of a request Turbo could not
// accept because its name did not resolve.
func unresolvedNameReason(t TargetRequest) string {
	return targetName(t) + " did not resolve on approval; nothing was pinned"
}

// targetsAllowed reports whether every request the call holds is allowed. A
// waiter without a row was decided in between and is left to the next check.
func (i *Interceptor) targetsAllowed(waiters []*targetWaiter) bool {
	return i.targetsAllowedContext(context.Background(), waiters)
}

func (i *Interceptor) targetsAllowedContext(ctx context.Context, waiters []*targetWaiter) bool {
	for _, w := range waiters {
		if w.id != 0 && !i.targetAllowedContext(ctx, w.id) {
			return false
		}
	}
	return true
}

func (i *Interceptor) wasMerged(id int64) bool {
	return i.wasMergedContext(context.Background(), id)
}

func (i *Interceptor) wasMergedContext(ctx context.Context, id int64) bool {
	detail, err := i.db.GetInterceptDetailContext(ctx, id)
	return err == nil && detail != nil && detail.Audit != nil && detail.Audit.MergedAsk
}

func targetName(t TargetRequest) string {
	if t.Port == 0 {
		return t.Host
	}
	return net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
}

// targetReason is the text a human reads before deciding: host, port, the
// addresses an approval pins, and what the approval is bound to.
// targetReason keeps the focused formatter used by older internal callers and
// tests. Requests use targetReasonForCall so their action and argument location
// are available to the operator.
func targetReason(scope TargetScope, t TargetRequest, ask *Decision, nameOnly bool) string {
	return targetReasonForCall(scope, "tool", nil, t, ask, nameOnly)
}

func targetReasonForCall(scope TargetScope, toolName string, input []byte, t TargetRequest, ask *Decision, nameOnly bool) string {
	if text, ok := hostAskText(scope, toolName, input, t); ok { // AutoAR: a host for one hunt
		return text
	}
	var b strings.Builder
	prompt := targetPromptFor(toolName, input, t)
	fmt.Fprintf(&b, "Title: %s\nAction: %s\nDestination: %s\nFlagged value: %s\nLocation: %s\n",
		prompt.title, prompt.action, prompt.destination, prompt.flagged, prompt.location)
	if ask != nil && ask.Message != "" {
		fmt.Fprintf(&b, "Reason: %s This call also names a target that needs approval.\n", ask.Message)
	} else {
		b.WriteString("Reason: The target gate requires approval because no current pin or exemption covers the flagged value.\n")
	}
	if t.RedirectFrom != "" {
		fmt.Fprintf(&b, "Redirect: A redirect from %s leads to this target; the redirect was not followed.\n", t.RedirectFrom)
	}
	fmt.Fprintf(&b, "Risk: %s\nPermission scope: ", prompt.risk)
	name, bound := targetName(t), scope.readName()
	if t.Port == 0 {
		name += " (port not declared: every port)"
	}
	ips := strings.Join(t.ResolvedIPs, ", ")
	switch {
	case t.Pin != nil:
		fmt.Fprintf(&b, "Target %s is pinned for %s (pin v%d: %s) and now resolves to %s (resolver: %s).",
			name, bound, t.Pin.Version, strings.Join(t.Pin.PinnedIPs, ", "), ips, t.Resolver)
		fmt.Fprintf(&b, " Approving pins these addresses for %s until revoked.", bound)
	case len(t.ResolvedIPs) == 0:
		fmt.Fprintf(&b, "Target %s is not approved for %s. The platform has not resolved it: a name nothing approved is not looked up.", name, bound)
		fmt.Fprintf(&b, " Approving resolves the name once and pins the addresses it answers then for %s until revoked.", bound)
	default:
		fmt.Fprintf(&b, "Target %s is not approved for %s. It resolves to %s (resolver: %s).", name, bound, ips, t.Resolver)
		fmt.Fprintf(&b, " Approving pins these addresses for %s until revoked.", bound)
	}
	if nameOnly {
		b.WriteString(" This call's traffic goes through a proxy, which chooses the address it connects to." +
			" The addresses listed are what the platform resolved. For traffic through a proxy this approval is name-only:" +
			" the platform does not bind that connection to these addresses." +
			" A connection the platform opens itself, without a proxy, still goes only to the addresses listed.")
	}
	if t.Port == 0 {
		b.WriteString(" No port was associated with the flagged value, so the pin covers every port; this permission scope is not evidence that the command will connect on every port.")
	}
	b.WriteString("\nRemaining restrictions: Approval satisfies the target gate only; sandbox network policy, asset block rules, and other controls still apply.\n")
	b.WriteString("Technical details: The resolution and pinning details above describe enforcement; inspect the full tool arguments before deciding.")
	return b.String()
}
