// Package guard implements the safety boundary layer (docs §11): an audit log,
// user-configured intercept-rule evaluation, and Observer/G5 failure attribution.
// Every tool call passes through the PreToolUse hook before executing.
// (The RoE authorization-scope mechanism was removed; a replacement may be added
// later.) Destructive/exfil gating is no longer hard-coded here — it lives in the
// DB intercept rules (seeded as ordinary [built-in] rules, so users can disable or
// delete them), evaluated via applyIntercept.
package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/hook"
)

// AuditEntry records one gated tool call.
type AuditEntry struct {
	TS      int64  `json:"ts"`
	Tool    string `json:"tool"`
	Action  string `json:"action"` // allow|block
	Reason  string `json:"reason,omitempty"`
	Command string `json:"command,omitempty"`
}

// Guard enforces the side-effect policy via agent-core hooks.
type Guard struct {
	mu          sync.Mutex
	audit       []AuditEntry
	attrib      map[string]int // failure attribution counts (Observer / G5)
	reg         *hook.Registry
	interceptor *intercept.Interceptor // optional; nil disables user-configured rules
	targetOnly  bool                   // planner / main agent: built-in deny rules and target gate only, no user rules, no judge, no audit ring
	gate        targetGate             // the target gate; nil without an interceptor
}

// New creates a Guard without user-configured intercept rules (used for pentest
// tasks where the Interceptor is not yet available).
func New() *Guard { return newGuard(nil) }

// NewWithInterceptor creates a Guard with user-configured intercept rules.
func NewWithInterceptor(ic *intercept.Interceptor) *Guard { return newGuard(ic) }

// NewTargetOnly creates the Guard for the planner and the main agent. Their tool
// calls pass through the built-in deny rules and the target gate only: the user
// intercept rules and the fallback judge are not extended to them, and their
// calls that pass are not written to the audit ring (which keeps the worker
// history of the task's main Guard).
func NewTargetOnly(ic *intercept.Interceptor) *Guard {
	g := &Guard{attrib: map[string]int{}, interceptor: ic, targetOnly: true}
	g.setGate(ic)
	g.reg = hook.NewRegistry().On(hook.PreToolUse, g.preToolUse)
	return g
}

func newGuard(ic *intercept.Interceptor) *Guard {
	g := &Guard{attrib: map[string]int{}, interceptor: ic}
	g.setGate(ic)
	g.reg = hook.NewRegistry().
		On(hook.PreToolUse, g.preToolUse).
		On(hook.PostToolUse, g.postToolUse)
	return g
}

// setGate wires the interceptor in as the target gate. A nil interceptor leaves
// the gate unset rather than set to an interface that holds a nil pointer.
func (g *Guard) setGate(ic *intercept.Interceptor) {
	if ic != nil {
		g.gate = ic
	}
}

// Hooks returns the hook registry to attach to an agent session.
func (g *Guard) Hooks() *hook.Registry { return g.reg }

// Advisor is asked about a tool call once every check of the guard has let it
// through, and may hold it back: message is then what the agent reads in place
// of the tool result. It cannot let through a call the guard blocked. It is
// not asked about a call that a rule, the judge or a person decided, so an
// approval is never spent on a call that does not run.
type Advisor func(ctx context.Context, toolName string, input []byte) (message string, hold bool)

type advisorKey struct{}

// WithAdvisor returns a context whose tool calls are put to a after the
// guard's checks. A nil advisor leaves ctx as it is.
func WithAdvisor(ctx context.Context, a Advisor) context.Context {
	if a == nil {
		return ctx
	}
	return context.WithValue(ctx, advisorKey{}, a)
}

func (g *Guard) preToolUse(ctx context.Context, ev hook.Event) hook.Result {
	intercept.TouchStatefulHeartbeat(ctx)
	cmd := toolAuditCommand(ev)
	if hasAmbiguousToolInput(ev.ToolName, ev.Input) {
		return g.block(ev.ToolName, systemBlockMessage("tool input contains duplicate or case-colliding JSON keys"), cmd)
	}
	var decided bool
	res := g.applyIntercept(ctx, ev, cmd, &decided)
	began := res.Decision != "block"
	if began {
		intercept.BeginStatefulCall(ctx, ev.ToolName, ev.Input) // AutoAR: until postToolUse
		var err error
		if ev.ToolName == "RawHTTP" || ev.ToolName == "RaceHTTP" {
			// Wire tools acquire leases in their handler after batch and
			// egress validation; the hook still enforces baselines and fails
			// closed on invalid input so a rejected call takes no lease.
			err = intercept.CheckStatefulBaseline(ctx, ev.ToolName, ev.Input, "", "")
		} else {
			err = intercept.CheckStatefulTool(ctx, ev.ToolName, ev.Input, "", "")
		}
		if err != nil {
			res = g.block(ev.ToolName, systemBlockMessage(err.Error()), cmd)
		}
	}
	if res.Decision != "block" && !decided {
		// Last: the advisor only ever sees a call that would run.
		if advise, ok := ctx.Value(advisorKey{}).(Advisor); ok {
			if msg, hold := advise(ctx, ev.ToolName, ev.Input); hold {
				res = g.block(ev.ToolName, msg, cmd)
			}
		}
	}
	if began && res.Decision == "block" {
		intercept.EndStatefulCall(ctx, ev.ToolName, ev.Input) // it does not run
	}
	if g.targetOnly {
		// Not recorded on a pass: the audit ring is for the gated worker and chat
		// calls. A block still writes through block().
		return res
	}
	// Record the final decision only. An allow written before applyIntercept
	// stayed in the ring when the call was later blocked, so Audit() showed a
	// call as allowed that never ran.
	if res.Decision != "block" {
		g.record(ev.ToolName, "allow", "", cmd)
	}
	return res
}

// toolAuditCommand is the shell-command surface for the audit log: Bash,
// shell_open and Monitor's command, py_exec's code, shell_send's text, hex and
// paste, one per line in the order they are typed. Other tools record an empty
// command.
func toolAuditCommand(ev hook.Event) string {
	switch ev.ToolName {
	case "Bash", "shell_open", "Monitor":
		var in struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		return in.Command
	case "py_exec":
		var in struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		return in.Code
	case "shell_send":
		var in struct {
			Text  string   `json:"text"`
			Paste string   `json:"paste"`
			Hex   []string `json:"hex"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		var typed []string
		for _, s := range []string{in.Text, intercept.DecodeShellHex(in.Hex), in.Paste} {
			if s != "" {
				typed = append(typed, s)
			}
		}
		return strings.Join(typed, "\n")
	}
	return ""
}

// targetGate is the approval gate for asset targets, as the guard uses it.
// *intercept.Interceptor implements it.
type targetGate interface {
	CheckTargets(ctx context.Context, scope intercept.TargetScope, toolName string, input []byte) ([]intercept.TargetRequest, intercept.TargetResult)
	RequestTargets(ctx context.Context, scope intercept.TargetScope, toolName string, input []byte, targets []intercept.TargetRequest, ask *intercept.Decision) intercept.TargetResult
}

// targetPasses bounds the request-and-recheck loop of one call: a request that
// was decided in between, or addresses that changed again after an approval,
// send the call back to the pin lookup at most this many times.
const targetPasses = 3

// gateScope returns the target-gate scope of the session, and whether its gate
// is on. With the gate off (the default) no call reaches the gate.
func (g *Guard) gateScope(ctx context.Context) (intercept.TargetScope, bool) {
	scope, ok := intercept.TargetScopeFromContext(ctx)
	return scope, ok && g.gate != nil && scope.Enabled != nil && scope.Enabled()
}

// applyIntercept evaluates user-configured intercept rules against the tool call,
// then the target gate. Both rules and the fallback judge receive the complete
// tool input.
//
// The rules and the judge apply to the enabled tools of a full guard. A
// target-only guard applies the built-in deny rules alone, whether its gate is
// on or off. The target gate applies to every tool call of a session whose gate
// is on: a deny blocks first, before any target request exists; an allow by a
// rule or by the judge does not satisfy the gate; an ask and an unpinned target
// share one approval request.
//
// An ExecuteExtraTool call is decided on the tool it dispatches as well: the
// hook never sees that tool's name, so the rules are evaluated on the inner
// name and input, and the stricter of the wrapper and inner decisions applies.
//
// decided is set when the call that passes was decided by a rule, the judge or
// a person (an allow, an answered ask, an approved target request).
// hasAmbiguousToolInput reports whether the tool call's top-level JSON object
// (or the unwrapped params object of ExecuteExtraTool) defines duplicate keys
// or two keys that collide under case-insensitive matching (strings.EqualFold).
// Rejecting ambiguous top-level keys ensures the guard, intercept rules, risk
// scorer, approval UI, and Go struct-decoding tool handlers all read the same
// fields.
func hasAmbiguousToolInput(toolName string, input []byte) bool {
	if hasAmbiguousTopLevelJSONKeys(input) {
		return true
	}
	if _, innerInput, wrapped := intercept.UnwrapExtraTool(toolName, input); wrapped {
		return hasAmbiguousTopLevelJSONKeys(innerInput)
	}
	return false
}

func hasAmbiguousTopLevelJSONKeys(raw []byte) bool {
	if len(raw) == 0 {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return false
	}
	seen := make(map[string]struct{}, 8)
	for dec.More() {
		kTok, err := dec.Token()
		if err != nil {
			return false
		}
		key, ok := kTok.(string)
		if !ok {
			return false
		}
		folded := foldKey(key)
		if _, dup := seen[folded]; dup {
			return true
		}
		seen[folded] = struct{}{}
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return false
		}
	}
	return false
}

// foldKey returns the canonical case-folded form of s. Each rune maps to the
// smallest member of its unicode.SimpleFold orbit, so keys are equal under
// strings.EqualFold exactly when their folded forms are equal.
func foldKey(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		m := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < m {
				m = f
			}
		}
		b.WriteRune(m)
	}
	return b.String()
}

func (g *Guard) applyIntercept(ctx context.Context, ev hook.Event, cmd string, decided *bool) hook.Result {
	// The hook sees ExecuteExtraTool for every deferred custom tool and every MCP
	// tool; the inner name is what actually runs. Unwrap up front so both the
	// target-only built-in deny floor and the full rule / persistence paths
	// inspect the real inner call as well as the wrapper.
	innerTool, innerInput, wrapped := intercept.UnwrapExtraTool(ev.ToolName, ev.Input)
	if g.targetOnly && g.interceptor != nil {
		// The planner and the main agent run Bash and deferred tools too (#124,
		// F11): the built-in deny rules apply to them, before the target gate.
		// User rules and the judge stay with the full guard.
		if dec, matchedTool, matchedInput, ok := g.interceptor.MatchBuiltinCall(ev.ToolName, ev.Input); ok {
			ctx = intercept.WithCall(ctx, ev.ToolName, ev.Input)
			g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, matchedTool, matchedInput, "denied")
			return g.block(ev.ToolName, systemBlockMessage(dec.Message), cmd)
		}
	}
	scope, gated := g.gateScope(ctx)
	rules := !g.targetOnly && g.interceptor != nil && g.interceptor.IsToolEnabled(ev.ToolName)
	innerRules := !g.targetOnly && g.interceptor != nil && wrapped &&
		(g.interceptor.IsToolEnabled(ev.ToolName) || g.interceptor.IsToolEnabled(innerTool))
	// Persistence tools and finding-status changes always meet their built-in
	// human approval, in the target-only guard too and independently of the
	// saved enabled-tools list.
	persist := g.interceptor != nil && intercept.IsPersistenceTool(ev.ToolName)
	innerPersist := g.interceptor != nil && wrapped && intercept.IsPersistenceTool(innerTool)
	findingStatus := g.interceptor != nil && intercept.IsFindingStatusTool(ev.ToolName)
	innerFindingStatus := g.interceptor != nil && wrapped && intercept.IsFindingStatusTool(innerTool)
	// AutoAR: so do calls to a connector its owner calls sensitive.
	connector := g.interceptor != nil && intercept.IsMCPTool(innerTool)
	if !rules && !innerRules && !gated && !persist && !innerPersist && !findingStatus && !innerFindingStatus && !connector {
		return hook.Result{}
	}
	ctx = intercept.WithCall(ctx, ev.ToolName, ev.Input)
	// The inner call is considered first; the wrapper's own rules follow. The
	// stricter decision of the two wins, so a wrapper rule can never relax the
	// decision on the tool it runs.
	var d ruleDecision
	if innerPersist {
		dec, ok := g.interceptor.MatchPersistence(innerTool, innerInput)
		d.consider(dec, innerTool, innerInput, ok)
	}
	if innerFindingStatus {
		dec, ok := g.interceptor.MatchFindingStatusApproval(innerTool, innerInput)
		d.consider(dec, innerTool, innerInput, ok)
	}
	if connector {
		dec, ok := g.interceptor.MatchConnector(innerTool, innerInput)
		d.consider(dec, innerTool, innerInput, ok)
	}
	if innerRules {
		dec, ok := g.interceptor.Match(innerTool, innerInput)
		d.consider(dec, innerTool, innerInput, ok)
	}
	if persist {
		dec, ok := g.interceptor.MatchPersistence(ev.ToolName, ev.Input)
		d.consider(dec, ev.ToolName, ev.Input, ok)
	}
	if findingStatus {
		dec, ok := g.interceptor.MatchFindingStatusApproval(ev.ToolName, ev.Input)
		d.consider(dec, ev.ToolName, ev.Input, ok)
	}
	if rules {
		dec, ok := g.interceptor.Match(ev.ToolName, ev.Input)
		d.consider(dec, ev.ToolName, ev.Input, ok)
	}
	judged := shouldJudgeFallback(rules, innerRules, innerTool, g.interceptor.IsToolEnabled)
	if judged && !d.ok && !intercept.ToolOwnsFallbackJudge(ev.ToolName) {
		// No rule matched. Ask the LLM fallback judge (if enabled); when it is off
		// or unwired, keep current behavior and allow. Tools that own their
		// permission review (path_access) skip this generic judge: their
		// implementation decides after validating the request.
		dec, _ := g.interceptor.Judge(ctx, ev.ToolName, ev.Input)
		d.consider(dec, ev.ToolName, ev.Input, true)
	}
	dec := d.dec
	if dec.Action == "deny" {
		// Note: a deny hit does not block for approval; it directly logs a denied entry (visible on the history / task interception pages).
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, d.tool, d.input, "denied")
		return g.block(ev.ToolName, systemBlockMessage(dec.Message), cmd)
	}
	var unpinned []intercept.TargetRequest
	if gated {
		var res intercept.TargetResult
		if unpinned, res = g.gate.CheckTargets(ctx, scope, ev.ToolName, ev.Input); res.Code != "" {
			return g.block(ev.ToolName, TargetBlockMessage(res), cmd)
		}
	}
	*decided = dec.Action != "" || len(unpinned) > 0
	var ask *intercept.Decision
	switch dec.Action {
	case "allow":
		// Record explicit rule and model approvals so review details remain auditable.
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, d.tool, d.input, "allowed")
	case "ask":
		// If the worker context is already cancelled (task stopped / killed), block
		// immediately without creating a pending record — avoids orphaned DB entries
		// and makes execOne complete fast, reducing the race against drainSynthetic.
		if ctx.Err() != nil {
			return g.block(ev.ToolName, systemBlockMessage("work cancelled; platform safety controls blocked execution"), cmd)
		}
		ask = &dec
	}
	if len(unpinned) > 0 {
		res, merged := g.requestTargets(ctx, scope, ev, unpinned, ask)
		if res.Code != "" {
			return g.block(ev.ToolName, TargetBlockMessage(res), cmd)
		}
		if merged {
			// The approval of the target request answered the ask as well.
			ask = nil
		}
	}
	if ask != nil {
		convID := intercept.ConvIDFromContext(ctx)
		if !g.interceptor.HandleAsk(ctx, convID, dec, d.tool, d.input) {
			return g.block(ev.ToolName, systemBlockMessage("manual approval not granted (user rejected or approval timed out)"), cmd)
		}
	}
	return hook.Result{}
}

// shouldJudgeFallback reports whether an unmatched call in applyIntercept runs
// the LLM fallback judge. No-target deferrable built-ins follow their own
// enabled-tools setting (preserving direct-call parity); target-bearing
// deferrable built-ins keep the wrapper's fallback judge and also run when the
// inner tool itself is enabled under the rules.
func shouldJudgeFallback(rules, innerRules bool, innerTool string, isEnabled func(string) bool) bool {
	if innerRules && intercept.DeferrableNoTargetBuiltin(innerTool) {
		return isEnabled(innerTool)
	}
	if innerRules && intercept.DeferrableBuiltin(innerTool) {
		return rules || isEnabled(innerTool)
	}
	return rules
}

// actionRank orders a rule action by how restrictive it is.
func actionRank(action string) int {
	switch action {
	case "deny":
		return 3
	case "ask":
		return 2
	case "allow":
		return 1
	}
	return 0
}

// ruleDecision is the winning rule decision of one call, with the tool and the
// input it was decided on: the wrapper (ExecuteExtraTool) or the tool it runs.
type ruleDecision struct {
	dec   intercept.Decision
	tool  string
	input []byte
	ok    bool
}

// consider keeps the stricter decision; on a tie the first one stands. An ask
// only an operator decides (HumanOnly) stays one whichever ask stands, so a
// plain ask on the same call never hands it to Turbo.
func (d *ruleDecision) consider(dec intercept.Decision, tool string, input []byte, ok bool) {
	if !ok {
		return
	}
	humanOnly := dec.Action == "ask" && dec.HumanOnly || d.ok && d.dec.Action == "ask" && d.dec.HumanOnly
	if !d.ok || actionRank(dec.Action) > actionRank(d.dec.Action) {
		d.dec, d.tool, d.input, d.ok = dec, tool, input, true
	}
	if d.dec.Action == "ask" && humanOnly {
		d.dec.HumanOnly = true
	}
}

// requestTargets asks for the approval of the targets no pin covers, waits for
// the decisions, and checks the call again: it runs only if every target is
// covered then. A code in the result blocks the call. merged reports that the
// ask was carried by a request this call created, so it needs no prompt of its
// own.
func (g *Guard) requestTargets(ctx context.Context, scope intercept.TargetScope, ev hook.Event, unpinned []intercept.TargetRequest, ask *intercept.Decision) (res intercept.TargetResult, merged bool) {
	for range targetPasses {
		if res = g.gate.RequestTargets(ctx, scope, ev.ToolName, ev.Input, unpinned, ask); res.Code != "" {
			return res, merged
		}
		if res.AskMerged {
			merged, ask = true, nil
		}
		if unpinned, res = g.gate.CheckTargets(ctx, scope, ev.ToolName, ev.Input); res.Code != "" || len(unpinned) == 0 {
			return res, merged
		}
	}
	t := unpinned[0]
	return intercept.TargetResult{Code: intercept.TargetApprovalPending, Host: t.Host, Port: t.Port,
		Reason: fmt.Sprintf("the target is still not covered by a pin after %d approval rounds; its addresses changed again", targetPasses)}, merged
}

// targetGuidance tells the model what a target block means for its next step.
var targetGuidance = map[string]string{
	intercept.TargetApprovalPending: "The call was not executed. An approval by the operator is needed and may still arrive: retry the same call later. " +
		"Do not rewrite the command, switch tools or substitute an IP address.",
	intercept.TargetDenied: "The call was not executed. The operator did not approve this target: do not retry it and do not reach it another way. " +
		"If the target is still needed, correct its shape first - a full host name with its domain (host.example.com), " +
		"not a bare name or an address taken from a redirect - and request approval again.",
	intercept.TargetClosed: "The call was not executed and no approval was requested. Go on without this page: use a host in scope or what you already know, " +
		"and do not fetch it with another tool or by its address. Only when the host belongs to the target, or the check cannot go on without it, " +
		"ask for it once with network_access, if you have that tool, and do other work meanwhile.",
	intercept.TargetResolveFailed: "The call was not executed and no approval was requested. " +
		"This is a resolver failure on the platform side, not a block by the target. " +
		"Do not rewrite the command, switch tools or substitute an IP address. Retry the same call later, or report the failure.",
	intercept.TargetRuleBlocked: "The call was not executed and no approval was requested. " +
		"The operator's rules exclude this target: do not reach it another way.",
	intercept.TargetTooMany: "The call was not executed and no approval was requested. Name fewer new targets per call.",
	intercept.TargetGateUnavailable: "The call was not executed. This is a failure on the platform side, not a block by the target. " +
		"Retry the same call later, or report the failure.",
}

// deniedTargetSuggestion is the structured hint appended to a TARGET_DENIED
// block message so the worker corrects the call on the first retry instead of
// repeating the same denied one (issue #1688).
const deniedTargetSuggestion = ` SUGGESTION: {"do_not":"repeat_this_call","fix":"if the target lacks its full host name with domain, use that shape and request approval again; if it already has that shape, stop and consult the operator"}`

// TargetBlockMessage is systemBlockMessage for the target gate: the block code,
// the reason and the target, then what to do about it. A target block is not
// always final (an approval can still arrive, a lookup can succeed later), so
// it does not end with "This operation is forbidden."
func TargetBlockMessage(res intercept.TargetResult) string {
	reason := capBlockReason(res.Reason)
	if res.Host != "" && !strings.Contains(reason, res.Host) {
		target := res.Host
		if res.Port != 0 {
			target = net.JoinHostPort(res.Host, strconv.Itoa(res.Port))
		}
		reason = "target " + target + ": " + reason
	}
	msg := "[ARTEX platform control, not target defense] " + res.Code + ": " + reason + ". " + targetGuidance[res.Code]
	if res.Code == intercept.TargetDenied && !strings.Contains(res.Reason, "timed out") && !strings.Contains(res.Reason, "wait bound") {
		// A structured hint so the worker corrects the call on the first retry
		// instead of repeating the same denied one (issue #1688). Timeout and
		// gate-off denials are not operator decisions and carry no suggestion.
		msg += deniedTargetSuggestion
	}
	return msg
}

// systemBlockMessage frames an intercept block as an ARTEX platform-governance
// decision so the agent does not mistake it for a target-side defense.
//
// The bare reasons ("this tool is forbidden" / "user rejected") read exactly like a WAF/403 on
// the target, so a pentest agent's instinct is to bypass them — rewrite the
// command, swap the payload, re-encode, retry. That is both futile (the platform
// blocks the class of action, not one string) and wrong (it's a policy decision,
// not an obstacle to defeat). This prefix states plainly that the block comes
// from the platform, is not the target's protection, and that the operation is
// forbidden — so the agent pivots to another approach instead of evading it.
// Audit/history rows keep the raw reason (see Interceptor.Log); only the
// model-facing tool_result carries this framing.
func systemBlockMessage(reason string) string {
	return "[ARTEX platform control, not target defense] This call was intercepted by the platform. " +
		"Reason: " + capBlockReason(reason) + ". This operation is forbidden."
}

// BlockMessage is systemBlockMessage for a caller outside the hook (the custom
// tool test endpoint): a rule block reads the same there as it does to a model.
func BlockMessage(reason string) string { return systemBlockMessage(reason) }

// maxBlockReasonRunes bounds the reason a block message carries back to the
// model. Rule messages are operator text and judge or target reasons can embed
// command input, so a reason has no natural bound; 4000 runes keeps every
// realistic reason whole while one oversized reason cannot flood the context.
// Only the model-facing text is capped: Interceptor.Log stores the raw reason.
const maxBlockReasonRunes = 4000

// capBlockReason returns s unchanged when it has at most maxBlockReasonRunes
// runes, and otherwise its first maxBlockReasonRunes runes and a marker.
func capBlockReason(s string) string {
	n := 0
	for i := range s {
		if n == maxBlockReasonRunes {
			return s[:i] + " …(truncated)"
		}
		n++
	}
	return s
}

var reBlocked = regexp.MustCompile(`(?i)\b(403|forbidden|waf|blocked|rate.?limit|429|captcha|denied)\b`)

// postToolUse is the Observer failure-attribution hook (G5): it classifies tool
// results into blocked / error / ok so the planner can change strategy instead
// of giving up at a WAF.
func (g *Guard) postToolUse(ctx context.Context, ev hook.Event) hook.Result {
	intercept.TouchStatefulHeartbeat(ctx)
	if !ev.IsError {
		intercept.RecordStatefulReadOnly(ctx, ev.ToolName, ev.Input, "", "")
	}
	intercept.EndStatefulCall(ctx, ev.ToolName, ev.Input) // AutoAR
	if ev.ToolName != "Bash" && ev.ToolName != "py_exec" {
		return hook.Result{}
	}
	class := "ok"
	switch {
	case reBlocked.Match(ev.Result):
		class = "blocked"
	case ev.IsError:
		class = "error"
	}
	g.mu.Lock()
	g.attrib[class]++
	g.mu.Unlock()
	return hook.Result{}
}

// Attributions returns failure-attribution counts (Observer / G5).
func (g *Guard) Attributions() map[string]int {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make(map[string]int, len(g.attrib))
	maps.Copy(out, g.attrib)
	return out
}

func (g *Guard) block(tool, reason, cmd string) hook.Result {
	g.record(tool, "block", reason, cmd)
	return hook.Result{Decision: "block", Message: reason}
}

func (g *Guard) record(tool, action, reason, cmd string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.audit = append(g.audit, AuditEntry{TS: time.Now().Unix(), Tool: tool, Action: action, Reason: reason, Command: cmd})
	if len(g.audit) > 2000 {
		g.audit = g.audit[len(g.audit)-2000:]
	}
}

// Audit returns a snapshot of recent gated calls (most recent last).
func (g *Guard) Audit() []AuditEntry {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]AuditEntry, len(g.audit))
	copy(out, g.audit)
	return out
}
