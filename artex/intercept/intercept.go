// Package intercept implements the user-configurable tool-call interception layer.
// Rules are loaded from the database, cached in memory, and evaluated in priority
// order (highest first) on every PreToolUse event. Three actions are supported:
//
//   - allow: immediately permits the call, skipping lower-priority rules.
//   - deny:  blocks the call and returns a message to the model.
//   - ask:   blocks the call, creates an intercept_pending record, writes an
//     activity to the active conversation, then waits for the user to approve or
//     deny via the /api/intercept/pending/{id}/decide endpoint.
//
// The timeout behaviour is configurable at runtime via SetTimeoutConfig.
package intercept

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"golang.org/x/text/unicode/norm"
	shsyntax "mvdan.cc/sh/v3/syntax"
)

// ctxKey is the unexported context key type to avoid collisions.
type ctxKey int

// ConvIDKey stores the active conversation ID in a context.Context so the
// interceptor can associate "ask" pending records with the right conversation.
const ConvIDKey ctxKey = 0

// WithConvID returns a child context carrying convID.
func WithConvID(ctx context.Context, convID int64) context.Context {
	return context.WithValue(ctx, ConvIDKey, convID)
}

// ConvIDFromContext extracts the conversation ID (0 if absent).
func ConvIDFromContext(ctx context.Context) int64 {
	v, _ := ctx.Value(ConvIDKey).(int64)
	return v
}

// taskCtxKey is a separate unexported key type for task context values.
type taskCtxKey int

const (
	taskInfoCtxKey taskCtxKey = 1
	taskEmitCtxKey taskCtxKey = 2
)

type taskCtxInfo struct{ taskID, agentName string }

// WithTaskContext injects task metadata and an emit function into ctx so that
// HandleAsk can tag pending records and write intercept_request activities to
// the task's exploration stream (making them appear inline in session transcripts).
func WithTaskContext(ctx context.Context, taskID, agentName string, emit func(db.Activity)) context.Context {
	ctx = context.WithValue(ctx, taskInfoCtxKey, taskCtxInfo{taskID, agentName})
	// Rebinding a task without an emitter must not inherit the previous task's sink.
	return context.WithValue(ctx, taskEmitCtxKey, emit)
}

// TaskActivityEmitter returns the runtime's sink only when both independently
// attached task scopes name the same task and neither is a conversation.
func TaskActivityEmitter(ctx context.Context) func(db.Activity) {
	id, _ := taskInfoFromCtx(ctx)
	scope, ok := TargetScopeFromContext(ctx)
	n, err := strconv.ParseInt(id, 10, 64)
	if !ok || err != nil || n <= 0 || strconv.FormatInt(n, 10) != id || id != scope.TaskID ||
		scope.ConversationID != 0 || ConvIDFromContext(ctx) != 0 {
		return nil
	}
	return taskEmitFromCtx(ctx)
}

func taskInfoFromCtx(ctx context.Context) (taskID, agentName string) {
	if v, ok := ctx.Value(taskInfoCtxKey).(taskCtxInfo); ok {
		return v.taskID, v.agentName
	}
	return "", ""
}

func taskEmitFromCtx(ctx context.Context) func(db.Activity) {
	f, _ := ctx.Value(taskEmitCtxKey).(func(db.Activity))
	return f
}

// targetScopeCtxKey is a separate unexported key type for the target-gate scope.
type targetScopeCtxKey struct{}

// DefaultTargetWaitBound is how long a gated tool call may wait for a human
// decision on an unpinned target before it fails with the request left open.
const DefaultTargetWaitBound = 300 * time.Second

// TargetScope is what an approval for an asset target is bound to: one task
// (TaskID) or one conversation (ConversationID), never both. Enabled reports the
// scope's opt-in flag and is read on every gated call; nil means the gate is off.
// WaitBound caps the wait for a human decision; 0 means never wait.
// Interceptor is the one that owns the gate of this session, so that code
// holding only a context (an HTTP redirect callback) can reach it.
// Turbo reports the Turbo mode of the task or conversation and is read live,
// like Enabled; nil means off. It is separate from Enabled: with Turbo on the
// gate still checks every call, and only the wait for an operator is replaced
// by an automatic acceptance (see turboAccept).
type TargetScope struct {
	TaskID         string
	ConversationID int64
	Enabled        func() bool
	Turbo          func() bool
	WaitBound      time.Duration
	Interceptor    *Interceptor

	AssessmentIdentity config.AssessmentIdentity // operator-configured identity of this task only
}

// WithTargetScope returns a child context carrying the target-gate scope of the
// session that runs on it.
func WithTargetScope(ctx context.Context, s TargetScope) context.Context {
	return context.WithValue(ctx, targetScopeCtxKey{}, s)
}

// TargetScopeFromContext extracts the target-gate scope (ok is false if absent).
func TargetScopeFromContext(ctx context.Context) (s TargetScope, ok bool) {
	s, ok = ctx.Value(targetScopeCtxKey{}).(TargetScope)
	return s, ok
}

// compiledRule is an InterceptRule with the regex pre-compiled (nil for string rules)
// and the argv tokens pre-parsed (nil for non-argv rules). bad marks a deny or
// ask rule whose pattern does not compile: it matches every call, as a deny.
type compiledRule struct {
	db.InterceptRule
	re           *regexp.Regexp
	reNeedles    []string // sound necessary lowercase-ASCII disjunction: if non-empty, a match must contain at least one needle
	argv         []string
	bad          bool
	allowOK      bool
	configDigest string
}

// extractRegexNeedles derives a sound necessary condition from a Perl regex:
// if it returns a non-empty slice of lowercase ASCII strings, then any string
// matched by the regex is guaranteed to contain at least one of those needles
// when ASCII-lowercased. Returning nil means "unconstrained" (always run re).
//
// Soundness proof by structural induction on syntax.Regexp:
//   - OpLiteral (pure ASCII, no non-ASCII fold targets like 'k'/'s' under FoldCase):
//     every match must contain strings.ToLower(lit) (for FoldCase, only literals
//     whose runes cannot fold from non-ASCII are used, or we check ASCII-only
//     needles after full strings.ToLower). Since Go's strings.ToLower maps
//     Kelvin 'K'→'k' and long-s 'ſ'→'ſ' (wait: 'ſ' does NOT map to 's' under
//     strings.ToLower!), under FoldCase we skip literals containing 's' or 'k'
//     only if non-ASCII exists; even simpler, matchState only applies the
//     prefilter when the subject is pure ASCII (<0x80), where Unicode folding
//     cannot match any non-ASCII rune!
//   - OpCapture / OpPlus / OpRepeat(Min>=1): necessary condition of child holds.
//   - OpConcat: every child must match, so the most selective child's necessary
//     condition (fewest needles, breaking ties by longest min-needle) holds.
//   - OpAlternate: one branch must match, so the union of all branches' needle
//     sets holds (if every branch is constrained and total <= maxNeedles).
//   - All other ops return nil (unconstrained).
func extractRegexNeedles(pattern string) []string {
	ast, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil
	}
	return regexASTNeedles(ast.Simplify())
}

const maxPrefilterNeedles = 12

func regexASTNeedles(re *syntax.Regexp) []string {
	if re == nil {
		return nil
	}
	switch re.Op {
	case syntax.OpLiteral:
		if len(re.Rune) == 0 {
			return nil
		}
		buf := make([]byte, 0, len(re.Rune))
		for _, r := range re.Rune {
			if r >= 0x80 {
				return nil
			}
			c := byte(r)
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			buf = append(buf, c)
		}
		return []string{string(buf)}
	case syntax.OpCapture, syntax.OpPlus:
		if len(re.Sub) == 1 {
			return regexASTNeedles(re.Sub[0])
		}
	case syntax.OpRepeat:
		if re.Min >= 1 && len(re.Sub) == 1 {
			return regexASTNeedles(re.Sub[0])
		}
	case syntax.OpConcat:
		var best []string
		bestScore := -1
		for _, sub := range re.Sub {
			ns := regexASTNeedles(sub)
			if len(ns) == 0 {
				continue
			}
			minLen := len(ns[0])
			for _, n := range ns[1:] {
				if len(n) < minLen {
					minLen = len(n)
				}
			}
			// Prefer single-needle filters first, then longer minimum needle length.
			score := minLen*100 - len(ns)*20
			if best == nil || score > bestScore {
				best = ns
				bestScore = score
			}
		}
		return best
	case syntax.OpAlternate:
		if len(re.Sub) == 0 {
			return nil
		}
		var union []string
		for _, sub := range re.Sub {
			ns := regexASTNeedles(sub)
			if len(ns) == 0 {
				return nil
			}
			for _, n := range ns {
				if !slices.Contains(union, n) {
					union = append(union, n)
					if len(union) > maxPrefilterNeedles {
						return nil
					}
				}
			}
		}
		return union
	}
	return nil
}

func asciiLower(s string) (lower string, isASCII bool) {
	hasUpper := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x80 {
			return "", false
		}
		if c >= 'A' && c <= 'Z' {
			hasUpper = true
		}
	}
	if !hasUpper {
		return s, true
	}
	b := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b[i] = c
	}
	return string(b), true
}

func needlesMayMatch(lower string, needles []string) bool {
	for _, n := range needles {
		if strings.Contains(lower, n) {
			return true
		}
	}
	return false
}

func ruleConfigDigest(r db.InterceptRule) string {
	configJSON, _ := json.Marshal(r)
	return digestInput(configJSON)
}

// compileRule prepares a rule for matching. ok is false for a rule whose
// pattern does not compile; see loadLocked for what happens to it.
func compileRule(r db.InterceptRule) (compiledRule, bool) {
	cr := compiledRule{
		InterceptRule: r,
		configDigest:  ruleConfigDigest(r),
	}
	switch r.MatchType {
	case "regex":
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			return cr, false
		}
		cr.re = re
		cr.reNeedles = extractRegexNeedles(r.Pattern)
	case "argv":
		tokens, err := ParseArgvPattern(r.Pattern)
		if err != nil {
			return cr, false
		}
		cr.argv = tokens
		cr.allowOK = r.Action == "allow" && CheckArgvAllow(tokens) == nil
	}
	return cr, true
}

// pendingManager tracks in-flight approval requests via per-waiter channels. A
// classic ask has one waiter; a target request can have several (every call
// that names the same host waits on the same row).
type pendingManager struct {
	mu sync.Mutex
	ch map[int64][]chan bool
}

func newPendingManager() *pendingManager { return &pendingManager{ch: map[int64][]chan bool{}} }

// add registers one more waiter for id and returns its channel.
func (p *pendingManager) add(id int64) chan bool {
	ch := make(chan bool, 1)
	p.mu.Lock()
	p.ch[id] = append(p.ch[id], ch)
	p.mu.Unlock()
	return ch
}

// resolve wakes every waiter of id with the decision.
func (p *pendingManager) resolve(id int64, allowed bool) {
	p.mu.Lock()
	waiters := p.ch[id]
	delete(p.ch, id)
	p.mu.Unlock()
	for _, ch := range waiters {
		ch <- allowed
	}
}

// remove takes one waiter's channel out; the other waiters of id stay.
func (p *pendingManager) remove(id int64, ch chan bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	waiters := p.ch[id]
	for n, w := range waiters {
		if w == ch {
			waiters = append(waiters[:n:n], waiters[n+1:]...)
			break
		}
	}
	if len(waiters) == 0 {
		delete(p.ch, id)
		return
	}
	p.ch[id] = waiters
}

// Reviewer runs the LLM fallback judge for one tool call and returns its verdict
// as a Decision (Action ∈ allow|ask|deny; empty Action means the reply could not
// be parsed). It is injected by the server layer so the intercept package stays
// free of any llm dependency. profileID == 0 means "use the active/default profile".
type Reviewer func(ctx context.Context, profileID int64, prompt string, input ReviewInput) (Decision, error)

// Completer runs one model completion for the closed-question judge and returns
// the raw reply text and the profile it used. The reply is parsed and decided
// here, in code; the server layer only carries the text.
type Completer func(ctx context.Context, profileID int64, system, user string) (text string, usedProfileID int64, err error)

// Interceptor loads intercept rules from the database and evaluates them on
// tool calls. It is safe for concurrent use.
type Interceptor struct {
	db           *db.DB
	mu           sync.RWMutex
	cached       []compiledRule  // sorted by priority DESC; nil means not loaded yet
	enabledTools map[string]bool // nil means not loaded yet
	loadFailed   bool            // the last load failed; its error has been logged
	pending      *pendingManager
	reviewer     Reviewer  // nil = freeform LLM fallback judge not wired
	completer    Completer // nil = closed-question judge not wired
	// upstreamProxy reports whether target traffic leaves through an upstream
	// egress proxy (nil = no). Injected by the server layer.
	upstreamProxy func() bool
	// toolProxy reports whether one tool's own configuration routes its traffic
	// through a proxy (nil = no). Injected by the server layer.
	toolProxy func(string) bool
	// requestsWatched: see SetRequestsWatched.
	requestsWatched func() bool
	// networkGuarded: see SetNetworkGuarded.
	networkGuarded func() bool
	// browserGuarded: see SetBrowserGuarded.
	browserGuarded func() bool
	// guardPolicy: see SetGuardLets.
	guardPolicy func(ref db.TargetScopeRef) func(host string, port int) bool
	// guardAddresses: see SetGuardAddresses.
	guardAddresses func(ref db.TargetScopeRef) func(netip.Addr) bool
	// derivedExempt lists the endpoints of the platform's own services (nil =
	// none). Injected by the server layer. See SetDerivedExemptions.
	derivedExempt func() []string
	// workerExempt lists platform endpoints (such as configured ADB device
	// endpoints) exempt only for worker commands (nil = none). Injected by the
	// server layer. See SetWorkerCommandExemptions.
	workerExempt func() []string
	// targets is what the target gate reads and writes; resolve resolves the
	// names it checks. firstUse holds the exemptions and pin versions whose first
	// use this process has logged.
	targets  targetStore
	resolve  *resolveCache
	firstUse sync.Map
	// dial is the base dialer of PinnedDialer: every connection it lets through
	// is opened here. See SetBaseDialer.
	dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// targetDecided is told about human decisions on a task's target requests
	// (nil = nobody). See SetTargetDecided.
	targetDecided func(TargetDecision)
}

// TargetDecision is a human decision on a target request of a task.
type TargetDecision struct {
	TaskID    string
	PendingID int64
	Target    string
	Allowed   bool
}

// SetTargetDecided installs the function told about each human decision on a
// task's target request, after it is stored. A call that returned approval_pending no longer waits on the row, so
// this is how the task learns that the request was decided (#1690). Passing
// nil disables it.
func (i *Interceptor) SetTargetDecided(f func(TargetDecision)) {
	i.mu.Lock()
	i.targetDecided = f
	i.mu.Unlock()
}

// reportTargetDecision passes a stored human decision on a target request to
// the function SetTargetDecided installed. A row that belongs to no task, or
// that cannot be read, is not reported.
func (i *Interceptor) reportTargetDecision(pendingID int64, allowed bool) {
	i.mu.RLock()
	f := i.targetDecided
	i.mu.RUnlock()
	if f == nil {
		return
	}
	detail, err := i.db.GetInterceptDetail(pendingID)
	if err != nil || detail == nil || detail.TaskID == nil || detail.Audit == nil || len(detail.Audit.Targets) != 1 {
		return
	}
	t := detail.Audit.Targets[0]
	f(TargetDecision{TaskID: *detail.TaskID, PendingID: pendingID, Target: Target{Kind: t.Kind, Host: t.Host, Port: t.Port}.String(), Allowed: allowed})
}

// SetUpstreamProxyCheck installs the function that reports whether an upstream
// egress proxy is configured. Behind one the proxy chooses the address it
// connects to, so a tool call checked while it is set uses its pins by name
// only. A connection PinnedDialer opens itself is never name-only.
func (i *Interceptor) SetUpstreamProxyCheck(f func() bool) {
	i.mu.Lock()
	i.upstreamProxy = f
	i.mu.Unlock()
}

// SetToolProxyCheck installs the function that reports whether a tool sends its
// own traffic through a proxy. The proxy then chooses the address it connects
// to, so the check of that call uses its pins by name only (a connection
// PinnedDialer opens itself never is). Passing nil disables it.
func (i *Interceptor) SetToolProxyCheck(f func(string) bool) {
	i.mu.Lock()
	i.toolProxy = f
	i.mu.Unlock()
}

// SetReviewer installs the LLM fallback judge callback. Passing nil disables it.
func (i *Interceptor) SetReviewer(r Reviewer) {
	i.mu.Lock()
	i.reviewer = r
	i.mu.Unlock()
}

// SetCompleter installs the closed-question judge callback. Passing nil disables it.
func (i *Interceptor) SetCompleter(c Completer) {
	i.mu.Lock()
	i.completer = c
	i.mu.Unlock()
}

// defaultEnabledTools is the hard-coded set of tools that enter the intercept
// rule system when no intercept_enabled_tools setting has been saved.
var defaultEnabledTools = []string{
	"Bash", "py_exec", "WebFetch", "web_search",
	"shell_open", "shell_send",
	"Write", "Edit", "MultiEdit",
	// ExecuteExtraTool dispatches MCP and deferred tools, and Monitor starts a
	// background command; both execute third-party or shell commands, so they
	// belong in the default gate with the rest.
	"ExecuteExtraTool", "Monitor",
	"set_finding_status",
}

// New creates an Interceptor backed by d. The rule cache is lazy-loaded on
// first use.
func New(d *db.DB) *Interceptor {
	return &Interceptor{db: d, pending: newPendingManager(),
		targets: dbTargetStore{d}, resolve: newResolveCache(systemResolver{}), dial: baseDial}
}

// Invalidate clears the in-memory rule cache and the enabled-tools cache.
// The next call to Match or IsToolEnabled will reload from the database.
// Call this after any CRUD operation on rules or tool config.
func (i *Interceptor) Invalidate() {
	i.mu.Lock()
	i.cached = nil
	i.enabledTools = nil
	i.mu.Unlock()
}

// loadLocked reads the rules and the enabled-tools setting. It installs both or,
// when either read fails, neither: the callers then fail closed (IsToolEnabled
// answers true, the matchers deny). The error is logged once per outage.
func (i *Interceptor) loadLocked() error {
	rules, err := i.db.ListInterceptRules()
	var val string
	var ok bool
	if err == nil {
		val, ok, err = i.db.GetSetting("intercept_enabled_tools")
	}
	if err != nil {
		if !i.loadFailed {
			i.loadFailed = true
			slog.Error("[intercept] the rule store cannot be read; every tool call is denied until it can", "err", err)
		}
		return err
	}
	i.loadFailed = false
	var out []compiledRule
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		cr, ok := compileRule(r)
		if !ok {
			if r.Action != "deny" && r.Action != "ask" {
				continue // an allow rule with a bad pattern allows nothing
			}
			// A deny or ask rule that cannot be evaluated must not fail open.
			cr.bad, cr.Action = true, "deny"
			cr.Message = "intercept rule [" + r.Name + "] has a pattern that does not compile; calls are blocked until the rule is fixed or disabled"
			cr.configDigest = ruleConfigDigest(cr.InterceptRule)
		}
		out = append(out, cr)
	}
	i.cached = out

	// Enabled-tools set from settings, falling back to hard-coded defaults.
	i.enabledTools = enabledToolsFromSetting(val, ok)
	return nil
}

// storeUnreadableDecision is what the matchers answer when the rules cannot be
// loaded: a deny, so that a call is never let through unchecked.
func storeUnreadableDecision() Decision {
	return Decision{Action: "deny", Message: "the intercept rules could not be loaded, so the call cannot be checked; it is blocked until the rule store is readable again"}
}

// enabledToolsFromSetting maps the stored intercept_enabled_tools value to the
// gate's set. A malformed value must not silently disable the gate, so it falls
// back to the same defaults as an unset setting.
func enabledToolsFromSetting(val string, ok bool) map[string]bool {
	m := make(map[string]bool, len(defaultEnabledTools))
	for _, n := range defaultEnabledTools {
		m[n] = true
	}
	if !ok {
		return m
	}
	var names []string
	if json.Unmarshal([]byte(val), &names) != nil {
		return m
	}
	names = withPyExec(names)
	m = make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

// withPyExec adds py_exec to a saved list that gates Bash. The list may predate
// py_exec, which runs programs as Bash does.
func withPyExec(names []string) []string {
	if slices.Contains(names, "Bash") && !slices.Contains(names, "py_exec") {
		return append(names, "py_exec")
	}
	return names
}

func (i *Interceptor) rules() ([]compiledRule, error) {
	i.mu.RLock()
	if i.cached != nil {
		out := i.cached
		i.mu.RUnlock()
		return out, nil
	}
	i.mu.RUnlock()

	i.mu.Lock()
	defer i.mu.Unlock()
	if i.cached != nil {
		return i.cached, nil
	}
	if err := i.loadLocked(); err != nil {
		return nil, err
	}
	return i.cached, nil
}

// IsToolEnabled returns true if the named tool is in the intercept-enabled set
// (i.e. it should enter the rule-matching path). Uses the same double-check lock
// pattern as rules(). When the set cannot be loaded it answers true for every
// tool, so the call reaches the rule path, where Match denies it.
func (i *Interceptor) IsToolEnabled(name string) bool {
	i.mu.RLock()
	if i.enabledTools != nil {
		v := i.toolEnabled(name)
		i.mu.RUnlock()
		return v
	}
	i.mu.RUnlock()

	i.mu.Lock()
	defer i.mu.Unlock()
	if i.enabledTools == nil {
		if err := i.loadLocked(); err != nil {
			return true
		}
	}
	return i.toolEnabled(name)
}

// toolEnabled reads the loaded set. An MCP tool called by its own name is as
// enabled as ExecuteExtraTool, which it is meant to be called through.
func (i *Interceptor) toolEnabled(name string) bool {
	return i.enabledTools[name] || IsMCPTool(name) && i.enabledTools[executeExtraTool]
}

// GetEnabledTools returns the ordered list of tool names that are currently
// configured to enter the intercept rule system. When the setting has never been
// saved the hard-coded default list is returned.
func (i *Interceptor) GetEnabledTools() ([]string, error) {
	val, ok, err := i.db.GetSetting("intercept_enabled_tools")
	if err != nil {
		return nil, err
	}
	if !ok {
		out := make([]string, len(defaultEnabledTools))
		copy(out, defaultEnabledTools)
		return out, nil
	}
	var names []string
	if err := json.Unmarshal([]byte(val), &names); err != nil {
		return nil, fmt.Errorf("intercept_enabled_tools is not valid JSON: %w", err)
	}
	return withPyExec(names), nil
}

// SetEnabledTools persists the list of tool names that should enter the intercept
// rule system, then invalidates the cache so the next call picks up the new list.
func (i *Interceptor) SetEnabledTools(tools []string) error {
	b, err := json.Marshal(tools)
	if err != nil {
		return err
	}
	if err := i.db.SetSetting("intercept_enabled_tools", string(b)); err != nil {
		return err
	}
	i.Invalidate()
	return nil
}

// Decision is the outcome of a successful rule match.
type Decision struct {
	ModelInput       json.RawMessage
	ModelInputDigest string
	ModelFallback    bool
	RuleName         string
	ConfigDigest     string
	ProfileID        int64
	Action           string // "allow" | "deny" | "ask"
	Message          string
	RuleID           int64
	TimeoutEnabled   bool
	TimeoutSeconds   int
	TimeoutAction    string           // "deny" | "allow"
	JudgeAnswers     []db.JudgeAnswer // closed-mode judge answers, stored in the audit
	// HumanOnly marks an ask Turbo never accepts: a deny rule matches or may
	// match the command (the ask stands for it, or outranks it), or the ask is
	// the built-in approval of a persistent change. Only an operator decides
	// it, in a Turbo task too.
	HumanOnly bool
}

// --- LLM fallback judge ---

// Judge settings keys (stored in the settings KV table). See docs §3.
const (
	settingJudgeEnabled          = "llm_judge_enabled"
	settingJudgeProfileID        = "llm_judge_profile_id"
	settingJudgePrompt           = "llm_judge_prompt"
	settingJudgeTimeoutSecs      = "llm_judge_timeout_seconds"
	settingJudgeFailAction       = "llm_judge_fail_action"
	settingJudgeAskTimeoutSecs   = "llm_judge_ask_timeout_seconds"
	settingJudgeAskTimeoutAction = "llm_judge_ask_timeout_action"
	settingJudgeMode             = "llm_judge_mode"
)

// Judge modes: closed asks the code-owned questions and decides in code;
// freeform is the original allow/ask/deny prompt.
const (
	JudgeModeClosed   = "closed"
	JudgeModeFreeform = "freeform"
)

// Judge default values. A judge that fails never allows by default: an invalid
// reply or a failed call goes to a human.
const (
	defaultJudgeTimeoutSecs      = 15
	defaultJudgeFailAction       = "ask"
	defaultJudgeAskTimeoutSecs   = 300
	defaultJudgeAskTimeoutAction = "deny"
)

// JudgeConfig is the resolved LLM-fallback-judge configuration. Prompt is always
// non-empty (falls back to DefaultJudgePrompt).
type JudgeConfig struct {
	Enabled           bool   `json:"enabled"`
	Mode              string `json:"mode"`       // closed|freeform
	ProfileID         int64  `json:"profile_id"` // 0 = follow active/default
	Prompt            string `json:"prompt"`
	TimeoutSeconds    int    `json:"timeout_seconds"`
	FailAction        string `json:"fail_action"` // allow|ask|deny
	AskTimeoutSeconds int    `json:"ask_timeout_seconds"`
	AskTimeoutAction  string `json:"ask_timeout_action"` // allow|deny
}

// GetJudgeConfig returns the resolved judge configuration for the API/UI.
func (i *Interceptor) GetJudgeConfig() JudgeConfig {
	cfg, err := i.readJudgeConfig(context.Background(), nil)
	if err != nil {
		return judgeConfigFromValues(nil)
	}
	return cfg
}

// SetJudgeConfig persists the judge configuration atomically in one statement
// so concurrent reviews/settlements never observe a partially saved mix. An
// empty Prompt clears the override (the built-in template is used again).
func (i *Interceptor) SetJudgeConfig(c JudgeConfig) error {
	// Store the prompt only when it differs from the built-in template, so version
	// updates to DefaultJudgePrompt flow through for users who never customized it.
	promptToStore := ""
	if strings.TrimSpace(c.Prompt) != "" && strings.TrimSpace(c.Prompt) != strings.TrimSpace(DefaultJudgePrompt) {
		promptToStore = c.Prompt
	}
	return i.db.SetSettingsAtomic(context.Background(), map[string]string{
		settingJudgeEnabled:          strconv.FormatBool(c.Enabled),
		settingJudgeMode:             c.Mode,
		settingJudgeProfileID:        strconv.FormatInt(c.ProfileID, 10),
		settingJudgePrompt:           promptToStore,
		settingJudgeTimeoutSecs:      strconv.Itoa(c.TimeoutSeconds),
		settingJudgeFailAction:       c.FailAction,
		settingJudgeAskTimeoutSecs:   strconv.Itoa(c.AskTimeoutSeconds),
		settingJudgeAskTimeoutAction: c.AskTimeoutAction,
	})
}

// toolOwnsFallbackJudge lists platform tools whose implementation runs its own
// LLM review for a permission request. The generic guard still applies explicit
// rules to them, but must not call its fallback judge before the tool: the
// tool's review owns that decision, and protected/invalid requests are refused
// before any model call.
var toolOwnsFallbackJudge = map[string]bool{
	"path_access": true,
}

// ToolOwnsFallbackJudge reports whether the tool settles its own fallback LLM
// review, so the generic guard must not call Judge for an unmatched call.
func ToolOwnsFallbackJudge(toolName string) bool { return toolOwnsFallbackJudge[toolName] }

// Judge runs the LLM fallback judge for a tool call that matched no rule. It
// returns (Decision, true) when the judge produced a terminal verdict, or
// (Decision{}, false) when the fallback is disabled or not wired (caller then
// keeps the current behavior: allow). In closed mode (the default) the decision
// is code-owned and every failure is ask (see judgeClosed). In freeform mode a
// model error or an unparseable reply falls back to the configured FailAction.
// Ask verdicts carry the human-approval timeout so the existing HandleAsk
// consumes them unchanged.
func (i *Interceptor) Judge(ctx context.Context, tool string, arguments json.RawMessage) (Decision, bool) {
	cfg, err := i.readJudgeConfig(ctx, nil)
	if err != nil {
		// An unreadable configuration must not look like a disabled judge.
		return Decision{Action: "deny", ModelFallback: true, Message: JudgeReason("deny", "review settings unavailable")}, true
	}
	// Resolve the active profile before the model call so the result can be
	// bound to the profile that was actually used, not one changed mid-call.
	if cfg.Enabled && cfg.ProfileID == 0 && i.db != nil {
		if p, err := i.db.ActiveProfile(); err == nil && p != nil {
			cfg.ProfileID = p.ID
		}
	}
	i.mu.RLock()
	rv, cp := i.reviewer, i.completer
	i.mu.RUnlock()
	profileDigest, profileOK := i.judgeProfileDigest(cfg.ProfileID)
	dec, ok := judgeWith(ctx, cfg, rv, cp, tool, arguments)
	if ok && dec.ProfileID > 0 && profileOK && dec.ProfileID == cfg.ProfileID {
		dec.ConfigDigest = digestBytes([]byte(dec.ConfigDigest + "\x00" + profileDigest))
	}
	return dec, ok
}

// judgeProfileDigestFromProfile binds a judge verdict to the model profile
// configuration actually used, so changing a profile's model or endpoint under
// the same ID invalidates an in-flight automatic approval. Secret values are
// hashed, never stored in the digest input or output.
func judgeProfileDigestFromProfile(p *db.LLMProfile) (string, bool) {
	if p == nil {
		return "", false
	}
	copyProfile := *p
	headers := copyProfile.CustomHeaders
	apiKey := copyProfile.APIKey
	copyProfile.CustomHeaders = ""
	copyProfile.APIKey = ""
	raw, err := json.Marshal(copyProfile)
	if err != nil {
		return "", false
	}
	// Credentials are hashed only; rotating an API key or header also invalidates
	// a verdict from the previous profile revision.
	return digestBytes([]byte(string(raw) + "\x00" + digestInput([]byte(headers)) + "\x00" + digestInput([]byte(apiKey)))), true
}

func (i *Interceptor) judgeProfileDigest(profileID int64) (string, bool) {
	if profileID <= 0 || i.db == nil {
		return "", false
	}
	p, err := i.db.ProfileByID(profileID)
	if err != nil || p == nil {
		return "", false
	}
	return judgeProfileDigestFromProfile(p)
}

// Use the same defaults for the initial snapshot and the final check.
func judgeConfigFromValues(vals map[string]string) JudgeConfig {
	c := JudgeConfig{
		Enabled: vals[settingJudgeEnabled] == "true" || vals[settingJudgeEnabled] == "1",
		Mode:    JudgeModeClosed,
	}
	if v := strings.TrimSpace(vals[settingJudgeMode]); slices.Contains([]string{JudgeModeClosed, JudgeModeFreeform}, v) {
		c.Mode = v
	}
	if v := strings.TrimSpace(vals[settingJudgeProfileID]); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			c.ProfileID = int64(n)
		}
	}
	c.TimeoutSeconds = defaultJudgeTimeoutSecs
	if v := strings.TrimSpace(vals[settingJudgeTimeoutSecs]); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			c.TimeoutSeconds = n
		}
	}
	c.FailAction = defaultJudgeFailAction
	if v := strings.TrimSpace(vals[settingJudgeFailAction]); slices.Contains([]string{"allow", "ask", "deny"}, v) {
		c.FailAction = v
	}
	c.AskTimeoutSeconds = defaultJudgeAskTimeoutSecs
	if v := strings.TrimSpace(vals[settingJudgeAskTimeoutSecs]); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			c.AskTimeoutSeconds = n
		}
	}
	c.AskTimeoutAction = defaultJudgeAskTimeoutAction
	if v := strings.TrimSpace(vals[settingJudgeAskTimeoutAction]); slices.Contains([]string{"allow", "deny"}, v) {
		c.AskTimeoutAction = v
	}
	if v := vals[settingJudgePrompt]; strings.TrimSpace(v) != "" {
		c.Prompt = v
	} else {
		c.Prompt = DefaultJudgePrompt
	}
	if c.TimeoutSeconds <= 0 {
		c.TimeoutSeconds = defaultJudgeTimeoutSecs
	}
	if c.AskTimeoutSeconds <= 0 {
		c.AskTimeoutSeconds = defaultJudgeAskTimeoutSecs
	}
	return c
}

// One statement reads one revision. Only settlement needs to hold row locks.
func (i *Interceptor) readJudgeConfig(ctx context.Context, tx *sql.Tx) (JudgeConfig, error) {
	query := i.db.QueryContext
	stmt := `SELECT key, value FROM settings WHERE key IN ($1,$2,$3,$4,$5,$6,$7,$8)`
	if tx != nil {
		query = tx.QueryContext
		// Match SetSettingsAtomic's bytewise lock order across database locales.
		stmt += ` ORDER BY key COLLATE "C" FOR SHARE`
	}
	rows, err := query(ctx, stmt,
		settingJudgeEnabled, settingJudgeMode, settingJudgeProfileID, settingJudgePrompt,
		settingJudgeTimeoutSecs, settingJudgeFailAction, settingJudgeAskTimeoutSecs, settingJudgeAskTimeoutAction)
	if err != nil {
		return JudgeConfig{}, err
	}
	defer rows.Close()
	vals := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return JudgeConfig{}, err
		}
		vals[k] = v
	}
	if err := rows.Err(); err != nil {
		return JudgeConfig{}, err
	}
	return judgeConfigFromValues(vals), nil
}

// JudgeConfigCurrent reports whether the judge configuration and the model
// profile that produced dec are still enabled and identical now. It recomputes
// the same config+profile digest Judge stored on the decision.
func (i *Interceptor) JudgeConfigCurrent(dec Decision) bool {
	if dec.ConfigDigest == "" || i.db == nil {
		return false
	}
	cfg := i.GetJudgeConfig()
	if !cfg.Enabled {
		return false
	}
	closed := cfg.Mode != JudgeModeFreeform
	i.mu.RLock()
	rv, cp := i.reviewer, i.completer
	i.mu.RUnlock()
	if closed {
		if cp == nil {
			return false
		}
	} else if rv == nil {
		return false
	}
	var p *db.LLMProfile
	var err error
	if cfg.ProfileID == 0 {
		p, err = i.db.ActiveProfile()
	} else {
		p, err = i.db.ProfileByID(cfg.ProfileID)
	}
	if err != nil || p == nil {
		return false
	}
	profileDigest, ok := judgeProfileDigestFromProfile(p)
	if !ok {
		return false
	}
	cfg.ProfileID = p.ID
	cfg.Prompt = EffectiveJudgePrompt(cfg.Prompt)
	configJSON, _ := json.Marshal(cfg)
	current := digestBytes([]byte(digestInput(configJSON) + "\x00" + profileDigest))
	return current == dec.ConfigDigest
}

// JudgeConfigCurrentTx verifies the same revision inside tx: it locks the judge
// settings rows and the resolved profile row FOR SHARE, so a concurrent config
// or profile change either commits before the check and is rejected, or waits
// until the settlement transaction commits. It never opens a second connection.
func (i *Interceptor) JudgeConfigCurrentTx(ctx context.Context, tx *sql.Tx, dec Decision) (bool, error) {
	if dec.ConfigDigest == "" || i == nil || i.db == nil || tx == nil {
		return false, nil
	}
	cfg, err := i.readJudgeConfig(ctx, tx)
	if err != nil {
		return false, err
	}
	if !cfg.Enabled {
		return false, nil
	}
	closed := cfg.Mode != JudgeModeFreeform
	i.mu.RLock()
	rv, cp := i.reviewer, i.completer
	i.mu.RUnlock()
	if closed {
		if cp == nil {
			return false, nil
		}
	} else if rv == nil {
		return false, nil
	}
	var p *db.LLMProfile
	if cfg.ProfileID == 0 {
		p, err = i.db.ActiveProfileForShareTx(ctx, tx)
	} else {
		p, err = i.db.ProfileByIDForShareTx(ctx, tx, cfg.ProfileID)
	}
	if err != nil {
		return false, err
	}
	if p == nil {
		return false, nil
	}
	profileDigest, ok := judgeProfileDigestFromProfile(p)
	if !ok {
		return false, nil
	}
	cfg.ProfileID = p.ID
	cfg.Prompt = EffectiveJudgePrompt(cfg.Prompt)
	configJSON, _ := json.Marshal(cfg)
	current := digestBytes([]byte(digestInput(configJSON) + "\x00" + profileDigest))
	return current == dec.ConfigDigest, nil
}

// judgeWith is Judge on a resolved configuration, without the database.
func judgeWith(ctx context.Context, cfg JudgeConfig, rv Reviewer, cp Completer, tool string, arguments json.RawMessage) (Decision, bool) {
	closed := cfg.Mode != JudgeModeFreeform
	// Closed mode without a completer is not "off": judgeClosed answers ask.
	if !cfg.Enabled || (!closed && rv == nil) {
		return Decision{}, false
	}

	cctx := ctx
	if cfg.TimeoutSeconds > 0 {
		var cancel context.CancelFunc
		cctx, cancel = context.WithTimeout(ctx, time.Duration(cfg.TimeoutSeconds)*time.Second)
		defer cancel()
	}

	// Closed mode checks the argument cap before building its own input.
	var input ReviewInput
	var contextErr error
	if !closed {
		input, contextErr = BuildReviewInput(cctx, tool, arguments)
	}
	policy := cfg.Prompt // closed mode: the stored prompt is the operator policy (data)
	cfg.Prompt = EffectiveJudgePrompt(cfg.Prompt)
	var out Decision
	var err error
	var modelInput []byte
	switch {
	case closed:
		// Never sets err and always returns allow, ask or deny: every failure is ask.
		out, modelInput = judgeClosed(cctx, cp, cfg.ProfileID, policy, tool, arguments)
	case contextErr != nil:
		// Invalid current arguments cannot be reviewed faithfully, regardless of
		// the configured model-failure strategy. A human must resolve the input.
		out = Decision{Action: "ask", ModelFallback: true, Message: "review context incomplete, manual confirmation required: " + contextErr.Error()}
	default:
		modelInput, _ = json.Marshal(input)
		out, err = rv(cctx, cfg.ProfileID, cfg.Prompt, input)
	}
	switch {
	case cctx.Err() != nil && ctx.Err() == nil:
		action := cfg.FailAction
		if closed {
			action = "ask"
		}
		out = Decision{ProfileID: out.ProfileID, ModelFallback: true, Action: action, Message: "model review timed out; applying failure policy: " + cctx.Err().Error()}
	case ctx.Err() != nil:
		// Parent cancellation must never turn a denial into a failure-policy allow.
		if err != nil || out.Action != "deny" {
			out = Decision{ProfileID: out.ProfileID, ModelFallback: true, Action: "ask", Message: "review cancelled"}
		}
	case err != nil:
		out = Decision{ProfileID: out.ProfileID, ModelFallback: true, Action: cfg.FailAction, Message: "model review failed, applying failure policy: " + err.Error()}
	}
	switch out.Action {
	case "allow", "ask", "deny":
		// valid verdict
	default:
		out = Decision{ProfileID: out.ProfileID, ModelFallback: true, Action: cfg.FailAction, Message: "model output unparsable, applying failure policy"}
	}
	// A model verdict never carries a rule; keep RuleID 0 (→ NULL) for history.
	out.RuleID = 0
	if len(modelInput) > 0 {
		out.ModelInput = modelInput
		out.ModelInputDigest = digestInput(modelInput)
	}
	if out.ProfileID != 0 {
		cfg.ProfileID = out.ProfileID
	}
	out.ProfileID = cfg.ProfileID
	configJSON, _ := json.Marshal(cfg)
	out.ConfigDigest = digestInput(configJSON)
	out.Message = JudgeReason(out.Action, out.Message)
	if out.Action == "ask" {
		out.TimeoutEnabled = true
		out.TimeoutSeconds = cfg.AskTimeoutSeconds
		out.TimeoutAction = cfg.AskTimeoutAction
	}
	return out, true
}

// JudgeReason is the reason stored for a judge verdict: the model's message, or
// a label for the action when it gave none, carrying db.ModelReasonPrefix so
// the db readers record decision_source='model'.
func JudgeReason(action, message string) string {
	if message == "" {
		return db.ModelReasonPrefix + " " + judgeActionLabel(action)
	}
	if !strings.HasPrefix(message, db.ModelReasonPrefix) {
		return db.ModelReasonPrefix + " " + message
	}
	return message
}

func judgeActionLabel(action string) string {
	switch action {
	case "allow":
		return "allow"
	case "deny":
		return "block"
	case "ask":
		return "escalated to manual approval"
	default:
		return action
	}
}

type textSubject struct {
	raw     string
	lower   string
	lowerOK bool
}

func makeTextSubject(raw string) textSubject {
	lower, lowerOK := asciiLower(raw)
	return textSubject{raw: raw, lower: lower, lowerOK: lowerOK}
}

type parsedShellCmd struct {
	raw      string
	file     *shsyntax.File
	parseErr bool
}

// matchState caches per-call derived views of a tool invocation (raw string
// subject, parsed shell ASTs, decoded Bash/Monitor/shell_open/shell_send/
// py_exec JSON inputs, and argv allow prefix) so evaluating N rules parses and
// decodes the call at most once.
type matchState struct {
	toolName    string
	input       []byte
	rawReady    bool
	rawInput    string
	rawLowerOK  bool
	rawLower    string
	toolLowerOK bool
	toolLower   string
	toolReady   bool
	shellReady  bool
	shellCmds   []parsedShellCmd
	shellOpaque bool
	decReady    bool
	decInputs   []textSubject
	prefixReady bool
	prefix      []string
	prefixOK    bool
}

func (m *matchState) rawSubject() (string, string, bool) {
	if !m.rawReady {
		m.rawInput = string(m.input)
		m.rawLower, m.rawLowerOK = asciiLower(m.rawInput)
		m.rawReady = true
	}
	return m.rawInput, m.rawLower, m.rawLowerOK
}

func (m *matchState) toolSubject() (string, string, bool) {
	if !m.toolReady {
		m.toolLower, m.toolLowerOK = asciiLower(m.toolName)
		m.toolReady = true
	}
	return m.toolName, m.toolLower, m.toolLowerOK
}

// shellCommandSubjects extracts the shell command text(s) executed or typed by
// Bash, Monitor, shell_open, and shell_send. For shell_send, text, submit,
// printable keys, hex bytes, and paste are decoded and emitted both
// individually and concatenated in send order (with an additional terminal
// backspace/DEL-edited view while retaining all raw views); opaque is true
// when text, paste, or hex contains terminal control/escape bytes (including
// raw tab, which can trigger Readline command completion) or invalid hex
// tokens, or keys contains line-editing or navigation keys that can assemble a
// restricted command incrementally.
func shellCommandSubjects(toolName string, input []byte) (cmds []string, opaque bool) {
	switch toolName {
	case "Bash", "Monitor", "shell_open":
		f := declaredFields(input)
		if strings.TrimSpace(f.Command) != "" {
			return []string{f.Command}, false
		}
		return nil, false
	case "shell_send":
		f := declaredFields(input)
		var pieces []string
		var combined strings.Builder
		addPiece := func(s string) {
			if strings.TrimSpace(s) != "" && !slices.Contains(pieces, s) {
				pieces = append(pieces, s)
			}
		}
		if f.Text != "" {
			if hasTerminalControlBytes(f.Text) {
				opaque = true
			}
			addPiece(f.Text)
			if edited, changed := applyTerminalEdits(f.Text); changed && edited != f.Text {
				addPiece(edited)
			}
			combined.WriteString(f.Text)
		}
		if f.Submit {
			combined.WriteByte('\n')
		}
		if len(f.Keys) > 0 {
			for _, k := range f.Keys {
				switch strings.ToLower(strings.TrimSpace(k)) {
				case "space":
					combined.WriteByte(' ')
				case "enter", "return":
					combined.WriteByte('\n')
				case "ctrl+c", "ctrl+z":
					if combined.Len() > 0 && combined.String()[combined.Len()-1] != '\n' {
						combined.WriteByte('\n')
					}
				case "ctrl+l", "pageup", "pagedown":
					// Screen redraw/scroll keys do not edit command text.
				case "backspace", "bspace":
					combined.WriteByte(0x08)
					opaque = true
				default:
					// Line-editing, navigation, and EOF/delete keys (including
					// ctrl+d, which leaves a nonempty Readline buffer intact
					// instead of separating commands) are opaque.
					opaque = true
				}
			}
		}
		if len(f.Hex) > 0 {
			decodedHex, editedHex, hexOpaque := decodeShellHexInspect(f.Hex)
			if hexOpaque {
				opaque = true
			}
			if decodedHex != "" {
				addPiece(decodedHex)
				combined.WriteString(decodedHex)
			}
			if editedHex != "" && editedHex != decodedHex {
				addPiece(editedHex)
			}
		}
		if f.Paste != "" {
			if hasTerminalControlBytes(f.Paste) {
				opaque = true
			}
			addPiece(f.Paste)
			if edited, changed := applyTerminalEdits(f.Paste); changed && edited != f.Paste {
				addPiece(edited)
			}
			combined.WriteString(f.Paste)
		}
		if joined := combined.String(); strings.TrimSpace(joined) != "" {
			addPiece(joined)
			if edited, changed := applyTerminalEdits(joined); changed && edited != joined {
				addPiece(edited)
			}
		}
		return pieces, opaque
	default:
		return nil, false
	}
}

func hasTerminalControlBytes(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		// Exclude only LF and CR; raw tabs (0x09) trigger Readline completion
		// in interactive shells and must be treated as opaque like keys:["tab"].
		if (b < 0x20 && b != '\n' && b != '\r') || b == 0x7f {
			return true
		}
	}
	return false
}

// normalizeTerminalCR maps PTY carriage-return line submissions (\r\n and bare
// \r) to \n so Bash AST parsing sees the same statement boundaries an
// interactive terminal executes under ICRNL.
func normalizeTerminalCR(s string) string {
	if strings.IndexByte(s, '\r') < 0 {
		return s
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.ReplaceAll(s, "\r", "\n")
}

// applyTerminalEdits resolves ASCII backspace (0x08) and DEL (0x7f) edits on
// the current line without deleting across CR/LF line breaks, matching
// interactive terminal line editing.
func applyTerminalEdits(s string) (string, bool) {
	if strings.IndexByte(s, 0x08) < 0 && strings.IndexByte(s, 0x7f) < 0 {
		return s, false
	}
	editBuf := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b == 0x08 || b == 0x7f {
			if len(editBuf) > 0 && editBuf[len(editBuf)-1] != '\n' && editBuf[len(editBuf)-1] != '\r' {
				editBuf = editBuf[:len(editBuf)-1]
			}
			continue
		}
		editBuf = append(editBuf, b)
	}
	return string(editBuf), true
}

// decodeShellHexInspect decodes shell_send hex tokens, also returning a
// backspace-applied view (for 0x08/0x7f) so built-in regex and argv deny rules
// catch simple backspace obfuscation directly, and reports opaque=true when
// any token is invalid, truncated, or encodes a non-printable ASCII terminal
// control/escape byte (TAB, BS, DEL, ESC, etc.).
func decodeShellHexInspect(hexArgs []string) (decoded, edited string, opaque bool) {
	if len(hexArgs) == 0 {
		return "", "", false
	}
	limit := len(hexArgs)
	if limit > 4096 {
		limit = 4096
		opaque = true
	}
	buf := make([]byte, 0, limit)
	for _, raw := range hexArgs[:limit] {
		s := strings.TrimSpace(raw)
		s = strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")
		if len(s) == 0 || len(s) > 2 {
			opaque = true
			continue
		}
		v, err := strconv.ParseUint(s, 16, 8)
		if err != nil {
			opaque = true
			continue
		}
		b := byte(v)
		if (b < 0x20 && b != '\n' && b != '\r') || b == 0x7f {
			opaque = true
		}
		buf = append(buf, b)
	}
	decoded = string(buf)
	if ed, changed := applyTerminalEdits(decoded); changed {
		return decoded, ed, opaque
	}
	return decoded, "", opaque
}

func (m *matchState) shellASTs() ([]parsedShellCmd, bool) {
	if !m.shellReady {
		m.shellReady = true
		cmds, opaque := shellCommandSubjects(m.toolName, m.input)
		m.shellOpaque = opaque
		for _, cmd := range cmds {
			parseSrc := cmd
			if m.toolName == "shell_send" {
				parseSrc = normalizeTerminalCR(parseSrc)
			}
			f, hasCmd, parseErr := parseBashString(parseSrc)
			if hasCmd {
				m.shellCmds = append(m.shellCmds, parsedShellCmd{raw: cmd, file: f, parseErr: parseErr})
			}
		}
	}
	return m.shellCmds, m.shellOpaque
}

func (m *matchState) matchShellArgv(tokens []string) argvMatch {
	cmds, opaque := m.shellASTs()
	if len(cmds) == 0 && !opaque {
		return argvNoMatch
	}
	possible := opaque
	for _, sc := range cmds {
		if sc.file != nil {
			switch argvCompoundMatchFile(tokens, sc.file) {
			case argvMatched:
				return argvMatched
			case argvPossible:
				possible = true
			}
		}
		if sc.parseErr {
			possible = true
		}
	}
	if possible {
		return argvPossible
	}
	return argvNoMatch
}

func (m *matchState) decodedInputs() []textSubject {
	if !m.decReady {
		m.decReady = true
		if m.toolName == "py_exec" {
			for _, s := range pyExecCommandInputs(m.input) {
				m.decInputs = append(m.decInputs, makeTextSubject(s))
			}
			return m.decInputs
		}
		cmds, _ := m.shellASTs()
		var seen []string
		add := func(s string) {
			if s != "" && !slices.Contains(seen, s) {
				seen = append(seen, s)
				m.decInputs = append(m.decInputs, makeTextSubject(s))
			}
		}
		for _, sc := range cmds {
			if m.toolName == "shell_send" {
				// Wrap decoded shell_send text/hex/paste as {"command": ...} so
				// raw command-keyed rules (e.g. pipe-into-shell, redirects) see it too.
				if wrapped, ok := wrapDecodedCommandJSON(m.input, sc.raw); ok {
					add(wrapped)
				}
			}
			if sc.file != nil {
				for _, dec := range bashDecodedInputsFromAST(m.input, sc.file) {
					add(dec)
				}
			}
		}
	}
	return m.decInputs
}

// pyExecCommandInputs returns the code of a py_exec call as the input of a Bash
// call. Some built-in rules (unsafe deserialization, pipe into a shell) read the
// value of a "command" key only; this way they read Python code too.
//
// For each code view (raw code, and its NFKC-normalized form when different
// because Python normalizes identifiers with NFKC per PEP 3131), the first form
// is standard JSON ({"command":...}), matching rules written for JSON-escaped
// command text (such as \\[nrt] in pipe-into-shell patterns). When the code
// contains \n, \r, \t or \f, a second form keeps those whitespace bytes raw
// while still escaping quotes and backslashes so JSON-string scans
// (?:[^"\\]|\\.)* cross embedded quotes and \b sees real line boundaries.
//
// The lines are read as Python reads them. An empty comment follows each comment, so
// that \s in a rule does not join its last word to the next line, and a line that a
// backslash continues is one line. A # with a quote after it can be inside a string and
// counts as no comment. The rule for Python HTTP clients knows session but not http, the
// session that the tool preloads, so http.delete is read as session.delete too.
func pyExecCommandInputs(input []byte) []string {
	code := declaredFields(input).Code
	if code == "" {
		return nil
	}
	code = pyExecComment.ReplaceAllString(pyExecLineEnds.Replace(code), "$0 #")
	code = strings.ReplaceAll(code, "\\\n", " ")
	var out []string
	for _, view := range []string{code, norm.NFKC.String(code)} {
		out = appendPyExecCommandSubjects(out, view)
		out = appendPyExecCommandSubjects(out, pyExecDelete.ReplaceAllString(view, "${1}session.delete"))
	}
	return out
}

var (
	pyExecLineEnds = strings.NewReplacer("\r\n", "\n", "\r", "\n")
	pyExecComment  = regexp.MustCompile(`(?m)(?:^|\s)#[^'"\n]*$`)
	pyExecDelete   = regexp.MustCompile(`(^|[^\w.$])http\.delete\b`)
)

func appendPyExecCommandSubjects(out []string, code string) []string {
	// No HTML escaping, so < > & read as they do in the input as written.
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if enc.Encode(map[string]string{"command": code}) != nil {
		return out
	}
	escaped := strings.TrimSpace(buf.String())
	if !slices.Contains(out, escaped) {
		out = append(out, escaped)
	}
	if strings.ContainsAny(code, "\n\r\t\f") {
		lineForm := pyExecCommandLineInput(code)
		if !slices.Contains(out, lineForm) {
			out = append(out, lineForm)
		}
	}
	return out
}

// pyExecCommandLineInput wraps code in {"command":"..."} while preserving
// literal \n, \r, \t and \f boundaries so word-boundary and line-bounded
// patterns match newline-, tab-, or form-feed-separated Python statements,
// while escaping quotes, backslashes, and other control characters so
// JSON-string scans stay within the value.
func pyExecCommandLineInput(code string) string {
	var sb strings.Builder
	sb.Grow(len(code) + 16)
	sb.WriteString(`{"command":"`)
	for i := 0; i < len(code); i++ {
		c := code[i]
		switch c {
		case '\\', '"':
			sb.WriteByte('\\')
			sb.WriteByte(c)
		case '\n', '\r', '\t', '\f':
			sb.WriteByte(c)
		default:
			if c < 0x20 {
				fmt.Fprintf(&sb, `\u%04x`, c)
			} else {
				sb.WriteByte(c)
			}
		}
	}
	sb.WriteString(`"}`)
	return sb.String()
}

func (m *matchState) argvAllowPrefix() ([]string, bool) {
	if !m.prefixReady {
		m.prefixReady = true
		// Allow rules stay strictly Bash-only and require a clean full parse.
		if m.toolName == "Bash" {
			cmds, _ := m.shellASTs()
			if len(cmds) == 1 && !cmds[0].parseErr && cmds[0].file != nil {
				if p, err := ArgvPrefix(cmds[0].raw); err == nil {
					m.prefix, m.prefixOK = p, true
				}
			}
		}
	}
	return m.prefix, m.prefixOK
}

// Match evaluates the rule list (priority DESC) against a tool call.
// Returns (Decision, true) for the first matching enabled rule, or
// (Decision{}, false) if no rule matches. When the rules cannot be loaded it
// returns a deny.
//
// A deny or ask argv rule that may match (argvPossible) asks, see
// possibleArgvDecision; a later rule that matches still decides when it
// denies, since a deny is stricter than that ask.
func (i *Interceptor) Match(toolName string, input []byte) (Decision, bool) {
	rules, err := i.rulesFor(toolName)
	if err != nil {
		return storeUnreadableDecision(), true
	}
	ms := matchState{toolName: toolName, input: input}
	var possible *Decision
	// possibleDeny: some deny rule may match, whichever rule answers the ask.
	possibleDeny := false
	for idx := range rules {
		r := rules[idx]
		m := ruleMatchState(r, &ms)
		if m == argvPossible && possible == nil {
			d := possibleArgvDecision(r)
			possible = &d
		}
		if m == argvPossible && r.Action == "deny" {
			possibleDeny = true
		}
		if m == argvMatched && (possible == nil || r.Action == "deny") {
			d := persistenceDecision(r)
			if r.Action == "ask" {
				// Turbo never answers for a deny rule: an ask that outranks a
				// deny rule which matches, or may match, stays with an operator.
				d.HumanOnly = denyRuleAmong(rules[idx+1:], &ms)
			}
			return d, true
		}
	}
	if possible != nil {
		// Turbo never answers for a deny rule: the ask of one that may match
		// stays with an operator.
		possible.HumanOnly = possibleDeny
		return *possible, true
	}
	return Decision{}, false
}

// denyRuleAmong reports whether a deny rule among rules matches, or may match,
// the call. Match asks it about the rules an answering ask rule outranks: the
// ask still decides, as it always did, and is marked human-only.
func denyRuleAmong(rules []compiledRule, ms *matchState) bool {
	for idx := range rules {
		if r := rules[idx]; r.Action == "deny" && ruleMatchState(r, ms) != argvNoMatch {
			return true
		}
	}
	return false
}

// possibleArgvDecision answers a deny or ask argv rule that may match: a part
// of the command that may run the rule's program is only known when it runs.
// An ask rule asks as configured. A deny rule asks too, and its approval
// times out to deny: denying would also refuse every ordinary command whose
// program is a variable or that pipes a download into a shell, with no way
// for an operator to let one through, while the ask still runs nothing
// without an operator's approval.
func possibleArgvDecision(r compiledRule) Decision {
	d := persistenceDecision(r)
	if r.Action == "deny" {
		d.Action = "ask"
		d.TimeoutAction = "deny"
	}
	d.Message = "intercept rule [" + r.Name + "] may match this command: part of it is only known when it runs, manual approval required"
	return d
}

// ruleMatchState is ruleMatchesState, keeping apart a deny or ask argv rule
// that may match from one that matches.
func ruleMatchState(r compiledRule, ms *matchState) argvMatch {
	if !r.bad && r.MatchType == "argv" && (r.Action == "deny" || r.Action == "ask") {
		if r.MatchTarget != "tool_input" {
			return argvNoMatch
		}
		return ms.matchShellArgv(r.argv)
	}
	if ruleMatchesState(r, ms) {
		return argvMatched
	}
	return argvNoMatch
}

// builtinRulePrefix marks the rules seeded by the platform (db.seedDefaultInterceptRules
// and its v2/v3 migrations).
const builtinRulePrefix = "[built-in]"

// MatchBuiltin is Match restricted to the built-in deny rules: the enabled rules
// whose name starts with "[built-in]" and whose action is deny, on the tools that
// enter the rule system. When toolName is ExecuteExtraTool it unwraps the inner
// tool and checks built-in deny rules on both the inner call and the wrapper.
func (i *Interceptor) MatchBuiltin(toolName string, input []byte) (Decision, bool) {
	dec, _, _, ok := i.MatchBuiltinCall(toolName, input)
	return dec, ok
}

// MatchBuiltinCall is MatchBuiltin returning the matched tool name and input
// (the inner tool when an ExecuteExtraTool call matched on its unwrapped call)
// so callers can log the concrete denied call.
func (i *Interceptor) MatchBuiltinCall(toolName string, input []byte) (Decision, string, []byte, bool) {
	i.mu.RLock()
	loaded := i.cached != nil
	i.mu.RUnlock()
	if !loaded && i.db == nil {
		return Decision{}, "", nil, false
	}
	innerTool, innerInput, wrapped := UnwrapExtraTool(toolName, input)
	outerEnabled := i.IsToolEnabled(toolName)
	innerEnabled := wrapped && (outerEnabled || i.IsToolEnabled(innerTool))
	if !outerEnabled && !innerEnabled {
		return Decision{}, "", nil, false
	}
	rules, err := i.rulesFor(toolName)
	if err != nil {
		return storeUnreadableDecision(), toolName, input, true
	}
	if innerEnabled {
		if dec, ok := matchBuiltinRules(rules, innerTool, innerInput); ok {
			return dec, innerTool, innerInput, true
		}
	}
	if outerEnabled {
		if dec, ok := matchBuiltinRules(rules, toolName, input); ok {
			return dec, toolName, input, true
		}
	}
	return Decision{}, "", nil, false
}

func matchBuiltinRules(rules []compiledRule, toolName string, input []byte) (Decision, bool) {
	ms := matchState{toolName: toolName, input: input}
	for idx := range rules {
		r := rules[idx]
		if r.Action != "deny" || !strings.HasPrefix(r.Name, builtinRulePrefix) || !ruleMatchesState(r, &ms) {
			continue
		}
		d := persistenceDecision(r)
		d.TimeoutEnabled, d.TimeoutSeconds, d.TimeoutAction = false, 0, ""
		return d, true
	}
	return Decision{}, false
}

// SetRulesForTest installs rules (in priority order) as the loaded rule set on
// an interceptor that may have no database. With no enabledTools arguments it
// uses the defaults; arguments model a saved explicit list. It is a test seam
// for the guard package, which cannot reach the unexported cache; production
// code loads rules and enabled tools from the database.
func (i *Interceptor) SetRulesForTest(rules []db.InterceptRule, enabledTools ...string) {
	out := []compiledRule{}
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		cr, ok := compileRule(r)
		if !ok {
			panic("SetRulesForTest: bad pattern " + r.Pattern)
		}
		out = append(out, cr)
	}
	names := defaultEnabledTools
	if enabledTools != nil {
		names = enabledTools
	}
	tools := make(map[string]bool, len(names))
	for _, n := range names {
		tools[n] = true
	}
	i.mu.Lock()
	i.cached, i.enabledTools = out, tools
	i.mu.Unlock()
}

func ruleMatchesState(r compiledRule, ms *matchState) bool {
	if r.bad {
		return true
	}
	if r.MatchType == "argv" {
		// Bash only, on the parsed command; match_target is always tool_input.
		// Allow rules stay strictly limited to a single simple command with
		// exact derived prefix and denylist enforcement. Deny and ask rules
		// walk every call in a compound Bash command, stripping known wrappers
		// and recursing into eval / shell -c payloads. One that may match
		// counts as a match here; Match asks for it instead (ruleMatchState).
		if r.Action == "allow" {
			if !r.allowOK || r.MatchTarget != "tool_input" {
				return false
			}
			prefix, ok := ms.argvAllowPrefix()
			return ok && slices.Equal(prefix, r.argv)
		}
		if r.Action == "deny" || r.Action == "ask" {
			if r.MatchTarget != "tool_input" {
				return false
			}
			return ms.matchShellArgv(r.argv) != argvNoMatch
		}
		return false
	}
	var subject, lower string
	var lowerOK bool
	switch r.MatchTarget {
	case "tool_name":
		subject, lower, lowerOK = ms.toolSubject()
	case "tool_input":
		subject, lower, lowerOK = ms.rawSubject()
	default:
		return false
	}
	if textRuleMatchesFast(r, subject, lower, lowerOK) {
		return true
	}
	// Bash runs a command only after it removes quotes and backslashes and
	// decodes $'...', so r\m -rf runs rm -rf. A deny or ask rule also meets
	// the command decoded that way, and the code of py_exec as a command; an
	// allow rule meets the text as written only, so decoding never widens what
	// it allows.
	if r.MatchTarget != "tool_input" || (r.Action != "deny" && r.Action != "ask") {
		return false
	}
	for _, dec := range ms.decodedInputs() {
		if textRuleMatchesFast(r, dec.raw, dec.lower, dec.lowerOK) {
			return true
		}
	}
	return false
}

// textRuleMatchesFast checks the sound ASCII needle prefilter before running RE2.
func textRuleMatchesFast(r compiledRule, subject, lower string, lowerOK bool) bool {
	if r.MatchType == "regex" {
		if r.re == nil {
			return false
		}
		if lowerOK && len(r.reNeedles) > 0 && !needlesMayMatch(lower, r.reNeedles) {
			return false
		}
		return r.re.MatchString(subject)
	}
	return strings.Contains(subject, r.Pattern)
}

func defaultMessage(action, name string) string {
	switch action {
	case "deny":
		return "intercept rule [" + name + "] forbids executing this tool"
	case "ask":
		return "intercept rule [" + name + "] requires user approval, please wait"
	default:
		return ""
	}
}

// Log records an allow/deny rule or model decision into intercept_pending as an ALREADY-decided
// row (status = "allowed" | "denied"), for observability. Unlike HandleAsk it does NOT
// block and needs no user action — it makes explicit review decisions visible on the history
// page (GET /api/intercept/history) and the task's intercept list. Best-effort: a DB
// error is swallowed so logging never changes the tool call's outcome. The pending list
// (status='pending') is unaffected, so it still shows only asks awaiting a decision.
func (i *Interceptor) Log(ctx context.Context, convID int64, dec Decision, toolName string, input []byte, status string) {
	if i.db == nil {
		return // no store to record into (SetRulesForTest)
	}
	taskID, agentName := taskInfoFromCtx(ctx)
	audit := auditFor(ctx, dec, input, status)
	id, err := i.db.CreateDecidedIntercept(dec.RuleID, convID, taskID, agentName, toolName, input, status, dec.Message, audit)
	if err == nil {
		i.bindResult(ctx, id, audit)
	}
}

// HandleAsk creates a pending approval record and blocks until the user decides
// (via /api/intercept/pending/{id}/decide) or the per-rule timeout elapses.
// Returns true if the user approved.
//
// convID == 0 means no active conversation (background pentest task). The
// pending record is still created (conversation_id = NULL) so the approvals
// page shows it and the sidebar badge lights up. The worker thread blocks just
// like in a chat session — the user must visit the approvals page to unblock it.
//
// In a task in Turbo mode the request is accepted at once, through the decision
// an operator's click takes, and recorded as decided by turbo; a request that
// is already waiting when the mode is switched on is accepted on the next poll.
// A human-only ask (Decision.HumanOnly) waits for an operator as before.
func (i *Interceptor) HandleAsk(ctx context.Context, convID int64, dec Decision, toolName string, input []byte) bool {
	ruleID := dec.RuleID
	taskID, agentName := taskInfoFromCtx(ctx)
	taskEmit := taskEmitFromCtx(ctx)

	audit := auditFor(ctx, dec, input, "pending")
	pendingID, err := i.db.CreateInterceptPending(ruleID, convID, taskID, agentName, toolName, input, dec.Message, audit)
	if err != nil {
		return false
	}

	i.bindResult(ctx, pendingID, audit)
	ch := i.pending.add(pendingID)
	defer i.pending.remove(pendingID, ch)
	// Polling clients can decide after INSERT commits but before the channel is
	// registered. Re-read after registration so that decision cannot be lost;
	// later decisions will be delivered through ch.
	if saved, err := i.db.GetInterceptDetail(pendingID); err == nil && saved != nil && saved.Status != "pending" {
		return saved.Status == "allowed" || (saved.Audit != nil && saved.Audit.EffectiveAction == "allow")
	}

	detail, _ := json.Marshal(map[string]any{
		"pending_id": pendingID,
		"tool":       toolName,
		"input":      json.RawMessage(input),
	})
	activity := db.Activity{
		Kind:    "intercept_request",
		Summary: fmt.Sprintf("tool %s requests approval (#%d)", toolName, pendingID),
		Detail:  string(detail),
	}

	if convID != 0 {
		// Chat session: write inline card to the conversation stream.
		_, _ = i.db.AppendConvActivity(convID, activity)
	} else if taskEmit != nil {
		// Task worker: emit to the exploration activity stream so it appears
		// inline in the session transcript (the emit fn stamps NodeID + Worker).
		taskEmit(activity)
	}

	// Turbo: nil unless this is a task call whose ask Turbo may accept. The mode
	// is read live, so the ask is accepted now if it is on, and on a later poll
	// if it is switched on while the call waits.
	var turbo func() bool
	var turboPoll <-chan time.Time
	if scope, ok := TargetScopeFromContext(ctx); ok && !dec.HumanOnly {
		if turbo = scope.turbo(); turbo != nil {
			if turbo() && i.turboAccept(pendingID) == nil {
				return true
			}
			poll := time.NewTicker(targetPollInterval)
			defer poll.Stop()
			turboPoll = poll.C
		}
	}

	// timeout stays nil without a rule timeout: the wait then lasts until the
	// user decides or the worker stops.
	var timeout <-chan time.Time
	if dec.TimeoutEnabled {
		secs := dec.TimeoutSeconds
		if secs <= 0 {
			secs = 60
		}
		timer := time.NewTimer(time.Duration(secs) * time.Second)
		defer timer.Stop()
		timeout = timer.C
	}
	for {
		select {
		case allowed := <-ch:
			return allowed
		case <-turboPoll:
			if turbo() && i.turboAccept(pendingID) == nil {
				return true
			}
		case <-timeout:
			allowed := dec.TimeoutAction == "allow"
			action := "deny"
			if allowed {
				action = "allow"
			}
			resolved, err := i.db.ResolveIntercept(pendingID, "timeout", action, "approval timed out, applying timeout policy", "system")
			if err != nil {
				return false
			}
			if !resolved {
				detail, err := i.db.GetInterceptDetail(pendingID)
				return err == nil && detail != nil && (detail.Status == "allowed" || (detail.Audit != nil && detail.Audit.EffectiveAction == "allow"))
			}
			return allowed
		case <-ctx.Done():
			_, _ = i.db.ResolveIntercept(pendingID, "denied", "deny", "work cancelled", "system")
			_ = i.db.CompleteIntercept(pendingID, audit.RunID, audit.ToolUseID, "not_executed", "work cancelled before execution", false)
			return false
		}
	}
}

var ErrAlreadyDecided = errors.New("approval already decided or does not exist; please refresh the list")

// ErrTargetAddressBlocked reports an approval of a request raised by name whose
// name resolved, on approval, to an address an asset block rule refuses. Nothing
// is pinned and the request is closed as denied by the system; the error wraps
// ErrAlreadyDecided, as a click the system turned into a denial does.
var ErrTargetAddressBlocked = errors.New("the approved name resolves to an address an asset block rule refuses")

// Decide resolves a pending request. Called by the HTTP decide endpoint.
// approver (subject of the session token) and remoteAddr identify the human
// behind the decision; they are recorded in the row's audit. On a target
// request "allowed" also pins the addresses the request displayed (for a name
// requested without addresses, the addresses it resolves to on approval), and
// both values go to the pin: a decision is the only thing that creates a pin,
// a human one here, an automatic one in turboAccept.
func (i *Interceptor) Decide(pendingID int64, allowed bool, approver, remoteAddr string) error {
	return i.decide(pendingID, allowed, false, approver, remoteAddr, nil)
}

// DecideBeforeRelease is Decide, and runs grant inside the decision transaction
// after the pin is written and before the request leaves pending. A polling
// worker then observes the approval only once the egress rows are committed
// with it. An error from grant rolls the decision back.
func (i *Interceptor) DecideBeforeRelease(pendingID int64, allowed bool, approver, remoteAddr string, grant db.TargetScopeGrant) error {
	return i.decide(pendingID, allowed, false, approver, remoteAddr, grant)
}

// turboAccept accepts one pending request of a task in Turbo mode. It takes
// the path of Decide: the name of a target request raised by name is resolved
// and its addresses meet the asset block rules before anything is pinned, the
// pin is written by the same transaction, and the waiters are woken the same
// way. What differs is the actor: the row is recorded as decided by turbo, with
// no approver, and the store accepts only while the task of the row is in Turbo
// mode. A request Turbo does not decide (the mode is off, the request belongs
// to no task, or it is human-only) is left as it was and returns
// db.ErrTurboNotApplied. Turbo never denies and never creates a rule or an
// exemption: its only effect is the one an operator's "allow" click has.
func (i *Interceptor) turboAccept(pendingID int64) error {
	// Read first, without a lock: a request Turbo will not decide costs nothing
	// more, in particular no lookup of its name.
	covers, err := i.db.TurboCovers(pendingID)
	if err != nil {
		return err
	}
	if !covers {
		return db.ErrTurboNotApplied
	}
	return i.decide(pendingID, true, true, "", "", nil)
}

// decide is Decide and turboAccept: one decision on one pending request, by a
// human (approver, remoteAddr) or, with turbo set, by Turbo, which only allows.
func (i *Interceptor) decide(pendingID int64, allowed, turbo bool, approver, remoteAddr string, grant db.TargetScopeGrant) error {
	status := "denied"
	if allowed {
		status = "allowed"
	}
	action, reason := "deny", "user rejected execution"
	if allowed {
		action, reason = "allow", "user approved execution"
	}
	targetKey, err := i.db.TargetRequestKey(pendingID)
	if err != nil {
		return err
	}
	var resolved bool
	if targetKey != "" {
		var addrs *db.TargetAddresses
		if allowed {
			if addrs, err = i.resolveApprovedName(pendingID); err != nil {
				// The name does not exist or resolves to a blocked address: the
				// system closed the row as denied, and that is what the task hears.
				if !turbo && errors.Is(err, ErrAlreadyDecided) && (errors.Is(err, db.ErrTargetPinEmpty) || errors.Is(err, ErrTargetAddressBlocked)) {
					i.reportTargetDecision(pendingID, false)
				}
				return err
			}
		}
		if turbo {
			_, resolved, err = i.db.ResolveTargetRequestTurbo(pendingID, addrs)
		} else {
			_, resolved, err = i.db.ResolveTargetRequestWith(pendingID, allowed, approver, remoteAddr, addrs, grant)
		}
	} else if turbo {
		resolved, err = i.db.ResolveInterceptTurbo(pendingID)
	} else {
		resolved, err = i.db.ResolveInterceptBy(pendingID, status, action, reason, "human", approver, remoteAddr)
	}
	if errors.Is(err, db.ErrTargetGateDisabled) {
		// The click was turned into a system denial (no pin, no approver):
		// report it as already decided, with the reason, and never as a success.
		i.pending.resolve(pendingID, false)
		return fmt.Errorf("%w: %w", ErrAlreadyDecided, err)
	}
	if err != nil {
		return err
	}
	if !resolved {
		return ErrAlreadyDecided
	}
	i.pending.resolve(pendingID, allowed)
	// Turbo decides only for a call that is running; a human decision may
	// answer a call that returned approval_pending long ago.
	if targetKey != "" && !turbo {
		i.reportTargetDecision(pendingID, allowed)
	}
	return nil
}

// resolveApprovedName resolves the name of a target request the gate raised by
// name only, now that a human approved it, and returns the addresses to pin.
// It returns nil for any other request: those pin the addresses they display.
// A name the resolver says does not exist has nothing to pin, so no approval
// can ever complete it: the request is closed as denied by the system, with
// the lookup error as the reason, instead of holding the waiting call (#1196).
// Any other lookup failure, such as a timeout, is refused like a request
// without addresses and the request stays open, so it can be approved again,
// unless the name can never have an address (nameIsDead).
func (i *Interceptor) resolveApprovedName(pendingID int64) (*db.TargetAddresses, error) {
	detail, err := i.db.GetInterceptDetail(pendingID)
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
	res, err := i.resolve.lookup(context.Background(), t.Host, true)
	if err != nil && !nameIsDead(t.Host, err) {
		return nil, &UnresolvedNameError{Host: t.Host, Cause: err}
	}
	if err != nil {
		cause := err
		reason := fmt.Sprintf("%s did not resolve on approval (%v), so nothing was pinned",
			Target{Kind: t.Kind, Host: t.Host, Port: t.Port}, err)
		settled, err := i.settleTargetRequest(pendingID, "denied", reason)
		if err != nil {
			return nil, err
		}
		if !settled {
			// Another decision closed the row first: its reason stands, not ours.
			return nil, ErrAlreadyDecided
		}
		return nil, &UnresolvedNameError{Host: t.Host, Cause: cause, Closed: true}
	}
	// The addresses meet the asset block rules before anything is pinned, as
	// the gate matches every address it resolves. One blocked address refuses
	// the whole approval: a pin never holds a blocked address, and a partial
	// pin would cover a name that still answers it. A block is final in the
	// gate (it opens no request), so the request is closed as denied by the
	// system instead of left open for an approval that can never pin.
	ref, err := detailScope(detail)
	if err != nil {
		return nil, err
	}
	if why := i.closedToGuard(ref, res.ips); why != "" { // AutoAR: autoar_dead_name.go
		switch settled, err := i.settleTargetRequest(pendingID, "denied", t.Host+" cannot be reached, because "+why); {
		case err != nil:
			return nil, err
		case !settled:
			return nil, ErrAlreadyDecided
		}
		return nil, &ClosedNameError{Host: t.Host, Why: why}
	}
	rules, err := i.targets.BlockRules(ref)
	if err != nil {
		return nil, fmt.Errorf("the asset rules could not be read: %w", err)
	}
	ct := &checkedTarget{Target: Target{Kind: t.Kind, Host: t.Host, Port: t.Port}, ips: res.ips}
	if rule, hit := blockRule(rules, ct); hit {
		reason := fmt.Sprintf("%s resolved on approval to %s, and an asset rule blocks it, so nothing was pinned. %s",
			ct.Target, strings.Join(res.ips, ", "), rule.Reason())
		settled, err := i.settleTargetRequest(pendingID, "denied", reason)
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

// detailScope is the scope of a target request row.
func detailScope(d *db.InterceptDetail) (db.TargetScopeRef, error) {
	if d.TaskID != nil {
		id, err := strconv.ParseInt(*d.TaskID, 10, 64)
		if err != nil {
			return db.TargetScopeRef{}, fmt.Errorf("target request %d: task id %q: %w", d.ID, *d.TaskID, err)
		}
		return db.TargetScopeRef{TaskID: id}, nil
	}
	if d.ConversationID != nil {
		return db.TargetScopeRef{ConversationID: *d.ConversationID}, nil
	}
	return db.TargetScopeRef{}, fmt.Errorf("target request %d names no scope", d.ID)
}
