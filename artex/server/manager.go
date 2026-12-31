package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/enrich"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/jepa"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/scopeguard"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/traffic/rewrite"
	actool "github.com/Autumn-27/norma/tool"
)

// Task is one engagement: a description + goal + its own exploration store,
// sharing the process-wide asset store. ID is the PG task id as a string; ExpID
// is the exploration the task owns.
type Task struct {
	ID           string `json:"id"`
	ExpID        int64  `json:"exploration_id"`
	Name         string `json:"name"` // optional task name; empty = unnamed
	CategoryID   *int64 `json:"category_id,omitempty"`
	CategoryName string `json:"category_name,omitempty"`
	PinnedAt     int64  `json:"pinned_at,omitempty"`
	Description  string `json:"description"`
	Goal         string `json:"goal"`
	CreatedAt    int64  `json:"created_at"`
	CompletedAt  int64  `json:"completed_at,omitempty"` // unix seconds when a terminal state was reached; 0 = not finished
	Paused       bool   `json:"paused"`
	Queued       bool   `json:"queued"` // parked by the concurrency cap, waiting for a free slot to auto-start; true = not started yet
	// QueuedAt is an internal Unix-nanosecond ordering key. It is deliberately
	// finer than CreatedAt so several tasks enqueued in the same second retain
	// their real FIFO order.
	QueuedAt           int64   `json:"queued_at,omitempty"`
	QueueMode          string  `json:"queue_mode,omitempty"`
	ParentRef          string  `json:"parent_ref,omitempty"`     // parent task id (orchestration spawn record)
	LLMProfileID       *int64  `json:"llm_profile_id,omitempty"` // LLM profile to run this task's planner/worker; nil = use the globally active profile
	LLMProfileIDs      []int64 `json:"llm_profile_ids,omitempty"`
	ActiveLLMProfileID *int64  `json:"active_llm_profile_id,omitempty"`
	LLMChainRevision   int64   `json:"-"`
	LLMFailoverState   string  `json:"llm_failover_state,omitempty"`
	// LLMRotate (#85): per-intent round-robin over the task's LLM chain heads.
	LLMRotate         bool `json:"llm_rotate,omitempty"`
	rotateMu          sync.Mutex
	rotateNext        int
	LLMFailoverReason string  `json:"llm_failover_reason,omitempty"`
	SourceTaskIDs     []int64 `json:"source_task_ids,omitempty"`
	CompanyIDs        []int64 `json:"company_ids,omitempty"`
	// StartedBy and StartedByRole name the AutoAR user the task runs for. Set
	// before the task is published, never changed.
	StartedBy     string `json:"started_by,omitempty"`
	StartedByRole string `json:"started_by_role,omitempty"`
	// WorkerCount is how many workers it may have at once; 0 = the global setting.
	WorkerCount int    `json:"workers,omitempty"`
	PauseReason string `json:"pause_reason,omitempty"` // why the engine paused the task itself; "" when a person did
	Status      string `json:"status"`                 // persisted lifecycle status (done/failed/timeout are terminal; empty/other is derived from runtime state)
	// Task-level timeout (see docs/task-timeout-and-settle-design.md). DeadlineAt/FirstRunAt are unix seconds, 0 = unset/not yet run.
	TimeoutSeconds       int                    `json:"timeout_seconds"`
	PlanHeartbeatSeconds int                    `json:"plan_heartbeat_seconds"` // planner heartbeat trigger interval (seconds)
	PlanQuietMode        bool                   `json:"plan_quiet_mode"`        // planner quiet-mode switch (#86), editable mid-run
	CoverageEnabled      bool                   `json:"coverage_enabled"`       // asset coverage feature switch (fixed at creation, on by default)
	TaskMode             string                 `json:"task_mode"`              // "goal" (default), "coverage" (Active-SLAM frontier) or "ctf" (isolated lab)
	WorkerMemoryProfile  string                 `json:"worker_memory_profile"`  // immutable worker memory profile (standard|heavy)
	CoverageProfile      string                 `json:"coverage_profile,omitempty"`
	CoverageRiskClasses  []string               `json:"coverage_risk_classes,omitempty"`
	FirstRunAt           int64                  `json:"first_run_at,omitempty"`
	DeadlineAt           int64                  `json:"deadline_at,omitempty"`
	Store                *pgdb.ExplorationStore `json:"-"`
	Guard                *guard.Guard           `json:"-"`
	TargetGuard          *guard.Guard           `json:"-"` // planner and main-agent hooks: target gate only
	notify               chan struct{}
	mustPlan             atomic.Bool               // Notify ran since the last planning round started
	seedGrace            atomic.Pointer[seedGrace] // window of the last seed run, open or closed
	branches             atomic.Pointer[int]       // hypothesis_branches of the launch options once read, -1 = not set
	lifecycleMu          sync.RWMutex
	// lifecycleGen counts lifecycle commits (updateLifecycle calls). The
	// planner gate reads the persisted task row outside taskStateMu, then
	// re-acquires the lock and compares this generation before applying
	// the observation: any admission, pause or resume that committed in
	// between bumps it, and the stale read is discarded and retried
	// instead of reinstalling a stop the commit already lifted.
	lifecycleGen atomic.Uint64
	// A pause or completion invalidates admissions still probing the runner.
	// Edits to unrelated metadata must leave an in-flight request intact.
	stopGen atomic.Uint64
	// Publish with terminal status. A drained engine can still leave
	// background processes on the worker until Delete or Kill succeeds.
	terminalStopPending atomic.Bool
	// Protected by Server.concMu until a pause finishes cleanup and persistence.
	localPauseIncomplete bool
	// Only automatic parking may enqueue after a failed runner cleanup.
	// An explicit Pause must never turn into automatic admission.
	sandboxParkPending bool
	// Protected by Server.concMu. A task held behind the engine barrier
	// still needs a durable queue entry after a failed write.
	pendingQueueMode string
	// Mirrored-stop cleanup ownership. When a pause, queue hold or terminal
	// state is mirrored from the persisted row, installMirroredStopCleanup
	// stores a fresh ownership token in mirroredStopCleanupPending before
	// the engine barrier and the lifecycle commit publish the stop, so no
	// scheduler reader can observe either stop signal (slot free, FIFO
	// candidate) without the token store having happened. The token is
	// cleared only by a path that discharges or supersedes the cleanup
	// itself: the delayed cleanup callback carrying the token, operator
	// Pause, or an admission that ran Engine cleanup before starting the
	// successor. It is
	// deliberately not the lifecycle generation: a name or pin update
	// commits a generation but discharges nothing and starts no successor,
	// so it must not scope the pending cleanup out, and a callback whose
	// token was superseded (Pause discharged it, Resume re-queued, a new
	// chat turn started) must not kill the successor's processes.
	mirroredStopCleanupSeq     atomic.Uint64
	mirroredStopCleanupPending atomic.Uint64
	llmMu                      sync.RWMutex
	// targetGate is the task's opt-in to the approval gate for asset targets.
	// Atomic: it is switched through the API while tool calls read it.
	targetGate atomic.Bool
	// turbo is the task's Turbo mode: its approval requests are accepted
	// automatically while it is on. Atomic and separate from targetGate, which
	// it never changes; the database flag is the one a decision is checked
	// against (db.ResolveTargetRequestTurbo, db.ResolveInterceptTurbo).
	turbo       atomic.Bool
	asksRun     atomic.Bool            // AutoAR: the time of its open questions runs (endUnanswered)
	interceptor *intercept.Interceptor // owner of the target gate, handed to the scope

	assessmentIdentity config.AssessmentIdentity // assigned by the manager before publishing the task

	// pendingTriggers accumulates the concrete changes (worker done / finding) that
	// fired planning rounds since the last one consumed them. The debounce coalesces
	// a burst into one round, so several may pile up before drainTriggers() clears them.
	trigMu          sync.Mutex
	pendingTriggers []agent.TriggerEvent

	// planResets counts Engine.ResumePlanning calls (operator resumes). A
	// planning round that sees it change clears the recovery state its own
	// failure may have written after the reset did (Engine.plannerLoop).
	planResets atomic.Uint64
	nudges     atomic.Uint64 // AutoAR: wake-ups other than the end of a check (autoar_plan_pause.go)
	hostClaims hostClaims    // AutoAR (autoar_lease.go)
}

// taskLifecycleState is an internally consistent view of the mutable task
// lifecycle and inherited-scope context. Callers must use lifecycleSnapshot and
// updateLifecycle instead of reading or writing the corresponding Task fields
// directly after the task has been published by Manager.
type taskLifecycleState struct {
	PlanQuietMode  bool
	Name           string
	PinnedAt       int64
	Status         string
	Paused         bool
	Queued         bool
	QueuedAt       int64
	QueueMode      string
	PauseReason    string
	CompletedAt    int64
	FirstRunAt     int64
	DeadlineAt     int64
	TimeoutSeconds int
	SourceTaskIDs  []int64
	CompanyIDs     []int64
	CategoryID     *int64
	CategoryName   string
}

func (l taskLifecycleState) stopped() bool {
	return l.Paused || l.Status == "paused" || l.Queued || isTerminalStatus(l.Status)
}

// installMirroredStopCleanup records a pending mirrored-stop cleanup and
// returns its ownership token. The delayed cleanup callback carries the
// token and acts only while it is still the pending one.
func (t *Task) installMirroredStopCleanup() uint64 {
	token := t.mirroredStopCleanupSeq.Add(1)
	t.mirroredStopCleanupPending.Store(token)
	return token
}

// mirroredStopCleanupOwed reports whether a mirrored-stop cleanup is still
// pending. Readers must snapshot the lifecycle and the engine barrier
// first and load this last: the mirror stores the token before installing
// the barrier and committing the stopped lifecycle, so a snapshot that
// already shows either stop signal guarantees the token store happened.
func (t *Task) mirroredStopCleanupOwed() bool {
	return t.mirroredStopCleanupPending.Load() != 0
}

// dischargeMirroredStopCleanup clears the pending token when the cleanup
// that owned it has run.
func (t *Task) dischargeMirroredStopCleanup(token uint64) {
	if token != 0 {
		t.mirroredStopCleanupPending.CompareAndSwap(token, 0)
	}
}

// supersedeMirroredStopCleanup clears any pending token because the
// calling path discharged the cleanup itself (operator Pause, or an
// admission that ran Engine cleanup before starting the successor). A
// delayed callback carrying the old token then sees the mismatch and does
// not touch the successor run.
func (t *Task) supersedeMirroredStopCleanup() {
	t.mirroredStopCleanupPending.Store(0)
}

func (t *Task) lifecycleSnapshot() taskLifecycleState {
	if t == nil {
		return taskLifecycleState{}
	}
	t.lifecycleMu.RLock()
	defer t.lifecycleMu.RUnlock()
	return t.lifecycleSnapshotLocked()
}

// goalSnapshot and setGoal read and replace the goal under lifecycleMu: a
// retarget changes it while other requests list and search the tasks.
func (t *Task) goalSnapshot() string {
	t.lifecycleMu.RLock()
	defer t.lifecycleMu.RUnlock()
	return t.Goal
}

func (t *Task) setGoal(goal string) {
	t.lifecycleMu.Lock()
	defer t.lifecycleMu.Unlock()
	t.Goal = goal
}

// Read just the live switch without copying the lifecycle slices on each edge.
func (t *Task) planQuietMode() bool {
	t.lifecycleMu.RLock()
	defer t.lifecycleMu.RUnlock()
	return t.PlanQuietMode
}

func (t *Task) lifecycleSnapshotLocked() taskLifecycleState {
	return taskLifecycleState{
		PlanQuietMode:  t.PlanQuietMode,
		Name:           t.Name,
		PinnedAt:       t.PinnedAt,
		Status:         t.Status,
		Paused:         t.Paused,
		Queued:         t.Queued,
		QueuedAt:       t.QueuedAt,
		QueueMode:      t.QueueMode,
		PauseReason:    t.PauseReason,
		CompletedAt:    t.CompletedAt,
		FirstRunAt:     t.FirstRunAt,
		DeadlineAt:     t.DeadlineAt,
		TimeoutSeconds: t.TimeoutSeconds,
		SourceTaskIDs:  append([]int64(nil), t.SourceTaskIDs...),
		CompanyIDs:     append([]int64(nil), t.CompanyIDs...),
		CategoryID:     cloneInt64Ptr(t.CategoryID),
		CategoryName:   t.CategoryName,
	}
}

func (t *Task) updateLifecycle(update func(*taskLifecycleState)) {
	if t == nil || update == nil {
		return
	}
	t.lifecycleMu.Lock()
	state := t.lifecycleSnapshotLocked()
	update(&state)
	t.PlanQuietMode = state.PlanQuietMode
	t.Name = state.Name
	t.PinnedAt = state.PinnedAt
	if (!t.Paused && state.Paused) || (t.Status != state.Status && (state.Status == "paused" || isTerminalStatus(state.Status))) {
		t.stopGen.Add(1)
	}
	if t.isHeavy() && isTerminalStatus(t.Status) != isTerminalStatus(state.Status) {
		t.terminalStopPending.Store(isTerminalStatus(state.Status))
	}
	t.Status = state.Status
	t.Paused = state.Paused
	t.Queued = state.Queued
	t.QueuedAt = state.QueuedAt
	t.QueueMode = state.QueueMode
	t.PauseReason = state.PauseReason
	t.CompletedAt = state.CompletedAt
	t.FirstRunAt = state.FirstRunAt
	t.DeadlineAt = state.DeadlineAt
	t.TimeoutSeconds = state.TimeoutSeconds
	t.SourceTaskIDs = append(t.SourceTaskIDs[:0], state.SourceTaskIDs...)
	t.CompanyIDs = append(t.CompanyIDs[:0], state.CompanyIDs...)
	t.CategoryID = cloneInt64Ptr(state.CategoryID)
	t.CategoryName = state.CategoryName
	t.lifecycleGen.Add(1)
	t.lifecycleMu.Unlock()
}

type taskLLMState struct {
	Rotate         bool
	ProfileID      *int64
	ProfileIDs     []int64
	ActiveID       *int64
	ChainRevision  int64
	FailoverState  string
	FailoverReason string
}

func cloneInt64Ptr(value *int64) *int64 {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}

func (t *Task) llmStateSnapshot() taskLLMState {
	t.llmMu.RLock()
	defer t.llmMu.RUnlock()
	return taskLLMState{
		Rotate:         t.LLMRotate,
		ProfileID:      cloneInt64Ptr(t.LLMProfileID),
		ProfileIDs:     append(make([]int64, 0, len(t.LLMProfileIDs)), t.LLMProfileIDs...),
		ActiveID:       cloneInt64Ptr(t.ActiveLLMProfileID),
		ChainRevision:  t.LLMChainRevision,
		FailoverState:  t.LLMFailoverState,
		FailoverReason: t.LLMFailoverReason,
	}
}

// nextRotatedProfile returns the chain head for the NEXT claimed worker
// intent under per-intent rotation (#85): strict round-robin over the task's
// chain. The active head stays authoritative for every non-worker role and for
// failover ordering; rotation only distributes worker lanes across heads.
func (t *Task) nextRotatedProfile() (int64, bool) {
	t.llmMu.RLock()
	defer t.llmMu.RUnlock()
	t.rotateMu.Lock()
	defer t.rotateMu.Unlock()
	ids := t.LLMProfileIDs
	if !t.LLMRotate || len(ids) == 0 {
		return 0, false
	}
	pick := ids[t.rotateNext%len(ids)]
	t.rotateNext++
	return pick, true
}

func (t *Task) setLLMState(profileID, activeID *int64, profileIDs []int64, revision int64, state, reason string, rotate ...bool) bool {
	t.llmMu.Lock()
	defer t.llmMu.Unlock()
	if revision < t.LLMChainRevision {
		return false
	}
	if len(rotate) > 0 {
		t.LLMRotate = rotate[0]
	}
	t.LLMProfileID = cloneInt64Ptr(profileID)
	t.ActiveLLMProfileID = cloneInt64Ptr(activeID)
	t.LLMProfileIDs = append(t.LLMProfileIDs[:0], profileIDs...)
	t.LLMChainRevision = revision
	t.LLMFailoverState = state
	t.LLMFailoverReason = reason
	return true
}

// DeleteTaskOptions controls cleanup of data stored outside the task's own
// exploration graph. All options default to false for backward compatibility.
type DeleteTaskOptions struct {
	DeleteAssets     bool `json:"delete_assets"`
	DeleteTraffic    bool `json:"delete_traffic"`
	DeleteFiles      bool `json:"delete_files"`
	DeleteFindings   bool `json:"delete_findings"`
	DeleteLLMRecords bool `json:"delete_llm_records"`
}

// DeleteTaskResult makes destructive cleanup auditable to API callers.
type DeleteTaskResult struct {
	Deleted           string `json:"deleted"`
	AssetsDeleted     int64  `json:"assets_deleted"`
	AssetsDetached    int64  `json:"assets_detached"`
	TrafficDeleted    int64  `json:"traffic_deleted"`
	FilesDeleted      bool   `json:"files_deleted"`
	FindingsDeleted   int64  `json:"findings_deleted"`
	LLMRecordsDeleted int64  `json:"llm_records_deleted"`
	CleanupWarning    string `json:"cleanup_warning,omitempty"`
}

// Manager owns the PostgreSQL data source (asset graph + every task's exploration
// graph + config) and the in-memory set of task handles.
type Manager struct {
	dir         string
	pg          *pgdb.DB
	assets      *pgdb.AssetStore
	traffic     *traffic.Traffic       // process-wide recording proxy (may be nil)
	enrich      *enrich.Engine         // engine-side asset auto-completion (DNS/HTTP)
	interceptor *intercept.Interceptor // user-configured tool-call interception rules
	jepa        *jepaLink              // world model, nil while it is off (jepa.go); set once by NewManager
	stagnation  *stagnationLink        // traffic stagnation detector (stagnation.go); set once by NewManager
	oob         *oobLink               // opt-in task-scoped OOB callback listener (oob.go); nil while off
	engine      atomic.Pointer[Engine] // running engine, set by NewEngine

	taskUserAgents config.TaskUserAgents // existing tasks verified at startup

	// Capture-proxy rewrite rules: rewriteMu serializes reloads, rewriteSet is
	// the snapshot last compiled, rewriteErrors outlives the reloads.
	rewriteMu     sync.Mutex
	rewriteSet    atomic.Pointer[rewrite.Set]
	rewriteErrors rewrite.ErrorLog
	// Capture-proxy constrained Go tampering hooks (P4.2), behind ARTEX_TAMPER_HOOKS_ENABLED.
	hookMu       sync.Mutex
	hookSet      atomic.Pointer[traffic.HookSet]
	hookLoadErrs map[int64]string

	// createGate is a one-slot gate (not a sync.Mutex) serializing task creation
	// against LoadExisting. A creation writes its description while finalizing,
	// after the row is committed and before the task is published; a reload that
	// snapshots the table inside that window would publish a handle carrying the
	// pre-finalization description and keep returning it. Both hold the gate
	// around the snapshot and the publication, in the same order, so the window
	// cannot be observed. A channel rather than a mutex because a request waiting
	// here honors its own context: a client that goes away must not keep a
	// goroutine, and any company gate it holds, waiting for the current creation.
	createGateOnce sync.Once
	createGate     chan struct{}

	// companyMu is a one-slot gate (not a sync.Mutex) serializing task/company-scope
	// commits with live handle registration. A channel lets acquisition honor a
	// request's context deadline (lockCompanyCtx) so a slow company deletion cannot
	// hang task creation past its timeout. companyMuOnce builds it lazily so a
	// zero-value Manager (tests) still works.
	companyMu     chan struct{}
	companyMuOnce sync.Once
	// taskStateMu preserves commit order between PostgreSQL lifecycle writes and
	// their in-memory mirrors. lifecycleMu makes snapshots race-free, but without
	// this outer write lock an older request could commit first and publish last.
	// It is Manager-wide, so holders must keep their critical sections short and
	// bounded: a slow PostgreSQL call under it stalls every other task's Pause
	// and admission commits.
	taskStateMu sync.Mutex
	// sandboxLockMu guards sandboxLocks, a per-task lock registry shared by the
	// sandbox reaper, chat/engine admission, and task lifecycle operations. Keyed
	// by task id (not Task pointer) so DB-only/orphan tasks use the same lock as
	// loaded tasks.
	sandboxLockMu sync.Mutex
	sandboxLocks  map[string]*taskSandboxLock
	mu            sync.RWMutex
	tasks         map[string]*Task
	active        string
	trafficOn     bool // traffic capture switch (defaultTrafficCapture; settings.traffic_capture)
	llmRecOn      bool // LLM recording switch (off by default; settings.llm_record)
	// Web search switch and source (off by default; settings.web_search_*). brave-free needs braveKey; tavily needs tavilyKey;
	// keenable works keyless or with keenableKey.
	// webSearchProxy is a separate egress proxy (http/https/socks5), unrelated to the MITM proxy that records traffic.
	webSearchOn      bool
	webSearchBackend string
	braveKey         string
	tavilyKey        string
	keenableKey      string
	webSearchProxy   string
	// globalProxy is the egress proxy all target traffic routes through
	// (http/https/socks5, optional user:pass). Empty = direct. When traffic
	// capture is on it becomes the MITM's upstream; when capture is off it is
	// injected into agent bash env / WebFetch directly. See ProxyAddr.
	globalProxy string
	// globalProxyMu serializes each global proxy write from its store write
	// through its apply (in memory, recorder, browser MCP), so the stored
	// value, the active pool entry and what is applied all come from the same
	// write. saveSettings holds it for every settings save, for the same reason.
	// Never held with mu by the caller: apply takes mu itself.
	globalProxyMu sync.Mutex

	// onTerminal is notified after a task transitions into a terminal status
	// (SetTaskStatus / won SetTaskStatusGuarded). Guarded by mu.
	onTerminal func(taskID string)
}

// SetTerminalHook registers a callback fired whenever a task reaches a terminal
// status (done, failed, timeout). The callback must be non-blocking.
func (m *Manager) SetTerminalHook(fn func(taskID string)) {
	m.mu.Lock()
	m.onTerminal = fn
	m.mu.Unlock()
}

func (m *Manager) notifyTerminal(taskID string) {
	m.mu.Lock()
	fn := m.onTerminal
	m.mu.Unlock()
	if fn != nil {
		fn(taskID)
	}
}

// Settings keys the UI toggles at runtime.
const (
	settingTrafficCapture      = "traffic_capture"
	settingAgentTrafficBinding = "agent_traffic_binding"
	settingWebSearchOn         = "web_search_enabled"
	settingWebSearchBackend    = "web_search_backend"
	settingBraveKey            = "brave_search_api_key"
	settingTavilyKey           = "tavily_search_api_key"
	settingKeenableKey         = "keenable_search_api_key"
	settingWebSearchProxy      = "web_search_proxy"
	// settingGlobalProxy is the global egress proxy for all target traffic
	// (http/https/socks5). Empty = direct. Distinct from web_search_proxy (which
	// only routes the search backend) and the per-profile LLM proxy.
	settingGlobalProxy = pgdb.GlobalProxySetting
	settingWorkers     = "workers"
	settingLLMRecord   = "llm_record"
	// LLM failover (round-robin). Off by default — when on, an agent on the "globally
	// active profile" switches to the next profile automatically when the current one is
	// unavailable (out of credit/dead key/rate limit/service error).
	// settingLLMPoolBindFallback only matters while failover is on: off by default, an agent/task explicitly bound to a profile uses only it and fails hard; on, a failing bound profile falls back to the chain.
	settingLLMPoolOn           = "llm_pool_enabled"
	settingLLMPoolBindFallback = "llm_pool_bind_fallback"
	// Task concurrency cap: switch + limit. Off by default; when on the default limit is 5 (see defaultConcurrencyLimit).
	settingConcurrencyOn    = "task_concurrency_enabled"
	settingConcurrencyLimit = "task_concurrency_limit"
	// Experimental: noa model-driven context compaction (norma v0.4.0). Off by default —
	// when on, the four agent kinds wired into the platform (planner/worker/main
	// agent/chat) have context compaction taken over by noa, replacing the built-in compaction. Read once per run; toggling affects only runs started afterwards.
	settingNoaCompaction = "noa_compaction"
	// Target noise profile (off|quiet|balanced|aggressive). When stored it wins over
	// ARTEX_NOISE_PROFILE, which stays the fallback; applied at startup and on PUT.
	settingNoiseProfile = "noise_profile"
	// settingTriageProfile names an llm_profiles row that serves the decision-model
	// (/v1/systemone) contract: the triage client for closed-list judgements such as
	// the duplicate check in report_finding. Empty or 0 = triage off (main model
	// decides, exactly as before). See server/triage.go.
	settingTriageProfile = "triage_profile_id"
	// settingTriageMinConfidence is the suppression threshold for a duplicate answer
	// (0..1, empty = 0.5). Confidence on true duplicates moves with the question's
	// width, so this is a knob rather than a constant.
	settingTriageMinConfidence = "triage_min_confidence"
	// defaultWebSearchBackend is used when web search is on but no backend was picked.
	defaultWebSearchBackend = "ddgs"
	// deepSeekWebSearchBackend borrows the active LLM profile instead of its own
	// key, so it only works on an anthropic-format profile pointed at DeepSeek.
	deepSeekWebSearchBackend = "deepseek"
	// defaultWorkers is the concurrent work-agent count when the setting is unset.
	defaultWorkers = 3
	// defaultConcurrencyLimit is the simultaneous-running-task cap when the feature
	// is enabled but no explicit limit was saved.
	defaultConcurrencyLimit = 5
)

var heavyConcurrencyWarnOnce sync.Once

// Values of the two evidence settings while no value is saved. An HTTP finding
// proves a goal only with captured traffic bound to it (prove_goal, the S1
// verification of a finding), so an installation records traffic and lets agents
// bind it unless the operator turns either off. Every reader of a missing value
// uses these constants, so the settings page, the tools and the prompts agree.
const (
	defaultTrafficCapture      = true
	defaultAgentTrafficBinding = true
)

// ConcurrencyLimit returns whether the simultaneous-running-task cap is enabled and
// its limit (default 5 when enabled but unset). limit is always >=1 when enabled.
func (m *Manager) ConcurrencyLimit() (enabled bool, limit int) {
	on, _, _ := m.pg.GetSetting(settingConcurrencyOn)
	if strings.TrimSpace(on) != "true" {
		return false, 0
	}
	limit = defaultConcurrencyLimit
	if v, ok, _ := m.pg.GetSetting(settingConcurrencyLimit); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 1 {
			limit = n
		}
	}
	return true, limit
}

// HeavyConcurrencyLimit returns the optional cap on simultaneously running heavy
// worker-memory tasks. Zero disables the independent cap.
func (m *Manager) HeavyConcurrencyLimit() int {
	raw := strings.TrimSpace(os.Getenv("ARTEX_HEAVY_TASK_CONCURRENCY"))
	if raw == "" {
		return 0
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 || n > 100 {
		heavyConcurrencyWarnOnce.Do(func() {
			log.Printf("[concurrency] ignoring invalid ARTEX_HEAVY_TASK_CONCURRENCY=%q (want 0..100)", raw)
		})
		return 0
	}
	return n
}

// SetConcurrency persists the running-task concurrency cap. limit<1 becomes defaultConcurrencyLimit.
func (m *Manager) SetConcurrency(enabled bool, limit int) error {
	_, err := m.saveSettings(context.Background(), settingsUpdate{concurrencyOn: &enabled, concurrencyLimit: &limit})
	return err
}

// Workers returns the configured concurrent work-agent count (default 3). Read
// per-task at engine.Run, so a change applies to tasks started afterwards.
func (m *Manager) Workers() int {
	v, ok, err := m.pg.GetSetting(settingWorkers)
	if err != nil || !ok {
		return defaultWorkers
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n <= 0 {
		return defaultWorkers
	}
	return n
}

// taskWorkers is how many workers t may have at once: its own number, else the setting.
func (m *Manager) taskWorkers(t *Task) int {
	if t.WorkerCount > 0 {
		return t.WorkerCount
	}
	return m.Workers()
}

// SetWorkers persists the concurrent work-agent count. Values <=0 are rejected.
func (m *Manager) SetWorkers(n int) error {
	if n <= 0 {
		return fmt.Errorf("workers must be >0")
	}
	return m.pg.SetSetting(settingWorkers, strconv.Itoa(n))
}

// Enrich returns the asset auto-completion engine (may be nil if init failed).
func (m *Manager) Enrich() *enrich.Engine { return m.enrich }

// NewManager connects to PostgreSQL and, if proxyAddr is non-empty, starts the
// traffic-recording proxy. PostgreSQL is required (it is the single data source).
func NewManager(dir, proxyAddr string) (*Manager, error) {
	// Before any agent or tool exists (datadir_private.go).
	disableNormaRipgrepInstall()
	cfg, err := config.Load()
	if err != nil {
		return nil, err
	}
	// An ARTEX_JEPA_* value that cannot be read stops the start, like any other
	// configuration error. Everything else about the world model fails open.
	jepaCfg, err := jepa.FromEnv()
	if err != nil {
		return nil, err
	}
	// Resolve the data dir to an ABSOLUTE path up front. Every data path derives
	// from it — notably the MITM CA cert, whose path is injected into worker shells
	// (SSL_CERT_FILE/CURL_CA_BUNDLE) and read by WebFetch. A relative path (the
	// default is "./data" under `go run`) only resolves when the current working
	// directory happens to match, so curl/WebFetch in a different CWD fail to load
	// the CA → TLS to the proxy breaks (curl 000 / EOF). Absolute makes it CWD-proof.
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	// cmd/artex runs this before the isolation self-test and fails the start on
	// an error unless the operator opts out (ARTEX_ALLOW_UNISOLATED=1), as for the
	// key directory. Here it covers every other way a Manager is built, and only
	// logs: the start decision is made there.
	if err := LockDownPrivateDataDirs(dir); err != nil {
		log.Printf("[data] keep transcripts and noa owner-only: %v", err)
	}
	dsn, source, err := pgdb.DSN()
	if err != nil {
		return nil, err
	}
	log.Printf("[pg] database config source: %s", source)
	pg, err := pgdb.Open(dsn)
	if err != nil {
		return nil, err
	}
	// Reject deferred activation: a configured ID that does not exist at startup
	// must not start tagging requests if a task is assigned that ID later.
	for taskID := range cfg.TaskUserAgents {
		id, _ := strconv.ParseInt(taskID, 10, 64) // validated when the config was loaded
		task, err := pg.GetTask(id)
		if err != nil {
			pg.Close()
			return nil, fmt.Errorf("check task_user_agents task ID %s: %w", taskID, err)
		}
		if task == nil {
			log.Printf("[config] task_user_agents task ID %s is unavailable, ignoring its entry", taskID)
			delete(cfg.TaskUserAgents, taskID)
		}
	}
	// Before anything reads a stored secret: load the key, encrypt legacy plaintext.
	if err := pg.InitSecrets(config.KeyDir()); err != nil {
		pg.Close()
		return nil, fmt.Errorf("secrets at rest: %w", err)
	}
	if err := pg.RecoverFindingRetests(); err != nil {
		pg.Close()
		return nil, fmt.Errorf("recover finding retests: %w", err)
	}
	egress.SetProfile(startupNoiseProfile(pg))
	if err := pg.EnsureLLMRecordsTable(); err != nil {
		log.Printf("[llmrec] create table: %v", err)
	}
	if err := pg.EnsureLLMUsageTable(); err != nil {
		log.Printf("[llmusage] create table: %v", err)
	}
	// Before any task runs: settle the file staging of a deletion that did not
	// finish. What cannot be settled stays staged and is reported.
	if err := recoverTaskFileStages(dir, func(id int64) (bool, error) {
		task, err := pg.GetTask(id)
		return task != nil, err
	}); err != nil {
		log.Printf("[task-delete] recover file staging: %v", err)
	}
	m := &Manager{
		dir: dir, pg: pg, assets: pg.Assets(), tasks: map[string]*Task{}, interceptor: intercept.New(pg),
		taskUserAgents: cfg.TaskUserAgents,
	}
	// Load the global egress proxy before starting listeners so a read error
	// fails closed instead of silently serving direct egress.
	if err := m.loadGlobalProxy(pg); err != nil {
		_ = pg.Close()
		return nil, err
	}
	// Behind any proxy in the path (the recording proxy, the global egress proxy,
	// or a custom tool's own proxy) the proxy chooses the address, so a target
	// approval is name-only.
	m.interceptor.SetUpstreamProxyCheck(func() bool { return m.ProxyAddr() != "" })
	m.interceptor.SetToolProxyCheck(m.toolUsesProxy)
	// The platform's own endpoints need no target approval.
	m.interceptor.SetDerivedExemptionsContext(m.targetGateEndpointsContext)
	// Platform endpoints exempt only for worker commands (e.g. configured ADB
	// device endpoints), never for direct panel connections or task_scope.
	m.interceptor.SetWorkerCommandExemptions(m.workerCommandGateEndpoints)
	if proxyAddr != "" {
		tr, err := traffic.Open(filepath.Join(dir, "traffic"), proxyAddr)
		if err != nil {
			log.Printf("[traffic] disabled: %v", err)
		} else {
			err = tr.RecoverHostDeleteStages(func(archiveID int64, taskID int64) (bool, error) {
				if archiveID <= 0 || taskID <= 0 {
					return false, errors.New("archived traffic staging log is missing archive or task ID")
				}
				archive, archErr := pg.GetTaskArchive(archiveID)
				if archErr != nil {
					return false, archErr
				}
				if archive == nil || archive.TaskID != taskID || archive.ArchivePath == "" || archive.SHA256 == "" {
					return false, nil
				}
				task, taskErr := pg.GetTask(taskID)
				if taskErr != nil {
					return false, taskErr
				}
				// Committed archives hide the task from GetTask while recording
				// the stored archive path and checksum. A restored task is visible
				// again and needs any leftover staged traffic put back.
				return task == nil, nil
			})
			if err != nil {
				_ = tr.Close()
				_ = pg.Close()
				return nil, fmt.Errorf("recover traffic delete staging: %w", err)
			}
		}
		if tr != nil {
			m.traffic = tr
			pg.SetDecoyTrafficChecker(tr.SuspectedDecoys)
			m.reloadRewriteRules() // in place before the proxy accepts a connection
			m.reloadTamperHooks()  // opt-in behind ARTEX_TAMPER_HOOKS_ENABLED=1
			if err := m.traffic.SetUpstreamProxy(m.globalProxy); err != nil {
				// Neither the stored value nor err (which quotes it) is logged: both
				// can carry the proxy credentials.
				log.Printf("[proxy] global proxy %q invalid, ignored; set it again in Settings (shown without credentials, empty when it cannot be parsed)", proxyWithoutCredentials(m.globalProxy))
			}
			if scfg, ok := traffic.SOCKS5ConfigFromEnv(); ok {
				scfg.DialContext = m.interceptor.DialSOCKS5
				scfg.ResolveUDP4 = m.interceptor.ResolveUDP4
				if bound, serr := tr.StartSOCKS5(scfg); serr != nil {
					log.Printf("[traffic/socks5] disabled: %v", serr)
				} else if scfg.EnableUDP {
					log.Printf("[traffic/socks5] opt-in SOCKS5 CONNECT + UDP ASSOCIATE listener on %s", bound)
				} else {
					log.Printf("[traffic/socks5] opt-in SOCKS5 CONNECT listener on %s", bound)
				}
			}
			if tcfg, ok := traffic.TransparentTCPConfigFromEnv(); ok {
				tcfg.DialContext = m.interceptor.DialSOCKS5
				if bound, terr := tr.StartTransparentTCP(tcfg); terr != nil {
					log.Printf("[traffic/transparent] disabled: %v", terr)
				} else {
					log.Printf("[traffic/transparent] opt-in transparent TCP listener on %s (Linux IPv4 SO_ORIGINAL_DST)", bound)
				}
			}
			// In sandbox required mode WebFetch and the http tools dial this
			// proxy while capture is on: the sandbox dialer opens this exact
			// address as a proxy hop instead of checking it as a target, and
			// pins the connection so the proxy's own dial of the target is
			// made by the task egress policy.
			agent.SetSandboxRecordingProxy(tr.ProxyAddr(), tr.PinUpstream)
			agent.SetRecordingProxyTaskURL(tr.TaskProxyURL)
			agent.SetRecordingProxyPanelURL(tr.PanelProxyURL)
			go func() {
				log.Printf("[traffic] recording proxy on %s (set HTTP_PROXY=%s + trust _ca CA)", proxyAddr, tr.ProxyAddr())
				if err := tr.Start(); err != nil && !errors.Is(err, http.ErrServerClosed) {
					log.Printf("[traffic] proxy stopped: %v", err)
				}
			}()
		}
	}
	// Asset auto-completion engine (§5): HTTP probes routed through the recording
	// proxy (via m.ProxyAddr, which honors the traffic-capture toggle).
	m.trafficOn = boolSettingOrFailClosed(pg, settingTrafficCapture, defaultTrafficCapture)
	if m.traffic != nil {
		m.traffic.BashLoopGuard().SetCaptureEnabled(m.trafficOn)
		m.traffic.SetTaskLogins(taskLogins(pg))
		m.traffic.SetRelaxedTasks(m.ctfTask)
		m.traffic.SetPolicyStart(m.constraintPolicyStart)
	}
	m.initOOB()
	// LLM recording switch (off by default). The recorder reads this flag on every call.
	m.llmRecOn = pg.GetBool(settingLLMRecord, false)
	// Load persisted web-search config (default: off, ddgs).
	m.webSearchOn = pg.GetBool(settingWebSearchOn, false)
	if v, ok, _ := pg.GetSetting(settingWebSearchBackend); ok && v != "" {
		m.webSearchBackend = v
	} else {
		m.webSearchBackend = defaultWebSearchBackend
	}
	if v, ok, _ := pg.GetSetting(settingBraveKey); ok {
		m.braveKey = v
	}
	if v, ok, _ := pg.GetSetting(settingTavilyKey); ok {
		m.tavilyKey = v
	}
	if v, ok, _ := pg.GetSetting(settingKeenableKey); ok {
		m.keenableKey = v
	}
	if v, ok, _ := pg.GetSetting(settingWebSearchProxy); ok {
		m.webSearchProxy = v
	}
	m.enrich = enrich.New(m.assets, m.PanelProxyAddr, 4)
	// Panel-side asset probes are agent-triggered: while the sandbox is required,
	// they leave through the task's sandbox egress policy, as WebFetch and custom
	// HTTP tools do, instead of the recording proxy that has no destination check.
	m.enrich.SetSandboxPolicy(func(ctx context.Context) *sandbox.EgressPolicy {
		if !agent.EgressEnforced() {
			return nil
		}
		return agent.SandboxEgressPolicy(ctx)
	})
	// Reconcile the seeded browser MCP with the persisted capture state, so a
	// restart with capture already on keeps Playwright routed through the proxy.
	m.syncBrowserMCPProxy()
	m.startJepa(jepaCfg)
	m.startStagnation()
	return m, nil
}

// TrafficEnabled reports whether traffic capture is on (defaultTrafficCapture
// while no value is saved). When off, no proxy/traffic tools/prompt are injected
// into agents (nothing is recorded).
func (m *Manager) TrafficEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.trafficOn
}

func (m *Manager) constraintPolicyStart(taskID string) pgdb.ConstraintPolicySnapshot {
	if task, ok := m.Task(taskID); ok && task.Store != nil {
		return task.Store.ConstraintStartSnapshot()
	}
	return pgdb.ConstraintPolicySnapshot{}
}

// SetTrafficEnabled persists and applies the traffic-capture toggle. Callers must
// rebuild the agents (applyLLM) afterwards so the new proxy/tools/prompt take hold.
// browserSync reports the browser MCP step as globalProxyApply does; the flag
// is saved even when that step failed.
func (m *Manager) SetTrafficEnabled(on bool) (browserSync string, err error) {
	return m.saveSettings(context.Background(), settingsUpdate{trafficCapture: &on})
}

// LLMRecordEnabled reports whether LLM request/response recording is on
// (off by default; settings.llm_record). The recorder consults this per call, so the
// toggle takes effect immediately without rebuilding agents.
func (m *Manager) LLMRecordEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.llmRecOn
}

// NoaCompactionEnabled reports whether the experimental noa context-compression
// mechanism is on (off by default; settings.noa_compaction). Read per agent run via the
// injected resolver, so a toggle takes effect on the next run without rebuild.
func (m *Manager) NoaCompactionEnabled() bool {
	return m.pg.GetBool(settingNoaCompaction, false)
}

// LLMPoolEnabled reports whether LLM failover ("round-robin") is on (off by default;
// settings.llm_pool_enabled). Read when the provider chain is built (applyLLM),
// so a change requires a rebuild — putSettings does that.
func (m *Manager) LLMPoolEnabled() bool {
	if m.pg == nil {
		return false
	}
	return m.pg.GetBool(settingLLMPoolOn, false)
}

// SetLLMPoolEnabled persists the failover toggle. Callers rebuild agents
// (applyLLM) afterwards so it takes effect.
func (m *Manager) SetLLMPoolEnabled(on bool) error { return m.pg.SetBool(settingLLMPoolOn, on) }

// LLMPoolBindFallback reports whether an agent/task that is BOUND to a specific
// profile still falls back to the chain when that profile fails (off by default: binding is
// exclusive and fails hard). Only meaningful while LLMPoolEnabled.
func (m *Manager) LLMPoolBindFallback() bool {
	if m.pg == nil {
		return false
	}
	return m.pg.GetBool(settingLLMPoolBindFallback, false)
}

// WebSearch returns the current web-search config: whether it is enabled, the
// backend ("ddgs" | "brave-free" | "tavily" | "keenable" | "deepseek"), the
// Brave, Tavily and Keenable API keys (each empty unless set), and the
// dedicated egress proxy (empty = direct). The Keenable key is optional: empty
// selects the keyless public endpoint.
func (m *Manager) WebSearch() (on bool, backend, braveKey, tavilyKey, keenableKey, proxy string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	backend = m.webSearchBackend
	if backend == "" {
		backend = defaultWebSearchBackend
	}
	return m.webSearchOn, backend, m.braveKey, m.tavilyKey, m.keenableKey, m.webSearchProxy
}

// WebSearchOpts returns the config as the agent-package struct the server pushes
// into each agent. Disabled when off, or when a keyed backend is selected without
// its key (so a half-configured backend never silently drops the tool at session build).
func (m *Manager) WebSearchOpts() agent.WebSearchOpts {
	on, backend, braveKey, tavilyKey, keenableKey, proxy := m.WebSearch()
	if on && backend == "brave-free" && strings.TrimSpace(braveKey) == "" {
		on = false
	}
	if on && backend == "tavily" && strings.TrimSpace(tavilyKey) == "" {
		on = false
	}
	o := agent.WebSearchOpts{Enabled: on, Backend: backend, BraveKey: braveKey, TavilyKey: tavilyKey, KeenableKey: keenableKey, Proxy: proxy}
	if backend == deepSeekWebSearchBackend {
		o.DeepSeekBaseURL, o.DeepSeekAPIKey, o.DeepSeekModel = m.deepSeekSearchCreds()
	}
	return o
}

// deepSeekSearchCreds resolves the credentials the "deepseek" search backend
// borrows from the active LLM profile (it has no key of its own). Whether that
// profile can actually drive server-side search — DeepSeek exposes it only on
// the Anthropic-format endpoint — is deliberately NOT validated here: the UI
// states the requirement and the user decides. A profile that can't serve it
// simply fails at search time (or at the settings page's Test button), which is
// the same feedback every other backend gives for a bad key.
func (m *Manager) deepSeekSearchCreds() (baseURL, apiKey, model string) {
	p, err := m.pg.ActiveProfile()
	if err != nil || p == nil {
		return "", "", ""
	}
	return p.BaseURL, p.APIKey, p.Model
}

// SetWebSearch persists and applies the web-search settings. braveKey, tavilyKey,
// keenableKey and proxy are each left untouched when nil (so toggling the switch
// doesn't wipe a saved key/proxy; pass a pointer to "" to clear). Callers must
// rebuild agents (applyLLM) afterwards so the settings take effect.
func (m *Manager) SetWebSearch(on bool, backend string, braveKey, tavilyKey, keenableKey, proxy *string) error {
	_, err := m.saveSettings(context.Background(), settingsUpdate{
		webSearchOn: &on, webSearchBackend: &backend,
		braveKey: braveKey, tavilyKey: tavilyKey, keenableKey: keenableKey, webSearchProxy: proxy,
	})
	return err
}

// settingsUpdate is one settings save. values and the concurrency fields are
// rows without an in-memory copy; each other field is saved and then applied.
// nil = unchanged: the row is not written, so a concurrent save of it is kept.
type settingsUpdate struct {
	values           map[string]string
	concurrencyOn    *bool
	concurrencyLimit *int
	noise            *egress.Profile
	llmRecord        *bool
	trafficCapture   *bool
	globalProxy      *string // validated by the caller, see SetGlobalProxy
	webSearchOn      *bool
	webSearchBackend *string
	braveKey         *string
	tavilyKey        *string
	keenableKey      *string
	webSearchProxy   *string
}

// settingsBeforeSaveLockHook is an optional test hook invoked in saveSettings
// right before it takes globalProxyMu, allowing deterministic tests of
// overlapping saves (always nil in production).
var settingsBeforeSaveLockHook func()

// saveSettings writes u in one transaction and applies it in memory only once
// that is committed: a failed write changes neither. browserSync is the
// browser MCP step of a capture or global proxy change, "" without one.
func (m *Manager) saveSettings(ctx context.Context, u settingsUpdate) (browserSync string, err error) {
	values := map[string]string{}
	maps.Copy(values, u.values)
	if u.noise != nil {
		values[settingNoiseProfile] = u.noise.Name
	}
	for key, v := range map[string]*bool{
		settingLLMRecord: u.llmRecord, settingTrafficCapture: u.trafficCapture, settingWebSearchOn: u.webSearchOn,
		settingConcurrencyOn: u.concurrencyOn,
	} {
		if v != nil {
			values[key] = strconv.FormatBool(*v)
		}
	}
	if u.concurrencyLimit != nil {
		limit := *u.concurrencyLimit
		if limit < 1 {
			limit = defaultConcurrencyLimit
		}
		values[settingConcurrencyLimit] = strconv.Itoa(limit)
	}
	if u.webSearchBackend != nil {
		backend := strings.TrimSpace(*u.webSearchBackend)
		if backend == "" {
			backend = defaultWebSearchBackend
		}
		u.webSearchBackend = &backend
	}
	if u.webSearchProxy != nil {
		proxy := strings.TrimSpace(*u.webSearchProxy)
		u.webSearchProxy = &proxy
	}
	for key, v := range map[string]*string{
		settingWebSearchBackend: u.webSearchBackend, settingBraveKey: u.braveKey, settingTavilyKey: u.tavilyKey,
		settingKeenableKey: u.keenableKey, settingWebSearchProxy: u.webSearchProxy,
	} {
		if v != nil {
			values[key] = *v
		}
	}

	if settingsBeforeSaveLockHook != nil {
		settingsBeforeSaveLockHook()
	}
	m.globalProxyMu.Lock()
	defer m.globalProxyMu.Unlock()
	// A client that goes away must not leave a committed write unapplied.
	if err := m.pg.SaveSettings(context.WithoutCancel(ctx), values, u.globalProxy); err != nil {
		return "", err
	}
	if u.noise != nil {
		egress.SetProfile(*u.noise)
	}
	m.mu.Lock()
	setIfPresent(&m.llmRecOn, u.llmRecord)
	setIfPresent(&m.trafficOn, u.trafficCapture)
	if u.trafficCapture != nil && m.traffic != nil {
		m.traffic.BashLoopGuard().SetCaptureEnabled(*u.trafficCapture)
	}
	setIfPresent(&m.webSearchOn, u.webSearchOn)
	setIfPresent(&m.webSearchBackend, u.webSearchBackend)
	setIfPresent(&m.braveKey, u.braveKey)
	setIfPresent(&m.tavilyKey, u.tavilyKey)
	setIfPresent(&m.keenableKey, u.keenableKey)
	setIfPresent(&m.webSearchProxy, u.webSearchProxy)
	m.mu.Unlock()
	// The browser MCP sync must run after the capture flag flip above, since
	// ProxyAddr/ProxyCACert honor it. putSettings rebuilds agents next (applyLLM),
	// which re-spawns the MCP with the new args/env.
	if u.globalProxy != nil {
		st := m.applyGlobalProxy(*u.globalProxy)
		if st.Recorder == applyFailed {
			return st.BrowserSync, errors.New("the global proxy was saved but the recording proxy did not take it")
		}
		return st.BrowserSync, nil
	}
	if u.trafficCapture != nil {
		return browserSyncResult(m.syncBrowserMCPProxy()), nil
	}
	return "", nil
}

func setIfPresent[T any](dst, v *T) {
	if v != nil {
		*dst = *v
	}
}

// browserMCPName is the seeded Playwright MCP whose proxy args + CA env are kept
// in sync with the traffic-capture toggle.
const browserMCPName = "browser"

// syncBrowserMCPProxy reconciles the seeded browser MCP's proxy args + CA env with
// the current traffic-capture state: capture on → route Playwright through the
// recording proxy (--proxy-server) and trust its MITM CA (NODE_EXTRA_CA_CERTS);
// capture off → strip both. Idempotent, and a no-op if the user deleted/renamed the
// MCP. Must be called WITHOUT m.mu held (ProxyAddr/ProxyCACert take the lock).
// It saves the row's configuration only: a running browser takes it when it
// is restarted. synced is false when there is no browser MCP row to update;
// err is the error it logged.
func (m *Manager) syncBrowserMCPProxy() (synced bool, err error) {
	servers, err := m.pg.ListMCP()
	if err != nil {
		log.Printf("[mcp] browser proxy sync: failed to read MCP list: %v", err)
		return false, err
	}
	var srv *pgdb.MCPServer
	for _, s := range servers {
		if s.Name == browserMCPName {
			srv = s
			break
		}
	}
	if srv == nil {
		return false, nil // user removed/renamed it — leave it alone
	}

	// "" when capture is off and no global proxy is set. The global proxy can
	// carry user:password; the row is listed by GET /api/mcp and the address is
	// logged below, so the credentials are left out of both.
	proxy := proxyWithoutCredentials(m.ProxyAddr())
	cert := m.ProxyCACert() // "" when capture off

	args := stripProxyArgs(decodeStrSlice(srv.Args))
	env := decodeStrMap(srv.Env)
	delete(env, "NODE_EXTRA_CA_CERTS")
	if proxy != "" {
		args = append(args, "--proxy-server", proxy)
		if cert != "" {
			env["NODE_EXTRA_CA_CERTS"] = cert
		}
	}
	srv.Args = encodeJSON(args)
	srv.Env = encodeJSON(env)
	if _, err := m.pg.SaveMCP(srv); err != nil {
		log.Printf("[mcp] browser proxy sync failed: %v", err)
		return false, err
	}
	if proxy != "" {
		log.Printf("[mcp] browser MCP now has the capture proxy %s attached (CA %s)", proxy, cert)
	} else {
		log.Printf("[mcp] browser MCP capture proxy configuration removed")
	}
	return true, nil
}

// browserSyncResult turns a syncBrowserMCPProxy outcome into an apply step.
func browserSyncResult(synced bool, err error) string {
	switch {
	case err != nil:
		return applyFailed
	case !synced:
		return applySkipped
	}
	return applyOK
}

// proxyWithoutCredentials returns a proxy URL without its user:password, for
// log lines and stored rows. An address that does not parse is returned as "":
// its credentials cannot be told apart from the rest.
func proxyWithoutCredentials(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return ""
	}
	u.User = nil
	return u.String()
}

// stripProxyArgs removes any --proxy-server/--proxy-bypass flags (both "--flag val"
// and "--flag=val" forms) so they can be re-added cleanly from current state,
// without mutating the input slice.
func stripProxyArgs(args []string) []string {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--proxy-server" || a == "--proxy-bypass" {
			i++ // skip the following value too
			continue
		}
		if strings.HasPrefix(a, "--proxy-server=") || strings.HasPrefix(a, "--proxy-bypass=") {
			continue
		}
		out = append(out, a)
	}
	return out
}

func decodeStrSlice(raw json.RawMessage) []string {
	var out []string
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

func decodeStrMap(raw json.RawMessage) map[string]string {
	out := map[string]string{}
	if len(raw) == 0 {
		return out
	}
	if err := json.Unmarshal(raw, &out); err != nil || out == nil {
		// JSON null unmarshals into a nil map. Callers write env["k"]=v.
		return map[string]string{}
	}
	return out
}

func encodeJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return b
}

// HostTools are runtime host-provided tools added to EVERY agent's base list (via
// ToolAugment); the tools table then filters them per-agent binding. Currently the
// traffic tools, gated by the global capture switch: empty when capture is off, so
// no agent gets traffic_search/traffic_get regardless of binding.
func (m *Manager) HostTools() []actool.CoreTool {
	if m.traffic == nil || !m.TrafficEnabled() {
		return nil
	}
	return m.traffic.ScopedTools(findingCallerTaskIDs)
}

func (m *Manager) Assets() *pgdb.AssetStore  { return m.assets }
func (m *Manager) PG() *pgdb.DB              { return m.pg }
func (m *Manager) Traffic() *traffic.Traffic { return m.traffic }

// ProxyAddr returns the egress proxy address agents route target traffic through:
//   - capture ON  → the recording MITM proxy (which itself exits via the global
//     proxy when one is set); agents also get its CA (see ProxyCACert).
//   - capture OFF → the global egress proxy directly (empty CA — real target
//     certs), or "" when no global proxy is set (direct, no recording).
//
// So the global proxy takes effect in both modes: at the MITM's upstream when
// capturing, in the agent's own bash env / WebFetch when not.
func (m *Manager) ProxyAddr() string {
	if m.traffic != nil && m.TrafficEnabled() {
		return m.traffic.ProxyAddr()
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.globalProxy
}

// PanelProxyAddr returns the proxy URL for internal loopback panel callers
// (such as asset enrichment and standalone chat agents): the authenticated
// recording proxy URL while capture is on, otherwise the configured global
// egress proxy (or ""). Never persist or return this URL in API responses or
// prompts because it carries internal loopback authentication credentials.
func (m *Manager) PanelProxyAddr() string {
	if m.traffic != nil && m.TrafficEnabled() {
		return m.traffic.PanelProxyURL()
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.globalProxy
}

// toolUsesProxy reports whether a custom tool's own configuration sends its
// traffic through a proxy. That call cannot enforce an approved IP, so the
// target gate treats its pins as name-only. A recording-proxy tool is also
// covered by ProxyAddr() when capture is on; the per-tool check covers a
// tool-specific proxy while capture is off.
func (m *Manager) toolUsesProxy(key string) bool {
	if m.pg == nil {
		return false
	}
	t, err := m.pg.GetTool(key)
	if err != nil {
		// A failed read cannot prove the call is direct; treat it as proxied.
		return true
	}
	if t == nil || t.Kind != "http" {
		return false
	}
	var spec struct {
		Proxy             string `json:"proxy"`
		UseRecordingProxy bool   `json:"use_recording_proxy"`
	}
	if json.Unmarshal(t.Exec, &spec) != nil {
		return false
	}
	if strings.TrimSpace(spec.Proxy) != "" {
		return true
	}
	return spec.UseRecordingProxy && m.ProxyAddr() != ""
}

// ProxyCACert returns the CA cert path agents must trust to verify HTTPS through
// the egress proxy. Non-empty ONLY when traffic capture is on (the MITM re-signs
// certs): the global proxy used directly (capture off) is a plain forwarder that
// preserves real target certs, so no custom CA is needed there. Its emptiness is
// also the worker's "recording off" signal (see workerSystem).
func (m *Manager) ProxyCACert() string {
	if m.traffic == nil || !m.TrafficEnabled() {
		return ""
	}
	return m.traffic.CACertPath()
}

// ProxyCaptureToken is the recording proxy's capture token while traffic
// capture is on, "" while it is off: the secret a sandbox egress proxy
// presents to open the capture chain (traffic.CaptureMarkerUser).
func (m *Manager) ProxyCaptureToken() string {
	if m.traffic == nil || !m.TrafficEnabled() {
		return ""
	}
	return m.traffic.CaptureToken()
}

// globalProxyReader is the slice of *db.DB needed to load global_proxy at
// manager startup, kept small so load failures are unit-testable without Postgres.
type globalProxyReader interface {
	GetSetting(key string) (value string, ok bool, err error)
}

// loadGlobalProxy reads settingGlobalProxy from g and updates m.globalProxy.
// An absent setting clears m.globalProxy to direct egress; a read error leaves
// m.globalProxy untouched and fails closed so startup never falls back to direct.
func (m *Manager) loadGlobalProxy(g globalProxyReader) error {
	if g == nil {
		return fmt.Errorf("read %s: nil settings store", settingGlobalProxy)
	}
	v, ok, err := g.GetSetting(settingGlobalProxy)
	if err != nil {
		return fmt.Errorf("read %s: %w", settingGlobalProxy, err)
	}
	m.mu.Lock()
	if ok {
		m.globalProxy = strings.TrimSpace(v)
	} else {
		m.globalProxy = ""
	}
	m.mu.Unlock()
	return nil
}

// GlobalProxy returns the configured global egress proxy URL (empty = direct).
func (m *Manager) GlobalProxy() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.globalProxy
}

// SetGlobalProxy validates, persists and applies a global egress proxy set by
// hand (http/https/socks5, optional user:pass; empty = direct). Persisting it
// deactivates the proxy pool in the same transaction: a value typed in is
// never attributed to a pool entry. It updates the MITM's upstream
// immediately; callers must rebuild agents (applyLLM) afterwards so the
// capture-off path (bash env / WebFetch) picks up the change too.
func (m *Manager) SetGlobalProxy(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw != "" {
		if _, err := traffic.ValidateProxyURL(raw); err != nil {
			return err
		}
	}
	_, err := m.saveSettings(context.Background(), settingsUpdate{globalProxy: &raw})
	return err
}

// Apply outcomes of one step of a global proxy change.
const (
	applyOK      = "ok"
	applyFailed  = "failed"
	applySkipped = "skipped" // the step does not apply (capture off, no LLM configured)
)

// globalProxyApply reports how a saved global proxy was applied. Saving comes
// first and is all or nothing; each step after it is best effort.
type globalProxyApply struct {
	Saved       bool   `json:"saved"`
	Recorder    string `json:"recorder"`     // the recording proxy's upstream
	BrowserSync string `json:"browser_sync"` // the browser MCP row's --proxy-server; a running browser takes it on restart
	Agents      string `json:"agents"`       // the agent rebuild Settings runs, for capture-off Bash and WebFetch (set by the server)
}

// applyGlobalProxy applies a global proxy that is already saved: in memory,
// then the recorder's upstream (an in-memory swap: existing upstream
// connections and tunnels keep their proxy, new ones take this one), then
// the browser MCP. The caller holds globalProxyMu.
func (m *Manager) applyGlobalProxy(raw string) globalProxyApply {
	st := globalProxyApply{Saved: true, Recorder: applySkipped, Agents: applySkipped}
	m.mu.Lock()
	m.globalProxy = raw
	m.mu.Unlock()
	if m.traffic != nil {
		st.Recorder = applyOK
		if err := m.traffic.SetUpstreamProxy(raw); err != nil {
			st.Recorder = applyFailed
		}
	}
	st.BrowserSync = browserSyncResult(m.syncBrowserMCPProxy())
	return st
}

// ActivateProxyPoolEntry makes a pool entry the global proxy: inside one
// transaction the store validates the row it commits, marks it active and
// saves its address as the global proxy; then it is applied. Callers rebuild
// agents afterwards, as for SetGlobalProxy.
func (m *Manager) ActivateProxyPoolEntry(id int64) (pgdb.ProxyPoolEntry, globalProxyApply, error) {
	m.globalProxyMu.Lock()
	defer m.globalProxyMu.Unlock()
	e, err := m.pg.ActivateProxyPoolEntry(id, func(addr string) error {
		if _, err := traffic.ValidateProxyURL(addr); err != nil {
			return fmt.Errorf("%w: the stored address is not a valid proxy", pgdb.ErrProxyPoolInvalid)
		}
		return nil
	})
	if err != nil {
		return e, globalProxyApply{}, err
	}
	return e, m.applyGlobalProxy(e.Address), nil
}

// UpdateProxyPoolEntry edits a pool entry. When the edit moves the active
// entry to a new address, the store saved it as the global proxy too, and it
// is applied here; apply is nil otherwise.
func (m *Manager) UpdateProxyPoolEntry(id int64, edit pgdb.ProxyPoolEdit) (pgdb.ProxyPoolEntry, *globalProxyApply, error) {
	m.globalProxyMu.Lock()
	defer m.globalProxyMu.Unlock()
	e, err := m.pg.UpdateProxyPoolEntry(id, edit)
	if err != nil || !e.Active || e.Address == m.GlobalProxy() {
		return e, nil, err
	}
	st := m.applyGlobalProxy(e.Address)
	return e, &st, nil
}

func (m *Manager) Close() error {
	// Before the lock: the last signals of the engine read the task list.
	if m.jepa != nil {
		m.jepa.close()
	}
	if m.stagnation != nil {
		m.stagnation.stop()
	}
	if m.oob != nil {
		m.oob.close()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.traffic != nil {
		if agent.SandboxProxyHop(m.traffic.ProxyAddr()) != "" {
			agent.SetSandboxRecordingProxy("", nil)
		}
		m.traffic.Close()
	}
	return m.pg.Close()
}

// isTerminalStatus reports whether a task status is terminal (done/failed/timeout).
// Package-local shim over db.IsTerminal so all server files share one definition.
func isTerminalStatus(status string) bool { return pgdb.IsTerminal(status) }

// unixOrZero returns t's unix seconds, or 0 when the time is nil.
func unixOrZero(t *time.Time) int64 {
	if t == nil {
		return 0
	}
	return t.Unix()
}

func unixNanoOrZero(t *time.Time) int64 {
	if t == nil {
		return 0
	}
	return t.UnixNano()
}

func taskFromPG(pt *pgdb.Task, store *pgdb.ExplorationStore, ic *intercept.Interceptor) *Task {
	t := &Task{
		ID: strconv.FormatInt(pt.ID, 10), ExpID: pt.ExplorationID,
		Name:       pt.Name,
		CategoryID: cloneInt64Ptr(pt.CategoryID), CategoryName: pt.CategoryName,
		PinnedAt:    unixOrZero(pt.PinnedAt),
		Description: pt.Description, Goal: pt.Goal, CreatedAt: pt.CreatedAt.Unix(), Paused: pt.Paused, Queued: pt.Queued,
		QueuedAt: unixNanoOrZero(pt.QueuedAt), QueueMode: pt.QueueMode,
		CompletedAt: unixOrZero(pt.CompletedAt), Status: pt.Status, ParentRef: pt.ParentRef,
		LLMProfileID:  pt.LLMProfileID,
		LLMProfileIDs: append([]int64(nil), pt.LLMProfileIDs...), ActiveLLMProfileID: pt.ActiveLLMProfileID, LLMRotate: pt.LLMRotate,
		LLMChainRevision: pt.LLMChainRevision,
		LLMFailoverState: pt.LLMFailoverState, LLMFailoverReason: pt.LLMFailoverReason,
		SourceTaskIDs:  append([]int64(nil), pt.SourceTaskIDs...),
		CompanyIDs:     append([]int64(nil), pt.CompanyIDs...),
		TimeoutSeconds: pt.TimeoutSeconds, PlanHeartbeatSeconds: pt.PlanHeartbeatSeconds,
		PlanQuietMode:       pt.PlanQuietMode,
		CoverageEnabled:     pt.CoverageEnabled,
		TaskMode:            pt.TaskMode,
		WorkerMemoryProfile: pt.WorkerMemoryProfile,
		CoverageProfile:     pt.CoverageProfile,
		CoverageRiskClasses: append([]string(nil), pt.CoverageRiskClasses...),
		StartedBy:           pt.StartedBy,
		StartedByRole:       pt.StartedByRole,
		WorkerCount:         pt.Workers,
		PauseReason:         pt.PauseReason,
		FirstRunAt:          unixOrZero(pt.FirstRunAt), DeadlineAt: unixOrZero(pt.DeadlineAt),
		Store: store, Guard: guard.NewWithInterceptor(ic), TargetGuard: guard.NewTargetOnly(ic), notify: make(chan struct{}, 1),
		interceptor: ic,
	}
	t.targetGate.Store(pt.TargetGate)
	t.turbo.Store(pt.Turbo)
	return t
}

func (m *Manager) taskFromPG(pt *pgdb.Task) *Task {
	t := taskFromPG(pt, m.pg.Exploration(pt.ExplorationID), m.interceptor)
	t.assessmentIdentity = m.taskUserAgents[t.ID]
	return t
}

// targetScope is the approval scope of this task's tool calls for the target
// gate. wait bounds how long a gated call may wait for a human decision.
// Enabled reads the task's opt-in flag on every call, so a switch through the
// API takes effect on the next tool call. Turbo reads the task's Turbo mode
// the same way, and a call that is already waiting sees it on its next poll.
func (t *Task) targetScope(wait time.Duration) intercept.TargetScope {
	return intercept.TargetScope{
		TaskID: t.ID, Enabled: t.targetGate.Load, Turbo: t.turbo.Load, WaitBound: wait, Interceptor: t.interceptor,
		AssessmentIdentity: t.assessmentIdentity,
	}
}

// searchBackendEndpoints are the endpoints of the search backends. The
// "deepseek" backend has none of its own: it uses the active LLM profile.
var searchBackendEndpoints = map[string]string{
	"ddgs":       "https://html.duckduckgo.com",
	"brave-free": "https://api.search.brave.com",
	"tavily":     "https://api.tavily.com",
	"keenable":   "https://api.keenable.ai",
}

// targetGateEndpoints lists the endpoints of the platform's own services, which
// the target gate exempts from approval: every LLM gateway, the search backend
// in use, and the proxies an agent may name on a command line (the recording
// proxy, the global egress proxy, the search proxy and each profile's proxy).
// It is read on every gated call, so the exemptions follow the configuration.
func (m *Manager) targetGateEndpoints() []string {
	return m.targetGateEndpointsContext(context.Background())
}

func (m *Manager) targetGateEndpointsContext(ctx context.Context) []string {
	var out []string
	if m.pg != nil {
		profiles, _ := m.pg.ListProfilesContext(ctx)
		for _, p := range profiles {
			out = append(out, p.BaseURL, p.Proxy)
		}
	}
	on, backend, _, _, _, searchProxy := m.WebSearch()
	if on {
		out = append(out, searchBackendEndpoints[backend])
	}
	return append(out, searchProxy, m.ProxyAddr(), m.GlobalProxy())
}

// workerCommandGateEndpoints lists platform endpoints (such as configured ADB
// device endpoints from ARTEX_ADB_ENDPOINTS) that only worker commands may name
// without target approval. They are read on every gated worker command check,
// never stored in task_scope, and never applied to direct panel connections or
// non-worker tools.
func (m *Manager) workerCommandGateEndpoints() []string {
	return intercept.ADBEndpointsFromEnv()
}

// UpdateTaskMetadata changes list-only task metadata without interrupting any
// planner, main-agent, or worker call.
func (m *Manager) UpdateTaskMetadata(taskID string, patch pgdb.TaskPatch) (*Task, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		return nil, nil
	}
	updated, err := m.pg.UpdateTask(id, patch)
	if err != nil || updated == nil {
		return nil, err
	}
	m.mu.RLock()
	task := m.tasks[taskID]
	m.mu.RUnlock()
	if task == nil {
		return nil, nil
	}
	task.updateLifecycle(func(state *taskLifecycleState) {
		state.Name = updated.Name
		state.PinnedAt = unixOrZero(updated.PinnedAt)
		state.PlanQuietMode = updated.PlanQuietMode
	})
	// Turbo: the committed flag is what a decision is checked against, so a
	// switch off holds from the commit above even before this store.
	task.turbo.Store(updated.Turbo)
	wasTargetGateEnabled := task.targetGate.Load()
	task.targetGate.Store(updated.TargetGate)
	if wasTargetGateEnabled && !updated.TargetGate {
		if err := m.interceptor.CloseTargetRequests(pgdb.TargetScopeRef{TaskID: id}, pgdb.TargetGateDisabledReason); err != nil {
			log.Printf("[target-gate] close requests for task %s: %v", taskID, err)
		}
	}
	return task, nil
}

// CreateTask creates a task + its exploration and makes it active.
// timeoutSeconds is the task-level wall-clock budget (0 = no time limit).
func (m *Manager) CreateTask(description, goal string, llmProfileID *int64, timeoutSeconds, planHeartbeatSeconds int) (*Task, error) {
	var ids []int64
	if llmProfileID != nil {
		ids = []int64{*llmProfileID}
	}
	return m.CreateTaskWithOptions(description, goal, pgdb.TaskCreateOptions{
		LLMProfileIDs: ids, TimeoutSeconds: timeoutSeconds, PlanHeartbeatSeconds: planHeartbeatSeconds,
	})
}

func (m *Manager) CreateTaskWithOptions(description, goal string, opts pgdb.TaskCreateOptions) (*Task, error) {
	return m.createTaskWithContext(context.Background(), description, goal, opts, nil)
}

// createGateChan lazily builds the one-slot creation gate so a zero-value
// Manager still works, and returns it.
func (m *Manager) createGateChan() chan struct{} {
	m.createGateOnce.Do(func() { m.createGate = make(chan struct{}, 1) })
	return m.createGate
}

// lockCreateCtx acquires the creation gate, honoring ctx cancellation so a
// request whose client went away does not wait out another creation.
func (m *Manager) lockCreateCtx(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	gate := m.createGateChan()
	select {
	case gate <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// lockCreate acquires the creation gate, blocking until it is free. Use it where
// there is no request deadline to honor.
func (m *Manager) lockCreate()   { m.createGateChan() <- struct{}{} }
func (m *Manager) unlockCreate() { <-m.createGateChan() }

// companyGate lazily builds the one-slot companyMu gate so a zero-value Manager
// still works, and returns it.
func (m *Manager) companyGate() chan struct{} {
	m.companyMuOnce.Do(func() { m.companyMu = make(chan struct{}, 1) })
	return m.companyMu
}

// lockCompanyCtx acquires the company gate, honoring ctx cancellation so a
// blocked company deletion cannot hold task creation past its deadline.
func (m *Manager) lockCompanyCtx(ctx context.Context) error {
	gate := m.companyGate()
	select {
	case gate <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// lockCompany acquires the company gate, blocking until it is free. Use it where
// there is no request deadline to honor.
func (m *Manager) lockCompany()   { m.companyGate() <- struct{}{} }
func (m *Manager) unlockCompany() { <-m.companyGate() }

// createTaskWithContext creates the task row and publishes the task to readers.
// finalize, when set, runs on the new task after its row exists and before it is
// published, so a change it makes (a rewritten description, say) is complete
// before any concurrent reader can hold the pointer to the task.
func (m *Manager) createTaskWithContext(ctx context.Context, description, goal string, opts pgdb.TaskCreateOptions, finalize func(*Task)) (*Task, error) {
	if len(opts.CompanyIDs) > 0 {
		if err := m.lockCompanyCtx(ctx); err != nil {
			return nil, err
		}
		defer m.unlockCompany()
	}
	if err := m.lockCreateCtx(ctx); err != nil {
		return nil, err
	}
	defer m.unlockCreate()
	pt, err := m.pg.CreateTaskWithContext(ctx, description, goal, opts)
	if err != nil {
		return nil, err
	}
	t := taskFromPG(pt, m.pg.Exploration(pt.ExplorationID), m.interceptor)
	if finalize != nil {
		finalize(t)
	}
	m.mu.Lock()
	m.tasks[t.ID] = t
	m.active = t.ID
	m.mu.Unlock()
	return t, nil
}

// RenameTaskCategory persists a category name and refreshes every live task DTO
// that references it. taskStateMu keeps this ordered with task reassignment.
func (m *Manager) RenameTaskCategory(id int64, name string) (*pgdb.TaskCategory, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	category, err := m.pg.RenameTaskCategory(id, name)
	if err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, task := range m.tasks {
		task.updateLifecycle(func(state *taskLifecycleState) {
			if state.CategoryID != nil && *state.CategoryID == id {
				state.CategoryName = category.Name
			}
		})
	}
	return category, nil
}

// DeleteTaskCategory moves all affected live tasks to the uncategorized bucket.
func (m *Manager) DeleteTaskCategory(id int64) (bool, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	deleted, err := m.pg.DeleteTaskCategory(id)
	if err != nil || !deleted {
		return deleted, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, task := range m.tasks {
		task.updateLifecycle(func(state *taskLifecycleState) {
			if state.CategoryID != nil && *state.CategoryID == id {
				state.CategoryID = nil
				state.CategoryName = ""
			}
		})
	}
	return true, nil
}

// SetTaskCategory updates one live task without interrupting its runtime.
func (m *Manager) SetTaskCategory(taskID string, categoryID *int64) (*pgdb.TaskCategory, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		return nil, pgdb.ErrTaskCategoryTaskNotFound
	}
	category, err := m.pg.SetTaskCategory(id, categoryID)
	if err != nil {
		return nil, err
	}
	m.mu.RLock()
	task := m.tasks[taskID]
	m.mu.RUnlock()
	if task != nil {
		task.updateLifecycle(func(state *taskLifecycleState) {
			state.CategoryID = cloneInt64Ptr(categoryID)
			state.CategoryName = ""
			if category != nil {
				state.CategoryName = category.Name
			}
		})
	}
	return category, nil
}

// SetTasksCategory applies one category change to several tasks at once. The
// database write and the in-memory refresh share taskStateMu, so a concurrent
// single-task update cannot interleave and leave a live DTO stale. The returned
// set holds the ids that were actually moved; callers report the rest as gone.
func (m *Manager) SetTasksCategory(taskIDs []string, categoryID *int64) (map[string]bool, *pgdb.TaskCategory, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	numeric := make([]int64, 0, len(taskIDs))
	for _, taskID := range taskIDs {
		id, err := strconv.ParseInt(taskID, 10, 64)
		if err != nil || id <= 0 {
			return nil, nil, pgdb.ErrTaskCategoryTaskNotFound
		}
		numeric = append(numeric, id)
	}
	updatedIDs, category, err := m.pg.SetTasksCategory(numeric, categoryID)
	if err != nil {
		return nil, nil, err
	}
	categoryName := ""
	if category != nil {
		categoryName = category.Name
	}
	updated := make(map[string]bool, len(updatedIDs))
	m.mu.RLock()
	tasks := make([]*Task, 0, len(updatedIDs))
	for _, id := range updatedIDs {
		taskID := strconv.FormatInt(id, 10)
		updated[taskID] = true
		if task := m.tasks[taskID]; task != nil {
			tasks = append(tasks, task)
		}
	}
	m.mu.RUnlock()
	for _, task := range tasks {
		task.updateLifecycle(func(state *taskLifecycleState) {
			state.CategoryID = cloneInt64Ptr(categoryID)
			state.CategoryName = categoryName
		})
	}
	return updated, category, nil
}

// DeleteCompanyWithAssets keeps the database cascade and live task handles in
// one manager-level critical section. This closes the gap where a task could
// commit its company scope immediately before registration and miss the
// post-delete in-memory sweep.
func (m *Manager) DeleteCompanyWithAssets(id int64, deleteAssets bool) (int64, error) {
	m.lockCompany()
	defer m.unlockCompany()
	assetsDeleted, err := m.pg.Companies().DeleteCompanyWithAssets(id, deleteAssets)
	if err != nil {
		return 0, err
	}
	m.mu.Lock()
	for _, task := range m.tasks {
		task.updateLifecycle(func(state *taskLifecycleState) {
			companyIDs := make([]int64, 0, len(state.CompanyIDs))
			for _, companyID := range state.CompanyIDs {
				if companyID != id {
					companyIDs = append(companyIDs, companyID)
				}
			}
			state.CompanyIDs = companyIDs
		})
	}
	m.mu.Unlock()
	return assetsDeleted, nil
}

// refreshTaskCompanies copies a task's committed company scope rows onto its live
// handle, which GET /api/tasks?company= filters on. It reads every company row,
// approved or not, as ListTasks does at startup: the list is a label for the
// operator, not an authorization, and an agent-linked company stays listed. Call it
// after the scope edit commits; companyMu orders it with company deletion.
func (m *Manager) refreshTaskCompanies(task *Task) error {
	id, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		return err
	}
	m.lockCompany()
	defer m.unlockCompany()
	rows, err := m.Assets().ListTaskScope(id)
	if err != nil {
		return err
	}
	var companyIDs []int64
	for _, row := range rows {
		if row.Kind == "company" && row.CompanyID != nil {
			companyIDs = append(companyIDs, *row.CompanyID)
		}
	}
	task.updateLifecycle(func(state *taskLifecycleState) {
		state.CompanyIDs = companyIDs
	})
	return nil
}

// ReplaceTaskLLMProfiles resets a task's ordered provider chain and mirrors the
// committed state onto the live task handle. Terminal tasks are editable too —
// their main-agent conversation keeps running on the chain after the task finishes.
func (m *Manager) ReplaceTaskLLMProfiles(id string, profileIDs []int64, activeProfileID int64, rotate ...*bool) (int64, error) {
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return 0, err
	}
	if err := m.pg.ReplaceTaskLLMProfiles(n, profileIDs, activeProfileID, rotate...); err != nil {
		return 0, err
	}
	pt, err := m.pg.GetTask(n)
	if err != nil || pt == nil {
		return 0, err
	}
	m.mu.Lock()
	if task := m.tasks[id]; task != nil {
		task.setLLMState(pt.LLMProfileID, pt.ActiveLLMProfileID, pt.LLMProfileIDs, pt.LLMChainRevision, pt.LLMFailoverState, pt.LLMFailoverReason, pt.LLMRotate)
	}
	m.mu.Unlock()
	// Terminal tasks do not reopen budget-blocked intents: no worker is running for
	// the task anymore, so reopening would only move them from blocked to open —
	// where nobody executes them and they no longer satisfy the "rerun intent"
	// rerunability conditions, becoming dead state instead. To keep a terminal task going, use rerun-intent/add-goal; that path re-admits the task into the running state.
	if pgdb.IsTerminal(pt.Status) {
		return 0, nil
	}
	if task, ok := m.Task(id); ok {
		reopened, reopenErr := task.Store.ReopenIntentsByBlockedReason(pgdb.IntentBlockedLLMQuota)
		if reopenErr != nil {
			return reopened, reopenErr
		}
		return reopened, nil
	}
	return 0, nil
}

// LoadExisting rebuilds in-memory task handles from the PG task registry.
func (m *Manager) LoadExisting() []*Task {
	m.lockCreate()
	defer m.unlockCreate()
	pts, err := m.pg.ListTasks()
	if err != nil {
		log.Printf("[manager] reload: %v", err)
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var loaded []*Task
	for _, pt := range pts {
		id := strconv.FormatInt(pt.ID, 10)
		if _, ok := m.tasks[id]; ok {
			continue
		}
		t := m.taskFromPG(pt)
		m.tasks[id] = t
		loaded = append(loaded, t)
		if m.stagnation != nil {
			m.stagnation.markStartupTask(id)
		}
	}
	if m.active == "" {
		var newest *Task
		for _, t := range m.tasks {
			if newest == nil || t.CreatedAt > newest.CreatedAt {
				newest = t
			}
		}
		if newest != nil {
			m.active = newest.ID
		}
	}
	if len(loaded) > 0 {
		log.Printf("[manager] reloaded %d task(s) from PG", len(loaded))
	}
	return loaded
}

// lockMutexCtx acquires mu, aborting the wait when ctx ends. Once
// acquired, the caller holds the same serialization as a plain Lock until
// it calls the returned unlock. If ctx ends first, ok is false and the
// abandoned acquisition releases the lock as soon as it lands, so the lock
// is never leaked.
func lockMutexCtx(ctx context.Context, mu *sync.Mutex) (unlock func(), ok bool) {
	acquired := make(chan struct{})
	go func() {
		mu.Lock()
		close(acquired)
	}()
	select {
	case <-acquired:
		return mu.Unlock, true
	case <-ctx.Done():
		go func() {
			<-acquired
			mu.Unlock()
		}()
		return nil, false
	}
}

// lockTaskStateCtx acquires taskStateMu, aborting the wait when ctx ends.
// The planner gate uses it so a task being torn down (StopTask cancels the
// task context, then waits for the planner goroutine) is not stuck behind
// another task's lifecycle write.
func (m *Manager) lockTaskStateCtx(ctx context.Context) (unlock func(), ok bool) {
	return lockMutexCtx(ctx, &m.taskStateMu)
}

// SetTaskPaused persists a task's paused state.
func (m *Manager) SetTaskPaused(id string, paused bool) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if err := m.pg.SetPaused(n, paused); err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Paused = paused
			state.PauseReason = ""
		})
	}
	m.mu.Unlock()
	return nil
}

// taskHasUnresolvedArchive reports whether the task's archive job is still in
// flight. Such a task has no hot workspace, so it must not be admitted.
func (m *Manager) taskHasUnresolvedArchive(id int64) (bool, error) {
	var one int
	err := m.pg.QueryRow(`SELECT 1 FROM task_archives WHERE task_id=$1 AND state=$2 LIMIT 1`, id, pgdb.Archiving).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// ApplyTaskAdmission atomically commits the lifecycle fields controlled by the
// concurrency scheduler. Keeping status, paused and queue metadata in one UPDATE
// prevents a failed resume from leaving a task half-revived (for example running
// but still user-paused, or dequeued without an Engine start).
//
// preservePosition applies only when the row is already queued. A repeated
// admission keeps its FIFO timestamp; a task that was explicitly paused and is
// now re-queued receives a fresh tail position. requireOpenGoal scopes the
// done-task revival path: the UPDATE only lands while an open goal exists,
// rechecked in the same statement that flips the status.
//
// Admission always writes paused=false, so expectedPaused records whether the
// caller knew the task was paused and means to lift that pause (operator
// Resume). When it is false, a persisted pause this process never saw, for
// example an out-of-band DB pause recorded after a queue hold, wins over
// automatic dequeue and other admissions: the UPDATE matches no row instead
// of silently clearing the newer pause. A task with an unresolved archive
// job is likewise fenced out (see taskHasUnresolvedArchive).
func (m *Manager) ApplyTaskAdmission(id, expectedStatus, status string, queued bool, mode string, preservePosition, requireOpenGoal, expectedPaused bool) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if queued {
		if mode != "bootstrap" && mode != "resume" {
			return fmt.Errorf("invalid queue mode %q", mode)
		}
	} else {
		mode = ""
	}

	const admitSQL = `UPDATE tasks
	SET status=$2,
	    completed_at=CASE
	        WHEN $2 IN ('done','failed','timeout') THEN COALESCE(completed_at, now())
	        ELSE NULL
	    END,
	    paused=false,
	    queued=$3,
	    queued_at=CASE
	        WHEN NOT $3 THEN NULL
	        WHEN $5 AND queued THEN COALESCE(queued_at, now())
	        ELSE now()
	    END,
	    queue_mode=CASE
	        WHEN NOT $3 THEN ''
	        WHEN ($5 AND queued AND queue_mode='bootstrap') OR $4='bootstrap' THEN 'bootstrap'
	        ELSE 'resume'
	    END,
	    first_run_at=CASE
	        WHEN $6='timeout' AND $2 NOT IN ('done','failed','timeout') THEN NULL
	        ELSE first_run_at
	    END,
	    deadline_at=CASE
	        WHEN $6='timeout' AND $2 NOT IN ('done','failed','timeout') THEN NULL
	        -- Leaving the paused state: credit the paused interval back onto the
	        -- deadline so the timeout budget only counts running time (#1).
	        WHEN paused_at IS NOT NULL AND deadline_at IS NOT NULL THEN deadline_at + (now() - paused_at)
	        ELSE deadline_at
	    END,
	    paused_at=NULL,
	    pause_reason='',
	    -- A person resumed the task: it gets a fresh count of restarts.
	    auto_resumes=CASE WHEN paused THEN '{}' ELSE auto_resumes END,
	    -- A revive (terminal -> non-terminal) starts a new run: drop the previous
	    -- run's end reason (e.g. budget) so it never marks the new one.
	    end_reason=CASE
	        WHEN $2 NOT IN ('done','failed','timeout') THEN ''
	        ELSE end_reason
	    END
	WHERE id=$1 AND deleted_at IS NULL AND status=$6
	  AND (NOT paused OR $8)
	  AND (NOT $7 OR EXISTS (SELECT 1 FROM exploration_nodes g
	                         WHERE g.exploration_id = tasks.exploration_id
	                           AND g.kind = 'goal' AND g.state = 'open'))
	  -- An archive worker that could not read its own outcome leaves the job
	  -- archiving with the workspace staged. Admitting the task then would run
	  -- it without its files, so the fence keeps the row untouched until the
	  -- archive is recovered or restored.
	  AND NOT EXISTS (SELECT 1 FROM task_archives a WHERE a.task_id=tasks.id AND a.state='archiving')
	RETURNING queued_at, queue_mode, completed_at, first_run_at, deadline_at`

	var queuedAt, completedAt, firstRunAt, deadlineAt sql.NullTime
	var committedMode string
	revive := isTerminalStatus(expectedStatus) && !isTerminalStatus(status)
	if revive {
		tx, err := m.pg.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback() //nolint:errcheck
		err = tx.QueryRow(admitSQL, n, status, queued, mode, preservePosition, expectedStatus, requireOpenGoal, expectedPaused).
			Scan(&queuedAt, &committedMode, &completedAt, &firstRunAt, &deadlineAt)
		if errors.Is(err, sql.ErrNoRows) {
			if fenced, fenceErr := m.taskHasUnresolvedArchive(n); fenceErr == nil && fenced {
				return fmt.Errorf("task %s has an unresolved archive operation and cannot run until it is recovered", id)
			}
			return fmt.Errorf("task %s lifecycle changed before admission (expected status %q, expected paused %v)", id, expectedStatus, expectedPaused)
		}
		if err != nil {
			return err
		}
		// Reviving a terminal task restarts coverage epochs atomically with the
		// status transition so a failed reset can never resume stale epoch bounds.
		if err := pgdb.ResetCoverageEpochsTx(tx, n); err != nil {
			return fmt.Errorf("reset coverage epochs for task %s: %w", id, err)
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	} else {
		err = m.pg.QueryRow(admitSQL, n, status, queued, mode, preservePosition, expectedStatus, requireOpenGoal, expectedPaused).
			Scan(&queuedAt, &committedMode, &completedAt, &firstRunAt, &deadlineAt)
		if errors.Is(err, sql.ErrNoRows) {
			if fenced, fenceErr := m.taskHasUnresolvedArchive(n); fenceErr == nil && fenced {
				return fmt.Errorf("task %s has an unresolved archive operation and cannot run until it is recovered", id)
			}
			return fmt.Errorf("task %s lifecycle changed before admission (expected status %q, expected paused %v)", id, expectedStatus, expectedPaused)
		}
		if err != nil {
			return err
		}
	}

	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Status = status
			state.Paused = false
			state.PauseReason = ""
			state.Queued = queued
			state.QueueMode = committedMode
			state.QueuedAt = 0
			if queuedAt.Valid {
				state.QueuedAt = queuedAt.Time.UnixNano()
			}
			state.CompletedAt = 0
			if completedAt.Valid {
				state.CompletedAt = completedAt.Time.Unix()
			}
			state.FirstRunAt = 0
			if firstRunAt.Valid {
				state.FirstRunAt = firstRunAt.Time.Unix()
			}
			state.DeadlineAt = 0
			if deadlineAt.Valid {
				state.DeadlineAt = deadlineAt.Time.Unix()
			}
		})
	}
	m.mu.Unlock()
	return nil
}

// ApplyTaskPause atomically removes a task from the admission queue and records
// the user pause. paused_at is stamped so the admission that follows can credit
// the paused interval back onto deadline_at — the timeout budget must not burn
// while the task is parked (#1). queue_mode is intentionally retained so resuming a never-run
// bootstrap task still performs goal decomposition, but the next enqueue receives
// a new queued_at timestamp and therefore moves to the FIFO tail.
func (m *Manager) ApplyTaskPause(id string) error {
	return m.applyTaskPause(id, "")
}

// applyTaskPause is ApplyTaskPause with the reason the task page shows when the
// engine, not a person, paused the task. captureOffPause keeps queued_at:
// resumeRecorded gives the task its place in the queue back.
func (m *Manager) applyTaskPause(id, reason string) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	var mode string
	err = m.pg.QueryRow(`UPDATE tasks
		SET paused=true, queued=false, queued_at=CASE WHEN $3 THEN queued_at END, paused_at=now(), pause_reason=$2
		WHERE id=$1 AND deleted_at IS NULL AND paused=false
		  AND status NOT IN ('done','failed','timeout')
		RETURNING COALESCE(queue_mode,'')`, n, reason, reason == captureOffPause).Scan(&mode)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("task %s is unavailable for pause", id)
	}
	if err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Paused = true
			state.PauseReason = reason
			state.Queued = false
			if reason != captureOffPause {
				state.QueuedAt = 0
			}
			state.QueueMode = mode
		})
	}
	m.mu.Unlock()
	return nil
}

// keepTaskPaused makes a pause of the engine one of a person, which does not end by
// itself.
func (m *Manager) keepTaskPaused(id string) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	res, err := m.pg.Exec(`UPDATE tasks SET pause_reason='', queued_at=NULL WHERE id=$1 AND deleted_at IS NULL AND paused`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fmt.Errorf("run %s is unavailable for pause", id)
	}
	if t, ok := m.Task(id); ok {
		t.updateLifecycle(func(state *taskLifecycleState) { state.PauseReason, state.QueuedAt = "", 0 })
	}
	return nil
}

// EnqueueTask persists the concurrency hold and syncs the in-memory handle.
func (m *Manager) EnqueueTask(id, mode string) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if mode != "bootstrap" && mode != "resume" {
		return fmt.Errorf("invalid queue mode %q", mode)
	}
	var queuedAt time.Time
	var committedMode string
	err = m.pg.QueryRow(`UPDATE tasks
		SET queued=true,
		    queued_at=CASE WHEN queued THEN COALESCE(queued_at, now()) ELSE now() END,
		    queue_mode=CASE
		        WHEN queue_mode='bootstrap' OR $2='bootstrap' THEN 'bootstrap'
		        ELSE 'resume'
		    END
		WHERE id=$1 AND deleted_at IS NULL
		RETURNING queued_at, queue_mode`, n, mode).Scan(&queuedAt, &committedMode)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("task %s is unavailable for enqueue", id)
	}
	if err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.QueuedAt = queuedAt.UnixNano()
			state.Queued = true
			state.QueueMode = committedMode
		})
	}
	m.mu.Unlock()
	return nil
}

// DequeueTask removes the concurrency hold. clearMode=false is used when a user
// pauses a queued task so a later resume still knows whether bootstrap is needed.
func (m *Manager) DequeueTask(id string, clearMode bool) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if err := m.pg.Dequeue(n, clearMode); err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Queued = false
			state.QueuedAt = 0
			if clearMode {
				state.QueueMode = ""
			}
		})
	}
	m.mu.Unlock()
	return nil
}

// TaskStatus returns a task's current in-memory status (empty if unknown).
func (m *Manager) TaskStatus(id string) string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if t := m.tasks[id]; t != nil {
		return t.lifecycleSnapshot().Status
	}
	return ""
}

// StampTaskFirstRun stamps first_run_at + deadline_at on the first real run (idempotent
// in DB) and mirrors deadline_at on the live handle. Returns the deadline unix (0 = no limit).
func (m *Manager) StampTaskFirstRun(id string) (int64, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return 0, err
	}
	m.mu.RLock()
	timeout := 0
	if t := m.tasks[id]; t != nil {
		timeout = t.lifecycleSnapshot().TimeoutSeconds
	}
	m.mu.RUnlock()
	dl, err := m.pg.StampFirstRun(n, timeout)
	if err != nil {
		return 0, err
	}
	var dlUnix int64
	if dl != nil {
		dlUnix = dl.Unix()
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			if state.FirstRunAt == 0 {
				state.FirstRunAt = time.Now().Unix()
			}
			state.DeadlineAt = dlUnix
		})
	}
	m.mu.Unlock()
	return dlUnix, nil
}

// SetTaskStatusGuarded sets a TERMINAL status only if the task isn't already terminal
// (resolves the completed↔timeout race — first terminal writer wins). Reflects the
// won status on the live handle. won=false means another terminal already stuck.
// endReason is persisted with the status (empty or db.EndReasonBudget).
func (m *Manager) SetTaskStatusGuarded(id, status, endReason string) (won bool, err error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return false, err
	}
	won, err = m.pg.SetTerminalStatusGuarded(n, status, endReason)
	if err != nil || !won {
		return won, err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Status = status
			if state.CompletedAt == 0 {
				state.CompletedAt = time.Now().Unix()
			}
		})
	}
	m.mu.Unlock()
	m.extractLessons(n)
	m.notifyTerminal(id)
	return true, nil
}

// SetTaskStatus persists a task's lifecycle status (e.g. "done") and reflects it
// on the in-memory handle so the derived DTO status shows it without a reload.
func (m *Manager) SetTaskStatus(id, status string) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if err := m.pg.SetStatus(n, status); err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Status = status
			// Mirror the DB's completed_at stamp on the live handle so the DTO shows
			// the finish time without a reload (terminal -> stamp once; else clear).
			if pgdb.IsTerminal(status) {
				if state.CompletedAt == 0 {
					state.CompletedAt = time.Now().Unix()
				}
			} else {
				state.CompletedAt = 0
			}
		})
	}
	m.mu.Unlock()
	if pgdb.IsTerminal(status) {
		m.extractLessons(n)
		m.notifyTerminal(id)
	}
	return nil
}

// CompleteTaskIfGoalsSettled persists the task as done only if every goal
// is still settled at write time (see db.CompleteTaskIfGoalsSettled). A goal
// reopened after the planner judged completion (for example its sole proof
// binding corrected to baseline) makes this refuse, so the caller must not
// cancel workers and should plan another round instead. On success the
// in-memory handle and terminal side effects mirror SetTaskStatus.
func (m *Manager) CompleteTaskIfGoalsSettled(id string) (bool, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return false, err
	}
	won, err := m.pg.CompleteTaskIfGoalsSettled(context.Background(), n)
	if err != nil || !won {
		return won, err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Status = "done"
			if state.CompletedAt == 0 {
				state.CompletedAt = time.Now().Unix()
			}
		})
	}
	m.mu.Unlock()
	m.extractLessons(n)
	m.notifyTerminal(id)
	return true, nil
}

// SettleTaskTerminal persists the deadline/budget settlement outcome
// (see db.SettleTaskTerminal): the stop and its end reason always land,
// but done is conditioned on the goals still being settled at write
// time, so a goal reopened after the final planner round settles as
// timeout. Returns the persisted status and whether this call wrote it.
func (m *Manager) SettleTaskTerminal(id string, met bool, endReason string) (string, bool, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return "", false, err
	}
	status, won, err := m.pg.SettleTaskTerminal(context.Background(), n, met, endReason)
	if err != nil || !won {
		return status, won, err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Status = status
			if state.CompletedAt == 0 {
				state.CompletedAt = time.Now().Unix()
			}
		})
	}
	m.mu.Unlock()
	m.extractLessons(n)
	m.notifyTerminal(id)
	return status, true, nil
}

// extractLessons derives RSI candidate lessons from a task that just reached a
// terminal status. It is best-effort: a lesson failure must never fail a status
// update. The extraction is idempotent (evidence unique key), so a restart or a
// manual backfill cannot inflate support.
func (m *Manager) extractLessons(taskID int64) {
	if _, err := m.pg.ExtractLessonsForTask(context.Background(), taskID); err != nil {
		log.Printf("[rsi] lesson extraction failed for task %d: %v", taskID, err)
	}
}

// DeleteTask removes a task and optionally its related global data. Traffic has
// no task-id column, so related exchanges are resolved by exact hosts from the
// task's asset rows. Files are staged before the database operation; traffic is
// staged while PostgreSQL excludes asset/anchor writers. Both are restored on a
// database failure and purged only after its commit.
func (m *Manager) DeleteTask(id string, opts DeleteTaskOptions) (DeleteTaskResult, error) {
	result := DeleteTaskResult{Deleted: id}
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return result, err
	}
	registered, err := m.pg.GetTask(n)
	if err != nil {
		return result, err
	}
	if registered == nil {
		m.forgetTask(id, n)
		return result, nil
	}

	var fileStage *taskFileDeleteStage
	if opts.DeleteFiles {
		fileStage, err = stageTaskFiles(m.dir, id, registered.ExplorationID)
		if err != nil {
			return result, err
		}
		result.FilesDeleted = fileStage.deleted
	}

	var trafficStage *traffic.HostDeleteStage
	var prepare func(pgdb.TaskDeletePreparation) error
	if opts.DeleteTraffic && m.traffic != nil {
		prepare = func(p pgdb.TaskDeletePreparation) error {
			if len(p.TrafficHosts) == 0 {
				return nil
			}
			trafficStage, err = m.traffic.StageDeleteHostsExact(p.TrafficHosts)
			if err != nil {
				return err
			}
			result.TrafficDeleted = trafficStage.Deleted()
			return nil
		}
	}

	dbResult, err := m.pg.DeleteTaskCascadePrepared(
		n, opts.DeleteAssets, opts.DeleteFindings, opts.DeleteLLMRecords, prepare,
	)
	if err != nil {
		return result, rollbackTaskDelete(err, trafficStage, fileStage)
	}
	result.AssetsDeleted = dbResult.AssetsDeleted
	result.AssetsDetached = dbResult.AssetsDetached
	result.FindingsDeleted = dbResult.FindingsDeleted
	result.LLMRecordsDeleted = dbResult.LLMRecordsDeleted

	// PostgreSQL is now authoritative: finalize the staged external deletion and
	// forget the live task even if a final purge reports an error. Such errors are
	// typed so the HTTP layer can still tear down the task runtime instead of
	// incorrectly reviving a task whose database row is already gone.
	var finalizeErrs []error
	if trafficStage != nil {
		if err := trafficStage.Commit(); err != nil {
			finalizeErrs = append(finalizeErrs, fmt.Errorf("finalize traffic deletion: %w", err))
		}
	}
	if fileStage != nil {
		if err := fileStage.commit(); err != nil {
			finalizeErrs = append(finalizeErrs, fmt.Errorf("finalize task file deletion: %w", err))
		}
	}
	m.forgetTask(id, n)
	removeRunHome(scopeguard.Owner{TaskID: n})
	if err := errors.Join(finalizeErrs...); err != nil {
		return result, &taskDeleteCommittedError{err: err}
	}
	return result, nil
}

// taskDeleteCommittedError means PostgreSQL deletion succeeded but purging one
// of the recoverable staging directories failed. The task must stay deleted.
type taskDeleteCommittedError struct{ err error }

func (e *taskDeleteCommittedError) Error() string {
	return "task deletion committed; external cleanup incomplete: " + e.err.Error()
}

func (e *taskDeleteCommittedError) Unwrap() error { return e.err }

func rollbackTaskDelete(cause error, trafficStage *traffic.HostDeleteStage, fileStage *taskFileDeleteStage) error {
	errs := []error{cause}
	// Reverse the preparation order. Both restorations are attempted even if the
	// first one fails, and errors.Join preserves the original PostgreSQL error.
	if trafficStage != nil {
		if err := trafficStage.Rollback(); err != nil {
			errs = append(errs, fmt.Errorf("restore traffic after task delete failure: %w", err))
		}
	}
	if fileStage != nil {
		if err := fileStage.rollback(); err != nil {
			errs = append(errs, fmt.Errorf("restore task files after task delete failure: %w", err))
		}
	}
	return errors.Join(errs...)
}

func (m *Manager) forgetTask(id string, numericID int64) {
	agent.DropRaceBatches(numericID)
	if m.oob != nil {
		m.oob.store.ReleaseTask(strconv.FormatInt(numericID, 10))
	}
	m.mu.Lock()
	delete(m.tasks, id)
	for _, task := range m.tasks {
		task.updateLifecycle(func(state *taskLifecycleState) {
			kept := make([]int64, 0, len(state.SourceTaskIDs))
			for _, sourceID := range state.SourceTaskIDs {
				if sourceID != numericID {
					kept = append(kept, sourceID)
				}
			}
			state.SourceTaskIDs = kept
		})
	}
	if m.active == id {
		m.active = ""
		for _, t := range m.tasks {
			m.active = t.ID
			break
		}
	}
	m.mu.Unlock()
}

type stagedTaskPath struct {
	source string
	staged string
}

type taskFileDeleteStage struct {
	stageDirs []string
	moves     []stagedTaskPath
	deleted   bool
	done      bool
}

// stageTaskFiles atomically renames the task workspace, its command-output spill
// directory and owned transcripts into staging directories next to their sources.
// These parents can be separate mounts (for example, a task workspace bind mount
// inside the Docker Desktop data volume). The trailing dash in the transcript
// prefix is significant: exploration 12 must not match exploration 123.
func stageTaskFiles(dataDir, taskID string, explorationID int64) (*taskFileDeleteStage, error) {
	stage := &taskFileDeleteStage{}
	var targets []string
	for _, dir := range []string{filepath.Join(dataDir, "tasks", taskID), agent.TaskSpillDir(dataDir, taskID)} {
		if _, err := os.Lstat(dir); err == nil {
			targets = append(targets, dir)
		} else if !os.IsNotExist(err) {
			return nil, err
		}
	}

	transcriptDir := filepath.Join(dataDir, "transcripts")
	entries, err := os.ReadDir(transcriptDir)
	if err != nil {
		if !os.IsNotExist(err) {
			return nil, err
		}
		entries = nil
	}
	prefix := fmt.Sprintf("exp%d-", explorationID)
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, prefix) || (!entry.IsDir() && !strings.HasSuffix(name, ".jsonl")) {
			continue
		}
		targets = append(targets, filepath.Join(transcriptDir, name))
	}
	if len(targets) == 0 {
		stage.done = true
		return stage, nil
	}

	byParent := make(map[string]string)
	for _, source := range targets {
		parent := filepath.Dir(source)
		stageDir := byParent[parent]
		if stageDir == "" {
			stageDir, err = os.MkdirTemp(parent, ".delete-staging-"+taskID+"-")
			if err != nil {
				return nil, rollbackTaskDelete(fmt.Errorf("create task file stage in %s: %w", parent, err), nil, stage)
			}
			stage.stageDirs = append(stage.stageDirs, stageDir)
			byParent[parent] = stageDir
		}
		staged := filepath.Join(stageDir, filepath.Base(source))
		if err := os.Rename(source, staged); err != nil {
			cause := fmt.Errorf("stage task file %s: %w", source, err)
			return nil, rollbackTaskDelete(cause, nil, stage)
		}
		stage.moves = append(stage.moves, stagedTaskPath{source: source, staged: staged})
	}
	stage.deleted = true
	return stage, nil
}

func (s *taskFileDeleteStage) commit() error {
	if s == nil || s.done {
		return nil
	}
	s.done = true
	return s.removeStageDirs()
}

func (s *taskFileDeleteStage) removeStageDirs() error {
	var errs []error
	for _, dir := range s.stageDirs {
		if err := os.RemoveAll(dir); err != nil {
			errs = append(errs, fmt.Errorf("remove task file stage %s: %w", dir, err))
		}
	}
	return errors.Join(errs...)
}

func (s *taskFileDeleteStage) rollback() error {
	if s == nil || s.done {
		return nil
	}
	var errs []error
	for _, move := range slices.Backward(s.moves) {
		if _, err := os.Lstat(move.source); err == nil {
			errs = append(errs, fmt.Errorf("restore destination already exists: %s", move.source))
			continue
		} else if !os.IsNotExist(err) {
			errs = append(errs, fmt.Errorf("inspect restore destination %s: %w", move.source, err))
			continue
		}
		if err := os.MkdirAll(filepath.Dir(move.source), 0o755); err != nil {
			errs = append(errs, fmt.Errorf("create restore parent for %s: %w", move.source, err))
			continue
		}
		if err := os.Rename(move.staged, move.source); err != nil {
			errs = append(errs, fmt.Errorf("restore %s: %w", move.source, err))
		}
	}
	s.done = true
	if len(errs) == 0 {
		return s.removeStageDirs()
	}
	return errors.Join(errs...)
}

// deleteTaskFiles retains the standalone helper contract used by focused tests.
func deleteTaskFiles(dataDir, taskID string, explorationID int64) (bool, error) {
	stage, err := stageTaskFiles(dataDir, taskID, explorationID)
	if err != nil {
		return false, err
	}
	deleted := stage.deleted
	if err := stage.commit(); err != nil {
		return deleted, err
	}
	return deleted, nil
}

const taskFileStagePrefix = ".delete-staging-"

// taskFileStageID returns the task ID in the name of a directory stageTaskFiles
// creates: .delete-staging-<canonical task ID>-<decimal os.MkdirTemp suffix>.
func taskFileStageID(name string) (string, bool) {
	rest, ok := strings.CutPrefix(name, taskFileStagePrefix)
	if !ok {
		return "", false
	}
	id, suffix, ok := strings.Cut(rest, "-")
	if !ok || suffix == "" || strings.Trim(suffix, "0123456789") != "" {
		return "", false
	}
	if canonical, ok := canonicalTaskID(id); !ok || canonical != id {
		return "", false
	}
	return id, true
}

// taskFileStageEntryValid reports whether name can be an entry stageTaskFiles
// moved from parent for taskID: the task workspace or spill directory, or an
// exploration transcript (exp<N>-...).
func taskFileStageEntryValid(dataDir, parent, taskID, name string) bool {
	if parent != filepath.Join(dataDir, "transcripts") {
		return name == taskID
	}
	digits, _, ok := strings.Cut(strings.TrimPrefix(name, "exp"), "-")
	return strings.HasPrefix(name, "exp") && ok && digits != "" && strings.Trim(digits, "0123456789") == ""
}

// recoverTaskFileStages resolves the staging directories a task deletion leaves
// next to the files it moves when it does not finish: a crash between staging and
// the purge, or a failed rollback or purge. taskAlive reports whether the task is
// still in the database. The staging of a deleted task is removed. The staged
// entries of a live task move back when their original path is free; an entry
// whose path exists again, or an unexpected name, stays in the owner-only staging
// directory, which shareRunDirs does not share. Symlinks are never followed.
func recoverTaskFileStages(dataDir string, taskAlive func(int64) (bool, error)) error {
	var errs []error
	// Use one DB result per task across all three parents. A transient lookup
	// failure leaves the whole task staged for the next recovery pass.
	checks := make(map[int64]struct {
		alive bool
		err   error
	})
	// The parents stageTaskFiles stages in: the task workspace, the spill
	// directory (agent.TaskSpillDir) and the transcripts.
	parents := []string{
		filepath.Join(dataDir, "tasks"),
		filepath.Join(dataDir, "spill", "tasks"),
		filepath.Join(dataDir, "transcripts"),
	}
	for _, parent := range parents {
		entries, err := os.ReadDir(parent)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, entry := range entries {
			taskID, ok := taskFileStageID(entry.Name())
			if !ok || !entry.IsDir() {
				continue
			}
			stageDir := filepath.Join(parent, entry.Name())
			n, _ := strconv.ParseInt(taskID, 10, 64)
			check, ok := checks[n]
			if !ok {
				check.alive, check.err = taskAlive(n)
				checks[n] = check
			}
			if check.err != nil {
				errs = append(errs, fmt.Errorf("check task %s for %s: %w", taskID, stageDir, check.err))
				continue
			}
			if !check.alive {
				if err := os.RemoveAll(stageDir); err != nil {
					errs = append(errs, fmt.Errorf("remove task file stage %s: %w", stageDir, err))
				}
				continue
			}
			if err := restoreTaskFileStage(dataDir, parent, stageDir, taskID); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// restoreTaskFileStage moves the entries of stageDir back into parent, never over
// an existing path, and removes stageDir once it is empty.
func restoreTaskFileStage(dataDir, parent, stageDir, taskID string) error {
	staged, err := os.ReadDir(stageDir)
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range staged {
		if !taskFileStageEntryValid(dataDir, parent, taskID, e.Name()) {
			errs = append(errs, fmt.Errorf("unexpected entry %q kept in task file stage %s", e.Name(), stageDir))
			continue
		}
		dest := filepath.Join(parent, e.Name())
		if _, err := os.Lstat(dest); err == nil {
			errs = append(errs, fmt.Errorf("restore destination already exists, kept in task file stage %s: %s", stageDir, dest))
			continue
		} else if !os.IsNotExist(err) {
			errs = append(errs, fmt.Errorf("inspect restore destination %s: %w", dest, err))
			continue
		}
		if err := os.Rename(filepath.Join(stageDir, e.Name()), dest); err != nil {
			errs = append(errs, fmt.Errorf("restore %s: %w", dest, err))
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return os.Remove(stageDir)
}

func (m *Manager) Task(id string) (*Task, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	t, ok := m.tasks[id]
	return t, ok
}

// ActiveTask returns the currently active task (or nil).
func (m *Manager) ActiveTask() *Task {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.active == "" {
		return nil
	}
	return m.tasks[m.active]
}

// SetActive switches the active task. Returns false if the id is unknown.
func (m *Manager) SetActive(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.tasks[id]; !ok {
		return false
	}
	m.active = id
	return true
}

func (m *Manager) ResolveTask(id string) *Task {
	if id == "" || id == "active" {
		return m.ActiveTask()
	}
	t, _ := m.Task(id)
	return t
}

func (m *Manager) List() []*Task {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*Task, 0, len(m.tasks))
	for _, t := range m.tasks {
		out = append(out, t)
	}
	// Pinned tasks come first, ordered by pin time descending within the group;
	// ordinary tasks by id descending. m.tasks is a map, so every poll must re-sort, and id is the stable, unique tiebreaker for same-instant tasks.
	sort.Slice(out, func(i, j int) bool {
		iState := out[i].lifecycleSnapshot()
		jState := out[j].lifecycleSnapshot()
		if (iState.PinnedAt > 0) != (jState.PinnedAt > 0) {
			return iState.PinnedAt > 0
		}
		if iState.PinnedAt != jState.PinnedAt {
			return iState.PinnedAt > jState.PinnedAt
		}
		ai, _ := strconv.ParseInt(out[i].ID, 10, 64)
		aj, _ := strconv.ParseInt(out[j].ID, 10, 64)
		return ai > aj
	})
	return out
}

// Notify signals that the asset/exploration graph changed (debounced consumer
// wakes the planner). Non-blocking. The change may be an intent that is open again, so
// it also wakes the idle workers. The planning round it asks for always runs.
func (t *Task) Notify() {
	t.nudges.Add(1) // AutoAR: autoar_plan_pause.go
	t.mustPlan.Store(true)
	t.nudge()
}

// nudge is Notify for an event that may leave the planner nothing to decide. Without
// quiet mode, the round runs only when the task changed since the last one (nothingNew).
func (t *Task) nudge() {
	t.Store.WakeWorkers()
	select {
	case t.notify <- struct{}{}:
	default:
	}
}

// NotifyDone is Notify plus a hint: a worker just finished intentID and that is
// what triggered this wake-up. The planner reads the accumulated triggers next
// round so it can spell out which intent finished (+ its output). Events pile up
// (debounce) until the round drains them via drainTriggers.
func (t *Task) NotifyDone(intentID int64) {
	t.NotifyDoneWithResult(intentID, 0)
}

// NotifyDoneWithResult is NotifyDone carrying the exact result activity so a
// retry publishing before the planner renders cannot be attributed to an older
// completion wake-up.
func (t *Task) NotifyDoneWithResult(intentID, resultActivityID int64) {
	if intentID > 0 {
		t.trigMu.Lock()
		t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "done", IntentID: intentID, ResultActivityID: resultActivityID})
		t.trigMu.Unlock()
		t.nudge() // AutoAR
		return
	}
	t.Notify()
}

// NotifyFinding records that a worker created a new finding on intentID (summary),
// then wakes the planner so the round spells out which intent found what.
func (t *Task) NotifyFinding(intentID int64, summary string) {
	t.queueFinding(intentID, summary, false)
	t.Notify()
}

// NotifyDuplicateFinding records that a worker's report matched an existing finding,
// then nudges the planner so a round runs only if the report changed the task.
func (t *Task) NotifyDuplicateFinding(intentID int64, summary string) {
	t.queueFinding(intentID, summary, true)
	t.nudge()
}

// queueFinding is NotifyFinding without the wake: the next round, whatever wakes it,
// is told about the finding.
func (t *Task) queueFinding(intentID int64, summary string, duplicate bool) {
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{
		Kind:      "finding",
		IntentID:  intentID,
		Detail:    summary,
		Duplicate: duplicate,
	})
	t.trigMu.Unlock()
}

// NotifyOOB records that an asynchronous out-of-band DNSLog callback arrived
// for this task (optionally attributed to intentID), then wakes the planner.
func (t *Task) NotifyOOB(intentID int64, detail string) {
	detail = strings.TrimSpace(detail)
	if detail == "" {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "oob_callback", IntentID: intentID, Detail: detail})
	t.trigMu.Unlock()
	t.endSeedGrace()
	t.Notify()
}

// hasPendingOOB reports whether an asynchronous OOB callback trigger is queued.
// Quiet-mode edge suppression never drops an OOB callback.
func (t *Task) hasPendingOOB() bool {
	t.trigMu.Lock()
	defer t.trigMu.Unlock()
	for _, ev := range t.pendingTriggers {
		if ev.Kind == "oob_callback" {
			return true
		}
	}
	return false
}

// pendingDone returns the intents of the queued worker-finished triggers.
func (t *Task) pendingDone() []int64 {
	t.trigMu.Lock()
	defer t.trigMu.Unlock()
	var ids []int64
	for _, ev := range t.pendingTriggers {
		if ev.Kind == "done" {
			ids = append(ids, ev.IntentID)
		}
	}
	return ids
}

// pendingEvents returns how many triggers are queued.
func (t *Task) pendingEvents() int {
	t.trigMu.Lock()
	defer t.trigMu.Unlock()
	return len(t.pendingTriggers)
}

// dropDuplicateFindings clears the queued triggers and returns true when they are the n
// ones the caller looked at and each of them is a duplicate finding report. Else it keeps
// all and returns false.
func (t *Task) dropDuplicateFindings(n int) bool {
	t.trigMu.Lock()
	defer t.trigMu.Unlock()
	if len(t.pendingTriggers) != n || slices.ContainsFunc(t.pendingTriggers, func(ev agent.TriggerEvent) bool {
		return ev.Kind != "finding" || !ev.Duplicate
	}) {
		return false
	}
	t.pendingTriggers = nil
	return true
}

// drainTriggersIfNoOOB atomically clears pending triggers and returns true
// unless an asynchronous oob_callback, approval or target-health trigger is
// queued, or more workers finished than the done ones the caller looked at, in
// which case all pending triggers are preserved and it returns false.
func (t *Task) drainTriggersIfNoOOB(done int) bool {
	t.trigMu.Lock()
	defer t.trigMu.Unlock()
	for _, ev := range t.pendingTriggers {
		if ev.Kind == "done" {
			done--
		}
		if done < 0 {
			return false
		}
		if ev.Kind == "oob_callback" || ev.Kind == "approval" || (ev.Kind == "hint" && ev.HintOrigin == "target_health") {
			return false
		}
	}
	t.pendingTriggers = nil
	return true
}

// NotifyGoal records that one OR MORE goals were added in a single set_goals call —
// by the human via the main agent — then wakes the planner, so the next round spells
// out "the human added N goals: ..." instead of the planner having to spot new open goals in
// the overview. One call → one trigger event (one set_goals batch counts as a single event, no per-goal spam).
// The event survives an early-returning terminal round (drain happens after the gate),
// so a set_goals that revives a done task still surfaces it once the task is running.
func (t *Task) NotifyGoal(texts []string) {
	if len(texts) == 0 {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "goal", Goals: texts})
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyHint records that one OR MORE hints were added in a single add_hint call —
// by the human via the main agent (origin "human"), or by cross-task orchestration
// (origin "orchestrator") — then wakes the planner, so the next round is told who
// added N strategy hints and looks at them directly instead of having to spot the
// new hint folded into the graph overview.
// One call → one trigger event (a batched add_hint counts as one, not one per hint).
func (t *Task) NotifyHint(origin string, texts []string) {
	if origin == "human" && len(texts) > 0 {
		t.endSeedGrace()
	}
	t.notifyHint(origin, texts, false)
}

// NotifyTransientHealthHint records a target-health warning that reached the
// planner trigger text without being persisted as an exploration graph node,
// retaining the outage identity so a replayed warning can be dropped after
// recovery or a newer outage.
func (t *Task) NotifyTransientHealthHint(origin string, texts []string, taskID, host string, outage uint64) {
	if len(texts) == 0 {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{
		Kind: "hint", Hints: texts, HintOrigin: origin, HintTransient: true,
		HealthTaskID: taskID, HealthHost: host, HealthOutage: outage,
	})
	t.trigMu.Unlock()
	t.Notify()
}

func (t *Task) notifyHint(origin string, texts []string, transient bool) {
	if len(texts) == 0 {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "hint", Hints: texts, HintOrigin: origin, HintTransient: transient})
	t.trigMu.Unlock()
	t.Notify()
}

// RequeueTransientHints puts unpersisted hint triggers and approval triggers
// back in the queue after a failed planning round so a transient warning or an
// operator's decision (#1690) is not lost on a snapshot or provider error
// before the planner sees it. It does not wake the planner: the
// failed round must not immediately start another round on the same error; the
// queued warning rides the next normal heartbeat/recovery trigger.
func (t *Task) RequeueTransientHints(evs []agent.TriggerEvent) {
	var keep []agent.TriggerEvent
	for _, ev := range evs {
		if ev.Kind == "hint" && ev.HintTransient && len(ev.Hints) > 0 || ev.Kind == "approval" {
			keep = append(keep, ev)
		}
	}
	if len(keep) == 0 {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(keep, t.pendingTriggers...)
	t.trigMu.Unlock()
}

// NotifyGoalDeleted records that the human deleted a goal (via overview goal management), then
// wakes the planner so the next round spells out which goal was removed. The event
// survives an early-returning terminal round (drain happens after the gate).
func (t *Task) NotifyGoalDeleted(text string) {
	text = strings.TrimSpace(text)
	if text == "" {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "goal_deleted", Detail: text})
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyGoalEdited records that the human edited a goal (via overview goal management), then wakes
// the planner so the next round spells out the old→new change. The event survives an
// early-returning terminal round (drain happens after the gate).
func (t *Task) NotifyGoalEdited(oldText, newText string) {
	oldText, newText = strings.TrimSpace(oldText), strings.TrimSpace(newText)
	if newText == "" {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "goal_edited", OldGoal: oldText, NewGoal: newText})
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyApproval tells the planner that the operator decided an approval
// request of the task (a target request or a task scope row). A call that
// returned approval_pending no longer waits on it, so without this the planner
// would not learn that the blocked work can run again, or that it must not
// (#1690). A queued approval lets a round past the planner's wait (see
// hasPendingApproval) and survives a quiet round.
func (t *Task) NotifyApproval(text string) {
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "approval", Detail: text})
	t.trigMu.Unlock()
	t.Notify()
}

// approvalEndsWait reports whether a queued approval lets a round past the
// planner's gate (#1690). Only a reported wait ends: the decision is new input
// it may be waiting for, so the wait is cleared and the round plans. A retry
// backoff or a stopped planner keeps its gate.
func (t *Task) approvalEndsWait(ctx context.Context) bool {
	if !t.hasPendingApproval() {
		return false
	}
	p, err := t.Store.PlanningProgress(ctx)
	if err != nil || p.State != "waiting" {
		return false
	}
	if err := t.Store.ResetPlanningProgress(ctx); err != nil {
		log.Printf("[planner] task %s could not clear its wait for an approval: %v", t.ID, err)
		return false
	}
	return true
}

// hasPendingApproval reports whether an approval trigger is queued.
func (t *Task) hasPendingApproval() bool {
	t.trigMu.Lock()
	defer t.trigMu.Unlock()
	for _, ev := range t.pendingTriggers {
		if ev.Kind == "approval" {
			return true
		}
	}
	return false
}

// NotifyGoalWaived records that the operator waived a goal (via overview goal
// management, {"state":"abandoned"} sign-off), then wakes the planner so the next
// round spells out which goal was signed off and why, instead of the planner
// having to infer it from the goal's new state. The event survives an
// early-returning terminal round (drain happens after the gate).
func (t *Task) NotifyGoalWaived(text, reason string) {
	text, reason = strings.TrimSpace(text), strings.TrimSpace(reason)
	if text == "" {
		return
	}
	if reason == "" {
		reason = "no reason recorded"
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "goal_waived", Detail: text + " — operator sign-off reason: " + reason})
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyCancelled records that the human deleted intentID (reason = deletion reason), then
// wakes the planner so the next round spells out which intent was removed and why.
// summary is the intent's text captured before deletion — needed for hard delete,
// where the node is gone by the time the planner reads the trigger. Applies to both
// soft (state='deleted') and hard (physical cascade) delete.
func (t *Task) NotifyCancelled(intentID int64, summary, reason string) {
	if intentID > 0 {
		t.trigMu.Lock()
		t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "cancelled", IntentID: intentID, Summary: summary, Detail: reason})
		t.trigMu.Unlock()
	}
	t.Notify()
}

// drainTriggers returns and clears the trigger events accumulated since the last round.
func (t *Task) drainTriggers() []agent.TriggerEvent {
	t.trigMu.Lock()
	defer t.trigMu.Unlock()
	ev := t.pendingTriggers
	t.pendingTriggers = nil
	return ev
}

// ExtendTaskTimeout adds addSeconds to the task's timeout budget and updates its
// live lifecycle deadline. Returns (newTimeoutSeconds, deadlineUnix, err).
func (m *Manager) ExtendTaskTimeout(id string, addSeconds int) (int, int64, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return 0, 0, err
	}
	m.mu.RLock()
	t := m.tasks[id]
	m.mu.RUnlock()
	if t == nil {
		return 0, 0, pgdb.ErrTaskNotFound
	}
	snap := t.lifecycleSnapshot()
	if isTerminalStatus(snap.Status) {
		return 0, 0, pgdb.ErrTaskTerminal
	}
	if snap.TimeoutSeconds <= 0 {
		return 0, 0, pgdb.ErrTaskTimeoutUnbounded
	}
	newTimeout, dl, err := m.pg.ExtendTaskTimeout(n, addSeconds)
	if err != nil {
		return 0, 0, err
	}
	var dlUnix int64
	if dl != nil {
		dlUnix = dl.Unix()
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.TimeoutSeconds = newTimeout
			if dlUnix > 0 {
				state.DeadlineAt = dlUnix
			}
		})
	}
	m.mu.Unlock()
	return newTimeout, dlUnix, nil
}

// ClearTaskTimeout removes the task's timeout and absolute deadline for a
// non-terminal task and mirrors both on the live handle. It returns
// changed=true only when the task transitioned from bounded to unlimited.
func (m *Manager) ClearTaskTimeout(id string) (bool, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return false, err
	}
	m.mu.RLock()
	t := m.tasks[id]
	m.mu.RUnlock()
	if t == nil {
		return false, pgdb.ErrTaskNotFound
	}
	if isTerminalStatus(t.lifecycleSnapshot().Status) {
		return false, pgdb.ErrTaskTerminal
	}
	changed, err := m.pg.ClearTaskTimeout(n)
	if err != nil {
		return false, err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.TimeoutSeconds = 0
			state.DeadlineAt = 0
		})
	}
	m.mu.Unlock()
	return changed, nil
}
