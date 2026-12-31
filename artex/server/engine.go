package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/jackc/pgx/v5/pgconn"
)

// isFKViolation reports whether err is a Postgres foreign-key violation (SQLSTATE
// 23503) — e.g. an activity insert whose exploration_id has no parent row.
func isFKViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23503"
}

// dropReason classifies why an activity write was dropped, so the log can be
// grouped/analysed by cause rather than by raw error text.
func dropReason(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23503":
			return "fk_violation(23503, parent exploration does not exist)"
		case "23505":
			return "unique_violation(23505)"
		default:
			return "pg_error(" + pgErr.Code + ")"
		}
	}
	return "write_error"
}

// bumpDrop increments and returns the running count of dropped (unpersistable)
// activity records for a task. Concurrent planner + worker emits race here, so the
// counter is an atomic behind sync.Map. The count in the log shows loss scale at a
// glance instead of forcing a grep-and-count.
func (e *Engine) bumpDrop(taskID string) int64 {
	v, _ := e.dropCnt.LoadOrStore(taskID, new(int64))
	return atomic.AddInt64(v.(*int64), 1)
}

// preview collapses newlines and trims s to a short rune-safe snippet for one-line
// log output (avoids dumping a multi-KB summary/detail into the log).
func preview(s string, n int) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return string(r)
}

// model_error (provider/API failure: LLM-layer transient retries exhausted, or the
// stream broke midway after starting). A work that ends this way is neither
// "tried but unfinished" nor a real failure — it is external jitter, so permanently blocking it
// would waste an intent; this terminal state gets a few extra reruns with backoff, and a pause/kill/cancel arriving mid-retry yields to its branch at once.
const (
	modelErrorRetries      = 2               // extra reruns after a model_error finish
	modelErrorRetryBackoff = 3 * time.Second // backoff before each retry
	workControlWaitTimeout = 30 * time.Second
)

var errWorkControlConflict = errors.New("work control conflict")

// retryableWorkerModelError excludes errors already handled by the task router.
// In particular, a quota error after partial streaming advances the task cursor
// for the next LLM call but must not replay this whole intent on the backup.
// A NOA budget refusal is deterministic and never reached the provider, so a
// rerun would only fail the same way.
func retryableWorkerModelError(reason harness.TerminalReason, err error) bool {
	return reason == harness.ReasonModelError && !isTaskLLMRuntimeError(err) && !errors.Is(err, agent.ErrNoaBudget)
}

// Engine drives the event-driven exploration loop with real LLM agents
// (docs §4.3/§4.4): on asset/exploration-graph change (debounced) it wakes the
// planner, which reads the route, queries assets, judges goals and emits intents;
// N concurrent work agents claim intents and execute them. There is no
// simulation mode — an LLM provider is required. The planner/worker can be
// (re)installed at runtime (LLM configured from the UI); the loops always run
// but idle until an LLM is set.
type Engine struct {
	statefulGuardOnce sync.Once
	statefulGuard     *intercept.StatefulTargetGuard
	guardProblem      func() string // Server.guardProblem; nil: no guard
	sandboxClient     SandboxClient
	sandboxMode       string
	sandboxDataDir    string
	m                 *Manager
	debounce          time.Duration
	idlePoll          time.Duration // see workerIdlePoll

	bc *Broadcaster // live activity pub/sub (SSE)

	started sync.Map // taskID -> bool, so Run is idempotent per task
	lastAct sync.Map // taskID -> int64 unix, last planner/worker activity (heartbeat)
	// activityHook is called when task-owned engine work starts; the server uses
	// it to reset the idle-paused sandbox grace timer.
	activityHookMu sync.RWMutex
	activityHook   func(string)
	// mirroredStopHook runs the server-side cleanup for a stop mirrored
	// from the persisted task row (out-of-band DB pause or queue hold):
	// serialized with admission under Server.concMu, it cancels live
	// execution and, for a pause, the chat turn the pause covered. The
	// context is the caller's (the planner task context for the gate), so
	// the concMu wait observes teardown cancellation. chatTurn identifies
	// the turn registered when the pause was mirrored, captured under
	// taskStateMu by mirroredStopChatTurn, so a delayed cleanup cannot
	// cancel a turn accepted after a Resume. Nil when no Server owns this
	// engine; the gate then runs Engine.pause itself.
	mirroredStopHookMu   sync.RWMutex
	mirroredStopHook     func(ctx context.Context, t *Task, pause bool, chatTurn, token uint64)
	mirroredStopChatTurn func(t *Task) uint64
	// Test checkpoints (nil in production): persistedStateCheckpoint fires
	// around the persisted-state read in mirrorPersistedTaskState with
	// phase "before-read" or "after-read", and
	// mirroredStopPublishCheckpoint fires between the pending-cleanup
	// marker store and the engine barrier store while a mirrored stop is
	// being published, so race regression tests can force the exact
	// interleaving instead of sleeping and hoping the goroutine reached it.
	persistedStateCheckpoint      func(t *Task, phase string)
	mirroredStopPublishCheckpoint func(t *Task)
	llmCalls                      sync.Map // taskID -> *int64, actual planner/worker/main-agent LLM calls
	// quiet-mode (#79): open-goal fingerprint recorded at the end of the last
	// completed planning round, per task. Edge-triggered rounds are skipped
	// while it is unchanged and work is still in flight.
	goalFP       sync.Map // taskID -> string (sorted open-goal ids joined)
	planSeen     sync.Map // taskID -> int64, newest node when the last completed round started
	planMarks    sync.Map // taskID -> db.PlanMark at the same moment, missing after a failed round
	paused       sync.Map // taskID -> bool, user-paused (planner + workers idle but loops alive)
	deleting     sync.Map // taskID -> bool, delete barrier (no new task-owned writes)
	killDataDir  string
	killExecPriv ExecPrivilege
	localCleanup func(string, ExecPrivilege) error
	dropCnt      sync.Map // taskID -> *int64, running count of dropped (unpersistable) activity records

	// deleteMu makes installing the delete barrier atomic with registering a new
	// task operation. Once BeginDelete returns, every admitted writer is reflected
	// in inflight and every later writer is rejected.
	deleteMu sync.RWMutex

	// Every long-lived task goroutine (planner, workers and deadline coordinator)
	// runs under one task-scoped context. Successful deletion cancels that context,
	// waits for all goroutines, then releases every task-level Engine reference.
	runtimeMu sync.Mutex
	draining  bool
	runtimes  map[string]*taskRuntime

	// per-task execution context: each planner.Plan / worker.Execute runs under it,
	// so pausing can CANCEL an in-flight run (not just skip the next one). Recreated
	// on resume since cancelling is one-shot. Every cancellation carries a named
	// cause so the activity trace can identify the initiating control path.
	execMu     sync.Mutex
	execCancel map[string]context.CancelCauseFunc
	execCtx    map[string]context.Context

	// Per-work control lets the planner kill a worker and lets the UI pause/cancel
	// one intent without pausing the whole task. The done channel closes only after
	// runWorkerStep has stopped writing and committed its final state.
	workMu sync.Mutex
	work   map[int64]*workExecution

	// steerBox queues planner course-corrections for a running work (keyed by intent
	// id). The worker's PreToolUse hook drains it before its next tool call and hands
	// the message to the model (blocking that call) so it re-plans — no kill needed.
	steerMu  sync.Mutex
	steerBox map[int64][]string
	warnBox  map[int64][]string // automatic stagnation warnings drained by PreToolUse

	plannerRound sync.Map // taskID -> int, planner round counter (for UI round separators)

	// Task-level timeout (see docs/task-timeout-and-settle-design.md):
	timeoutMu    sync.Map // taskID -> *sync.Mutex, serializes settle entry with timeout mutations and deadline cache updates
	settling     sync.Map // taskID -> bool, the task has entered the settlement sequence (stop dispatching/claiming intents)
	deadline     sync.Map // taskID -> int64 unix, absolute deadline (stamped on first run; 0/missing = no limit)
	stamped      sync.Map // taskID -> bool, whether first_run_at has been stamped (once per process)
	inflight     sync.Map // taskID -> *int64, count of in-flight planner.Plan + worker.Execute (for drain)
	coordStarted sync.Map // taskID -> ownership token of the live deadline coordinator (deduplicated across Run/reload)
	outages      sync.Map // taskID -> *huntOutage, AutoAR mode only (autoar_end.go)
	unattended   bool     // AutoAR mode: a hunt ends or pauses by itself (autoar_end.go)
	budgets      sync.Map // taskID -> *agent.BudgetLedger, run budget meter (nil = no budget configured; see engine_budget.go)
	hostBudgets  sync.Map // taskID -> *agent.HostBudget, spend and yield per target host (target_ban.go)
	puctSignals  sync.Map // taskID -> []db.PuctSignal of the last planning round (puct.go)

	// Profile pricing snapshot for live cost-budget metering (see engine_budget.go).
	priceCacheMu     sync.Mutex
	priceCacheGen    uint64
	priceCacheAt     time.Time
	priceCacheByName map[string]*db.LLMProfile
	priceListFn      func() ([]*db.LLMProfile, error) // nil = e.m.pg.ListProfiles; overridden in tests
	pendingCostMu    sync.Mutex
	pendingCost      map[string][]pendingCostUsage
	pendingCostCount atomic.Int64
	unpricedWarned   sync.Map // "<taskID>\x00<profileName>" -> struct{}, warns once per task+profile

	// resolve returns a task's dedicated planner/worker (wired by the server as the
	// authoritative task-router). nil,nil means this task is deliberately unavailable
	// (for example an exhausted failover chain) — there is no global-pair fallback.
	resolve              func(t *Task) (*agent.Planner, *agent.Worker)
	resolveAuthoritative bool
	// readiness reports whether a global LLM provider is configured — the signal behind
	// Ready()/the llm_configured indicator. Wired once at startup; nil → not ready.
	readiness func() bool
	// frontierGateReset clears in-memory planner completeness-gate state for a
	// cached task planner without building a bundle when none exists yet.
	frontierGateReset func(taskID string)
	// stallEscalation returns the context of a worker run, on the escalation LLM profile
	// when the last intents of the task led nowhere (wired by the server, nil = never).
	stallEscalation func(ctx context.Context, t *Task, intent *db.Node) context.Context
	// plannerEscalation does the same for a planning round of planner.
	plannerEscalation func(ctx context.Context, t *Task, planner *agent.Planner) context.Context
	// scoutProfile does the same for a worker run whose intent is plain reconnaissance.
	scoutProfile func(ctx context.Context, t *Task, intent *db.Node) context.Context
}

type taskRuntime struct {
	ctx    context.Context
	cancel context.CancelCauseFunc
	wg     sync.WaitGroup
}

type workExecution struct {
	taskID string // owning task id, for task-scoped warnings
	cancel context.CancelCauseFunc
	done   chan error
	action string // user action: pause | cancel

	repairs *agent.PocRepairs // nil when repair contexts are off
}

// nextPlannerRound returns the next planner round number for a task (1-based).
func (e *Engine) nextPlannerRound(taskID string) int {
	v, _ := e.plannerRound.LoadOrStore(taskID, 0)
	n := v.(int) + 1
	e.plannerRound.Store(taskID, n)
	return n
}

// SetSandbox configures the runner client and mode used by the engine.
func (e *Engine) SetSandbox(client SandboxClient, mode, dataDir string) {
	e.sandboxClient = client
	e.sandboxMode = mode
	e.sandboxDataDir = dataDir
}

func (e *Engine) killSandboxTask(taskID string) error {
	return e.killSandboxTaskContext(context.Background(), taskID)
}

func (e *Engine) killSandboxTaskContext(ctx context.Context, taskID string) error {
	if e.sandboxMode != sandbox.ModeRequired {
		return nil
	}
	if e.sandboxClient == nil {
		return sandbox.ErrRunnerUnavailable
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	kctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	resp, err := e.sandboxClient.Kill(kctx, taskID)
	if errors.Is(err, sandbox.ErrNotFound) {
		return confirmMissingSandbox(kctx, e.m, e.sandboxClient, taskID)
	}
	if err == nil && !resp.Killed {
		err = errors.New("runner did not confirm task cleanup")
	}
	if err != nil {
		log.Printf("[sandbox] kill task %s: %v", taskID, err)
	}
	return err
}

func (e *Engine) withBashLoopHooks(ctx context.Context) context.Context {
	if e == nil || e.m == nil || e.m.traffic == nil {
		return ctx
	}
	tr := e.m.traffic
	if tr.BashLoopGuard() == nil {
		return ctx
	}
	return agent.WithReconCoverage(agent.WithBashLoopHooks(ctx, bashLoopHooks(tr)), tr.ReconCoverage)
}

func (e *Engine) withTaskSandbox(ctx context.Context, taskID string) context.Context {
	ctx = e.withBashLoopHooks(ctx)
	if e.sandboxMode != sandbox.ModeRequired {
		return ctx
	}
	var pg *db.DB
	if e.m != nil {
		pg = e.m.pg
	}
	info := taskSandboxRunInfo(pg, e.sandboxDataDir, taskID)
	if e.m != nil {
		if t, ok := e.m.Task(taskID); ok {
			info.WorkerMemoryProfile = sandbox.WorkerMemoryProfile(t.WorkerMemoryProfile)
		}
	}
	if e.m != nil && e.m.interceptor != nil {
		info.ReviewPathAccess = e.m.interceptor.Judge
		info.PathAccessReviewCurrent = e.m.interceptor.JudgeConfigCurrentTx
	}
	if pg != nil {
		info.ResolveScope = func() ([]string, []string) {
			fresh := taskSandboxRunInfo(pg, e.sandboxDataDir, taskID)
			return fresh.ScopeDomains, fresh.ScopeCIDRs
		}
	}
	return agent.WithSandboxRunInfo(ctx, info)
}

// Pause stops a task: marks it paused AND cancels any in-flight planner/worker run
// for it (a long worker.Execute would otherwise keep going until it finishes).
// SetKillSwitchConfig configures the data directory and executor privilege used
// by Pause/BeginDelete to terminate escaped local child trees (setsid/nohup/daemons).
func (e *Engine) SetKillSwitchConfig(dataDir string, priv ExecPrivilege) {
	e.killDataDir = dataDir
	e.killExecPriv = priv
}

func (e *Engine) killLocalTask(taskID string) error {
	dropWaitingBrowsers(taskID)
	taskDir := ""
	if e.killDataDir != "" && taskID != "" {
		taskDir = filepath.Join(e.killDataDir, "tasks", taskID)
	}
	cleanup := e.localCleanup
	if cleanup == nil {
		cleanup = KillLocalTaskProcesses
	}
	err := cleanup(taskDir, e.killExecPriv)
	if err != nil {
		log.Printf("[pause] task %s: local process cleanup incomplete: %v", taskID, err)
	}
	return err
}

func (e *Engine) Pause(taskID string, cause error) {
	_ = e.pause(taskID, cause)
}

// holdExecution installs the panel barrier even when there is no worker yet.
func (e *Engine) holdExecution(taskID string, cause error) {
	e.paused.Store(taskID, true)
	e.cancelExec(taskID, cause)
}

func (e *Engine) pause(taskID string, cause error) error {
	e.holdExecution(taskID, cause)
	if e.sandboxMode == sandbox.ModeRequired {
		return e.killSandboxTask(taskID)
	}
	return e.killLocalTask(taskID)
}

// BeginDelete installs an execution barrier before task data/files are removed.
// The temporary pause is not a user pause. The server serializes this transition
// with lifecycle admission and tells AbortDelete whether the persisted task is
// paused/queued if cleanup fails.
func (e *Engine) BeginDelete(taskID string) bool {
	e.deleteMu.Lock()
	if _, loaded := e.deleting.LoadOrStore(taskID, true); loaded {
		e.deleteMu.Unlock()
		return false
	}
	e.paused.Store(taskID, true)
	e.deleteMu.Unlock()
	e.cancelExec(taskID, agent.AbortTaskDeleted)
	if e.sandboxMode == sandbox.ModeRequired {
		e.killSandboxTask(taskID)
	} else {
		e.killLocalTask(taskID)
	}
	return true
}

func (e *Engine) AbortDelete(taskID string, keepPaused bool) {
	e.deleteMu.Lock()
	if !e.IsDeleting(taskID) {
		e.deleteMu.Unlock()
		return
	}
	e.deleting.Delete(taskID)
	if !keepPaused {
		e.paused.Delete(taskID)
	}
	e.deleteMu.Unlock()
	if !keepPaused && e.m != nil {
		if t, ok := e.m.Task(taskID); ok {
			t.Notify()
		}
	}
}

func (e *Engine) IsDeleting(taskID string) bool {
	_, ok := e.deleting.Load(taskID)
	return ok
}

// registerTaskRoutines reserves count goroutines in the task runtime. Callers
// hold deleteMu for reading so StopTask cannot race WaitGroup.Add with Wait.
func (e *Engine) registerTaskRoutines(parent context.Context, taskID string, count int) *taskRuntime {
	e.runtimeMu.Lock()
	defer e.runtimeMu.Unlock()
	if e.draining {
		return nil
	}
	rt := e.runtimes[taskID]
	if rt == nil {
		ctx, cancel := context.WithCancelCause(parent)
		rt = &taskRuntime{ctx: ctx, cancel: cancel}
		e.runtimes[taskID] = rt
	}
	rt.wg.Add(count)
	return rt
}

func runTaskRoutine(rt *taskRuntime, fn func(context.Context)) {
	go func() {
		defer rt.wg.Done()
		fn(rt.ctx)
	}()
}

// Wait blocks until the task goroutines registered at the moment of the call,
// and every admitted task operation, have finished, or until ctx ends. It
// refuses new registrations and new beginTaskOperation calls first. Goroutines
// that were already running are cancelled with AbortShutdown. That cancel does
// not write a terminal task status, and an in-flight intent claim stays running
// so the next start can reset it to open. Detached chat runs are not in a task
// WaitGroup; they are counted in inflight and Wait stays until they return.
func (e *Engine) Wait(ctx context.Context) error {
	if e == nil {
		return nil
	}
	e.runtimeMu.Lock()
	e.draining = true
	groups := make([]*sync.WaitGroup, 0, len(e.runtimes))
	for _, rt := range e.runtimes {
		if rt == nil {
			continue
		}
		if rt.cancel != nil {
			rt.cancel(agent.AbortShutdown)
		}
		groups = append(groups, &rt.wg)
	}
	e.runtimeMu.Unlock()
	for _, wg := range groups {
		if err := waitGroup(ctx, wg); err != nil {
			return err
		}
	}
	for e.inflightTotal() > 0 {
		timer := time.NewTimer(20 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return nil
}

func waitGroup(ctx context.Context, wg *sync.WaitGroup) error {
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// StopTask permanently stops every long-lived goroutine and removes all Engine
// state for a successfully deleted task. The delete barrier remains installed
// until cleanup finishes, so no new task operation can race the teardown.
func (e *Engine) StopTask(taskID string) {
	e.deleteMu.Lock()
	e.deleting.Store(taskID, true)
	e.deleteMu.Unlock()

	e.cancelExec(taskID, agent.AbortTaskDeleted)
	e.killSandboxTask(taskID)
	e.runtimeMu.Lock()
	rt := e.runtimes[taskID]
	if rt != nil {
		rt.cancel(agent.AbortTaskDeleted)
	}
	e.runtimeMu.Unlock()
	if rt != nil {
		rt.wg.Wait()
	}

	e.execMu.Lock()
	if cancel := e.execCancel[taskID]; cancel != nil {
		cancel(agent.AbortTaskDeleted)
	}
	delete(e.execCancel, taskID)
	delete(e.execCtx, taskID)
	e.execMu.Unlock()

	e.runtimeMu.Lock()
	if e.runtimes[taskID] == rt {
		delete(e.runtimes, taskID)
	}
	e.runtimeMu.Unlock()

	e.started.Delete(taskID)
	e.lastAct.Delete(taskID)
	e.llmCalls.Delete(taskID)
	e.paused.Delete(taskID)
	e.dropCnt.Delete(taskID)
	e.plannerRound.Delete(taskID)
	e.planSeen.Delete(taskID)
	e.planMarks.Delete(taskID)
	e.settling.Delete(taskID)
	e.deadline.Delete(taskID)
	e.stamped.Delete(taskID)
	e.inflight.Delete(taskID)
	e.coordStarted.Delete(taskID)
	e.budgets.Delete(taskID)
	e.outages.Delete(taskID)
	e.hostBudgets.Delete(taskID)
	e.puctSignals.Delete(taskID)
	e.clearPendingCost(taskID)
	e.clearUnpricedWarnings(taskID)
	e.timeoutMu.Delete(taskID)
	e.deleteMu.Lock()
	e.deleting.Delete(taskID)
	e.deleteMu.Unlock()
}

// cancelExec cancels a task's current per-task exec context (any in-flight
// planner.Plan / worker.Execute), if present. Shared by Pause and the settle
// sequence's hard-drain backstop.
func (e *Engine) cancelExec(taskID string, cause error) {
	e.execMu.Lock()
	if cancel := e.execCancel[taskID]; cancel != nil {
		cancel(cause)
	}
	e.execMu.Unlock()
}

// cancelExecIfCurrent cancels only when ctx is still the task's current
// exec context. A planner round that judged completion uses it so the
// cancellation stays bound to the completing execution: if the goal was
// reopened after completion committed and an operator Resume already
// admitted a successor run (a fresh exec context), the old round must
// not cancel the new run's workers.
func (e *Engine) cancelExecIfCurrent(taskID string, ctx context.Context, cause error) {
	e.execMu.Lock()
	if e.execCtx[taskID] == ctx {
		if cancel := e.execCancel[taskID]; cancel != nil {
			cancel(cause)
		}
	}
	e.execMu.Unlock()
}

// Resume un-pauses a task and nudges a fresh planning round. The next exec under
// it gets a fresh (uncancelled) context. It leaves the planner recovery state
// (planner_progress) alone: automatic resumes (a compensated pause or
// admission, a queue start) must not clear needs_attention. An operator resume
// calls ResumePlanning after it.
func (e *Engine) Resume(t *Task) {
	// BeginDelete owns the pause barrier once deletion starts. A concurrent
	// resume must never clear it and let a planner/worker re-enter while cleanup
	// is waiting for task operations to drain.
	if t == nil {
		return
	}
	e.deleteMu.RLock()
	defer e.deleteMu.RUnlock()
	if e.IsDeleting(t.ID) {
		return
	}
	e.paused.Delete(t.ID)
	e.putBackFinished(t) // AutoAR
	t.Notify()
}

// markBanResume advances the task's reset generation and marks active bans for
// recheck/no-auto-pause before a resumed task becomes runnable, so an already
// queued BanPauseDue cannot re-pause it before ResumePlanning runs.
func (e *Engine) markBanResume(t *Task) {
	if t == nil || e == nil || e.IsDeleting(t.ID) {
		return
	}
	t.planResets.Add(1)
	if e.m != nil && e.m.stagnation != nil && e.m.stagnation.health != nil {
		e.m.stagnation.health.RecheckBans(t.ID)
	}
}

// ResumePlanning clears the planner recovery state (planner_progress) and
// nudges a fresh planning round, leaving the pause and admission state alone.
// Only operator actions call it, after Resume: the resume task control (whose
// admission resumes the task, or queues it) and resume_planning.
func (e *Engine) ResumePlanning(t *Task) {
	if t == nil || e.IsDeleting(t.ID) {
		return
	}
	if t.Store != nil {
		e.endModelWait(t.ID)
		// A round still running can save its failure after this reset; it
		// sees the counter change and clears the state again (plannerLoop).
		t.planResets.Add(1)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		if err := t.Store.ResetPlanningProgress(ctx); err != nil {
			log.Printf("[planner] task %s could not clear recovery state on resume: %v", t.ID, err)
		}
		cancel()
	}
	if e.m != nil && e.m.stagnation != nil && e.m.stagnation.health != nil {
		// Mark active bans for recheck and no-auto-pause synchronously with
		// the operator resume so an already queued BanPauseDue cannot pause
		// the task again before the next scanBans tick.
		e.m.stagnation.health.RecheckBans(t.ID)
	}
	t.Notify()
}

// execContextFor returns a live per-task context derived from parent, recreating
// it if a prior pause cancelled it.
func (e *Engine) execContextFor(parent context.Context, taskID string) context.Context {
	e.execMu.Lock()
	defer e.execMu.Unlock()
	if e.IsPaused(taskID) {
		// never hand out a live context while paused (guards the claim→Execute race)
		c, cancel := context.WithCancelCause(parent)
		cancel(agent.AbortPausedRaceGuard)
		return c
	}
	if c := e.execCtx[taskID]; c != nil && c.Err() == nil {
		return c
	}
	c, cancel := context.WithCancelCause(parent)
	e.execCtx[taskID] = c
	e.execCancel[taskID] = cancel
	return c
}

// IsPaused reports whether a task is user-paused.
func (e *Engine) IsPaused(taskID string) bool {
	v, ok := e.paused.Load(taskID)
	return ok && v.(bool)
}

// Started reports whether the engine loops are running for a task.
func (e *Engine) Started(taskID string) bool {
	_, ok := e.started.Load(taskID)
	return ok
}

// LastActivity returns the unix time of the last planner/worker activity for a
// task (0 if none yet).
func (e *Engine) LastActivity(taskID string) int64 {
	if v, ok := e.lastAct.Load(taskID); ok {
		return v.(int64)
	}
	return 0
}

// BeginLLMCall/EndLLMCall track actual provider calls separately from the
// scheduler's task-operation counter. A task can have live loops while all of
// them are waiting for a trigger; that state must remain idle in the UI.
func (e *Engine) BeginLLMCall(taskID string) {
	unlock := e.lockTaskSandbox(taskID)
	defer unlock()
	e.notifyActivity(taskID)
	v, _ := e.llmCalls.LoadOrStore(taskID, new(int64))
	atomic.AddInt64(v.(*int64), 1)
}

func (e *Engine) EndLLMCall(taskID string) {
	e.notifyActivity(taskID)
	if v, ok := e.llmCalls.Load(taskID); ok {
		p := v.(*int64)
		if atomic.AddInt64(p, -1) <= 0 {
			atomic.StoreInt64(p, 0)
		}
	}
}

func (e *Engine) ActiveLLMCalls(taskID string) int64 {
	if v, ok := e.llmCalls.Load(taskID); ok {
		return atomic.LoadInt64(v.(*int64))
	}
	return 0
}

func (e *Engine) touch(taskID string) {
	e.lastAct.Store(taskID, time.Now().Unix())
	e.notifyActivity(taskID)
}

func (e *Engine) lockTaskSandbox(taskID string) func() {
	if e == nil || e.m == nil {
		return func() {}
	}
	return e.m.lockTaskSandbox(taskID)
}

// SetActivityHook registers a callback invoked when task-owned engine work starts.
func (e *Engine) SetActivityHook(fn func(string)) {
	e.activityHookMu.Lock()
	e.activityHook = fn
	e.activityHookMu.Unlock()
}

// SetMirroredStopHook registers the server-side cleanup for a persisted
// stop mirrored from the task row, plus the lookup that identifies the
// chat turn registered at mirror time. pause distinguishes an
// operator-style pause (chat turn cancelled too) from a queue hold, and
// token is the cleanup ownership token the mirror installed: the cleanup
// acts only while that token is still pending.
func (e *Engine) SetMirroredStopHook(fn func(ctx context.Context, t *Task, pause bool, chatTurn, token uint64), chatTurn func(t *Task) uint64) {
	e.mirroredStopHookMu.Lock()
	e.mirroredStopHook = fn
	e.mirroredStopChatTurn = chatTurn
	e.mirroredStopHookMu.Unlock()
}

func (e *Engine) notifyActivity(taskID string) {
	if e == nil || taskID == "" {
		return
	}
	e.activityHookMu.RLock()
	fn := e.activityHook
	e.activityHookMu.RUnlock()
	if fn != nil {
		fn(taskID)
	}
}

func NewEngine(m *Manager) *Engine {
	enableLocalKillSubreaper()
	e := &Engine{m: m, debounce: 800 * time.Millisecond, idlePoll: workerIdlePoll, bc: NewBroadcaster(),
		execCancel: map[string]context.CancelCauseFunc{}, execCtx: map[string]context.Context{},
		work: map[int64]*workExecution{}, steerBox: map[int64][]string{}, warnBox: map[int64][]string{},
		runtimes: map[string]*taskRuntime{}}
	if m != nil {
		m.engine.Store(e)
	}
	return e
}

// registerWork records the cancel for the work currently running intentID.
func (e *Engine) registerWork(intentID int64, cancel context.CancelCauseFunc) {
	e.registerWorkForTask("", intentID, cancel)
}

// registerWorkForTask records the cancel and owning task for the work running
// intentID.
func (e *Engine) registerWorkForTask(taskID string, intentID int64, cancel context.CancelCauseFunc) {
	e.workMu.Lock()
	alone := true
	for id, run := range e.work {
		if id != intentID && run.taskID == taskID {
			alone = false
		}
	}
	e.work[intentID] = &workExecution{taskID: taskID, cancel: cancel, done: make(chan error, 1)}
	e.workMu.Unlock()
	if e.m != nil {
		e.m.stagnation.intentStarted(taskID, intentID, alone)
	}
}

// detachWork removes the live control handle once Execute has returned. complete
// must be called after the final intent state write so a waiting cancel handler can
// safely delete the worker's blackboard output without racing a late write.
func (e *Engine) detachWork(intentID int64) (action string, complete func(error)) {
	e.workMu.Lock()
	run := e.work[intentID]
	if run != nil {
		delete(e.work, intentID)
		action = run.action
		run.cancel(agent.AbortWorkFinished) // release resources (no-op if already cancelled)
	}
	e.steerMu.Lock()
	delete(e.steerBox, intentID) // drop any undelivered steering for a finished work
	delete(e.warnBox, intentID)
	e.steerMu.Unlock()
	e.workMu.Unlock()
	if run == nil {
		return action, func(error) {}
	}
	if e.m != nil {
		e.m.stagnation.intentEnded(run.taskID, intentID)
	}
	return action, func(err error) { run.done <- err }
}

// ControlWork requests a user-visible pause or cancellation and waits until the
// worker has fully stopped writing. Cancellation cleanup is performed by the API
// handler after this returns; pause state is committed by runWorkerStep itself.
func (e *Engine) ControlWork(ctx context.Context, intentID int64, action string) error {
	return e.ControlWorkWithCause(ctx, intentID, action, nil)
}

// ControlWorkWithCause requests a pause/cancel with an optional explicit AbortCause
// (e.g. agent.AbortOperatorHandoff for ask_operator pauses).
func (e *Engine) ControlWorkWithCause(ctx context.Context, intentID int64, action string, customCause error) error {
	if action != "pause" && action != "cancel" {
		return fmt.Errorf("unsupported work action %q", action)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	e.workMu.Lock()
	run := e.work[intentID]
	if run == nil {
		e.workMu.Unlock()
		return fmt.Errorf("%w: intent %d currently has no running work (it may have finished or was never claimed)", errWorkControlConflict, intentID)
	}
	if run.action != "" {
		e.workMu.Unlock()
		return fmt.Errorf("%w: intent %d is executing the %s operation", errWorkControlConflict, intentID, run.action)
	}
	run.action = action
	done := run.done
	cause := customCause
	if cause == nil {
		cause = error(agent.AbortWorkPausedByUser)
		if action == "cancel" {
			cause = agent.AbortWorkCancelledByUser
		}
	}
	run.cancel(cause)
	e.workMu.Unlock()

	timer := time.NewTimer(workControlWaitTimeout)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		e.releaseWorkControl(intentID, run, action)
		return fmt.Errorf("waiting for intent %d %s to settle: %w", intentID, action, ctx.Err())
	case <-timer.C:
		e.releaseWorkControl(intentID, run, action)
		return fmt.Errorf("waiting for intent %d %s to settle: %w", intentID, action, context.DeadlineExceeded)
	}
}

// releaseWorkControl drops only this caller's reservation after its wait is
// cancelled. The work context stays cancelled; runWorkerStep recognizes the
// named cancellation cause and settles the intent into the recoverable paused
// state even if the HTTP caller has gone away.
func (e *Engine) releaseWorkControl(intentID int64, run *workExecution, action string) {
	e.workMu.Lock()
	if current := e.work[intentID]; current == run && current.action == action {
		current.action = ""
	}
	e.workMu.Unlock()
}

// SteerWork queues a mid-run course-correction for the work running intentID (the
// planner's steer_work tool). The worker delivers it before its next tool call and
// re-plans — no kill. Errors if no work is currently running that intent.
func (e *Engine) SteerWork(intentID int64, msg string) error {
	if strings.TrimSpace(msg) == "" {
		return fmt.Errorf("steering message must not be empty")
	}
	e.workMu.Lock()
	running := e.work[intentID] != nil
	e.workMu.Unlock()
	if !running {
		return fmt.Errorf("intent %d currently has no running work (it may have finished or was never claimed)", intentID)
	}
	e.steerMu.Lock()
	e.steerBox[intentID] = append(e.steerBox[intentID], msg)
	e.steerMu.Unlock()
	return nil
}

// drainSteer pops the oldest queued steering message for intentID (FIFO), if any.
func (e *Engine) drainSteer(intentID int64) (string, bool) {
	e.steerMu.Lock()
	defer e.steerMu.Unlock()
	return popQueued(e.steerBox, intentID)
}

// WarnWork queues an automatic stagnation warning for a running work. The
// worker's PreToolUse hook drains it and blocks the next tool call.
func (e *Engine) WarnWork(intentID int64, msg string) error {
	if strings.TrimSpace(msg) == "" {
		return fmt.Errorf("stagnation warning must not be empty")
	}
	e.workMu.Lock()
	if e.work[intentID] == nil {
		e.workMu.Unlock()
		return fmt.Errorf("intent %d currently has no running work", intentID)
	}
	e.steerMu.Lock()
	if e.warnBox == nil {
		e.warnBox = map[int64][]string{}
	}
	if len(e.warnBox[intentID]) < 8 {
		e.warnBox[intentID] = append(e.warnBox[intentID], msg)
	} else if strings.HasPrefix(msg, "[Target health]") {
		// Prioritize target-health warnings when exempt tool calls have left
		// the queue filled with stagnation advisories.
		q := e.warnBox[intentID]
		for i, existing := range q {
			if !strings.HasPrefix(existing, "[Target health]") {
				q = append(q[:i], q[i+1:]...)
				e.warnBox[intentID] = append(q, msg)
				break
			}
		}
	}
	e.steerMu.Unlock()
	e.workMu.Unlock()
	return nil
}

// WarnTask queues a warning for every running work of the task: an outage of the
// target, or a stagnant endpoint that no intent could be found for.
func (e *Engine) WarnTask(taskID string, msg string) {
	if strings.TrimSpace(taskID) == "" || strings.TrimSpace(msg) == "" {
		return
	}
	var intents []int64
	e.workMu.Lock()
	for id, run := range e.work {
		if run.taskID == taskID {
			intents = append(intents, id)
		}
	}
	e.workMu.Unlock()
	for _, id := range intents {
		_ = e.WarnWork(id, msg)
	}
}

func (e *Engine) drainWarn(intentID int64) (string, bool) {
	e.steerMu.Lock()
	defer e.steerMu.Unlock()
	return popQueued(e.warnBox, intentID)
}

// drainWarnForTool pops the first queued warning that applies to the tool call
// (name, input), leaving non-matching warnings queued for later probe calls.
func (e *Engine) drainWarnForTool(intentID int64, name string, input []byte) (string, bool) {
	e.steerMu.Lock()
	defer e.steerMu.Unlock()
	q := e.warnBox[intentID]
	for i, msg := range q {
		if !warningAppliesToTool(msg, name, input) {
			continue
		}
		if len(q) == 1 {
			delete(e.warnBox, intentID)
		} else {
			e.warnBox[intentID] = append(q[:i], q[i+1:]...)
		}
		return msg, true
	}
	return "", false
}

// isWritebackTool reports whether name persists worker findings, facts,
// coverage, or assets. Neither planner steering nor automatic warnings should
// cancel a write-back call mid-flight.
func isWritebackTool(name string) bool {
	switch name {
	case "record_fact", "report_finding", "update_finding_report", "record_coverage", "insert_assets":
		return true
	}
	return false
}

// warningAppliesToTool reports whether an automatic stagnation or target-health
// warning should intercept the tool call (name, input). Write-back and core
// inspection tools are never blocked so workers can always persist conclusions
// or inspect traffic. Target-health warnings intercept all other tool calls,
// while stagnation warnings use a positive allowlist of target-probing tools
// (excluding compiled protocol/concurrency pivots such as RaceHTTP, AuthMatrix,
// verify_*, and RawHTTP desync_probe / waf_differential) so local, file,
// coordination, and reporting tools are never blocked. An exempted call leaves
// the warning queued.
func warningAppliesToTool(msg, name string, input []byte) bool {
	if inner, innerInput, ok := intercept.UnwrapExtraTool(name, input); ok && intercept.DeferrableBuiltin(inner) {
		name, input = inner, innerInput
	}
	if isWritebackTool(name) {
		return false
	}
	switch name {
	case "node_detail", "lease_status", "wait_for_lease", "SearchExtraTools", "oob_check":
		return false
	}
	if strings.HasPrefix(name, "traffic_") || strings.HasPrefix(name, "list_") ||
		strings.HasPrefix(name, "get_") || strings.HasPrefix(name, "search_") {
		return false
	}
	if strings.HasPrefix(msg, "[Target health]") {
		return true
	}
	return stagnationAppliesToTool(name, input)
}

// stagnationAppliesToTool reports whether a stagnation warning should intercept
// the tool call (name, input). It allowlists target-probing tools (and deferred
// non-builtin tools run via ExecuteExtraTool) so non-network local, file,
// coordination, reporting, inspection, and compiled pivot tools are never
// blocked.
func stagnationAppliesToTool(name string, input []byte) bool {
	if intercept.IsNoTargetTool(name) {
		return false
	}
	switch name {
	case "Bash", "WebFetch", "py_exec", "batch_probe", "probe_body_contract", "param_mine",
		"shell_open", "shell_send", "Monitor", "ExecuteExtraTool":
		return true
	case "RawHTTP":
		return !rawHTTPUsesStructuredCompiler(input)
	case "browser_sessions":
		return false
	}
	return strings.HasPrefix(name, "mcp__") ||
		strings.HasPrefix(name, "browser_") ||
		strings.HasPrefix(name, "SharedBrowser")
}

// rawHTTPUsesStructuredCompiler reports whether a RawHTTP tool input invokes
// the compiled desync_probe or waf_differential mode with a non-empty object.
func rawHTTPUsesStructuredCompiler(input []byte) bool {
	if len(input) == 0 {
		return false
	}
	var payload struct {
		DesyncProbe     map[string]any `json:"desync_probe"`
		WAFDifferential map[string]any `json:"waf_differential"`
	}
	if json.Unmarshal(input, &payload) != nil {
		return false
	}
	hasValue := func(m map[string]any) bool {
		for _, v := range m {
			if v == nil {
				continue
			}
			switch x := v.(type) {
			case string:
				if strings.TrimSpace(x) != "" {
					return true
				}
			case []any:
				if len(x) > 0 {
					return true
				}
			case map[string]any:
				if len(x) > 0 {
					return true
				}
			default:
				return true
			}
		}
		return false
	}
	return hasValue(payload.DesyncProbe) || hasValue(payload.WAFDifferential)
}

// steerHooks wraps the guard's hook runner so the planner can steer a running work:
// before each tool call it drains a queued course-correction (if any) and blocks the
// call, handing the message back to the model — which re-plans its next step instead
// of running the tool. No queued message → the guard behaves exactly as before.
// It also handles rerunning "idle turns"; see Stop.
type steerHooks struct {
	inner   harness.HookRunner
	drain   func() (string, bool)
	warn    func() (string, bool)
	warnFor func(name string, input []byte) (string, bool)
	// nudges counts the idle-turn reruns already injected for this intent, capped by
	// limit. It is a pointer: the harness holds a copy of steerHooks, and the count must be shared.
	nudges *atomic.Int64
	// limit caps the number of idle-turn reruns; Engine.emptyTurnNudgeLimit() parses it
	// from the "empty response retry count". <=0 = do not intervene (the user explicitly disabled this layer).
	limit int
	// label looks like "worker-1 · #42"; used only for logging.
	label string
	// budget meters this intent's run (nil = no budget). Once exhausted, every tool
	// but the write-back ones is refused with the wrap-up instruction.
	budget *agent.IntentMeter
}

// Default number of reruns for idle turns (thinking only, neither body text nor tool
// calls), kept aligned with the SDK's built-in empty-response retry default
// (emptyResponseRetries in norma/llm/openai.go) — the two layers share one knob, so unconfigured behavior should match too. See Engine.emptyTurnNudgeLimit.
//
// Note this number is a per-intent total, not "how many in a row": the harness's own
// stopHookActive already limits consecutive idling to a single nudge — if the turn after
// that nudge is still idle, the Stop hook is not called again and the run just ends;
// only a real tool turn refreshes the quota (norma/harness/query.go:534). So this gate blocks the pathological "tool → idle → nudge → tool → idle" loop from burning the intent budget.
const defaultEmptyTurnNudges = 2

// emptyTurnNudge is the rerun instruction injected on an idle turn.
//
// Such a turn looks like a natural end to the harness (stop_reason=end_turn with no
// tool_use), and none of the five LLM retry layers applies — it is not an error, the
// model "finished thinking but never acted". The SDK's empty-response retry cannot
// reach it either: it judges emptiness by "did any event get yielded", and thinking
// deltas are themselves events (SEThinkingDelta in norma/llm/openai.go), so
// thinking-only is not empty. That layer also resends the whole prompt verbatim; for an idle turn dictated by the shape of the context, resending only makes the model think again. Here we append an instruction instead, letting it continue with the thinking it already produced — only a changed input gives reason for different behavior.
const emptyTurnNudge = "[Idle-turn reminder] Your last turn produced only thinking — no body reply and no tool calls — " +
	"so this turn yielded nothing. Execute the next step you just planned: either call a tool or write your conclusion. Do not repeat the thinking."

// isThinkingOnlyTurn reports whether the latest assistant turn produced neither
// text nor a tool call — i.e. the model spent the whole round thinking.
func isThinkingOnlyTurn(messages []llm.Message) bool {
	for _, m := range slices.Backward(messages) {
		if m.Role != llm.RoleAssistant {
			continue
		}
		return strings.TrimSpace(m.Text()) == "" && len(m.ToolUses()) == 0
	}
	return false
}

func (h steerHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if h.drain != nil && !isWritebackTool(name) {
		if msg, ok := h.drain(); ok {
			return true, "[Planner real-time steering] " + msg +
				"\n(This is the planner's immediate instruction for this intent; the tool call was not executed - adjust your next step accordingly. If it conflicts with your current plan, this takes precedence.)", nil
		}
	}
	var warnMsg string
	var hasWarn bool
	if h.warnFor != nil {
		warnMsg, hasWarn = h.warnFor(name, input)
	} else if h.warn != nil {
		warnMsg, hasWarn = h.warn()
	}
	if hasWarn {
		if strings.HasPrefix(warnMsg, "[Target health]") {
			return true, warnMsg +
				"\n(This is an automatic target-health warning for this intent; the tool call was not executed - verify the target is reachable before continuing.)", nil
		}
		return true, "[Stagnation detector] " + warnMsg +
			"\n(This is an automatic warning for this intent; the tool call was not executed - vary the probe or record the negative result before continuing.)", nil
	}
	if h.budget != nil && agent.BudgetWrapupBlocks(name) && h.budget.Exhausted() {
		return true, agent.WorkerBudgetWrapup, nil
	}
	if h.inner != nil {
		return h.inner.PreToolUse(ctx, name, input)
	}
	return false, "", nil
}

func (h steerHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

// Stop adds an "idle turn" rerun layer on top of guard's existing semantics: when
// the model emitted only thinking — neither body text nor tool calls — the harness
// treats it as a natural end and finishes with an empty summary (ReasonCompleted +
// asst.Text() in query.go), leaving an unfinished intent stranded mid-way. Inject a rerun instruction here so the model continues with the thinking it already produced.
func (h steerHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	var (
		prevent  bool
		blocking []string
		msg      string
	)
	if h.inner != nil {
		prevent, blocking, msg = h.inner.Stop(ctx, messages)
	}
	// inner has already decided to hard-stop, or is already injecting its own rerun message → respect it and add nothing.
	// limit<=0 = the user configured the "empty response retry count" as -1, i.e. explicitly disabled this layer.
	if prevent || len(blocking) > 0 || h.nudges == nil || h.limit <= 0 || !isThinkingOnlyTurn(messages) {
		return prevent, blocking, msg
	}
	// A refused turn is empty as well, but there the provider declined the request;
	// the model did not think and forget to act. A rerun resends the same
	// conversation and is refused again, so let the run end and be reported as a
	// refusal (terminalText) instead.
	if stop := agent.LastStopReason(ctx); agent.IsRefusalStop(stop) {
		log.Printf("[work %s] provider refused the turn (stop_reason=%s), not injecting an idle-turn rerun", h.label, stop)
		return prevent, blocking, msg
	}
	n := h.nudges.Add(1)
	if n > int64(h.limit) {
		log.Printf("[work %s] idle turns (thinking only, no body text, no tools) reached the rerun cap %d, letting it finish", h.label, h.limit)
		return prevent, blocking, msg
	}
	log.Printf("[work %s] idle turn (thinking only, no body text, no tools), injecting rerun instruction (%d/%d)", h.label, n, h.limit)
	return false, []string{emptyTurnNudge}, ""
}

// KillWork cancels the in-flight work running intentID (planner's kill_work tool).
// The work's agent-core session honors ctx cancellation and aborts promptly.
func (e *Engine) KillWork(intentID int64) error {
	e.workMu.Lock()
	run := e.work[intentID]
	e.workMu.Unlock()
	if run == nil {
		return fmt.Errorf("intent %d currently has no running work (it may have finished or was never claimed)", intentID)
	}
	run.cancel(agent.AbortKilledByPlanner)
	return nil
}

// Broadcaster exposes the engine's live activity pub/sub (used by the SSE handler).
func (e *Engine) Broadcaster() *Broadcaster { return e.bc }

// emitActivity persists one captured step AND fans it out to live subscribers,
// from a single point so storage and the SSE stream never diverge.
func (e *Engine) emitActivity(t *Task, r db.Activity) db.Activity {
	id, err := e.appendActivity(t, r)
	if err != nil {
		// NO LONGER SILENT: dropping a record breaks command↔result pairing in the
		// trace — a tool_use whose tool_result was lost shows as "Running" forever, and
		// a lost 'result'/'round' record leaves the session with no summary ("no summary").
		// Everything needed to analyze the root cause goes into ONE error-level line: reason class,
		// summary preview, running drop count for this task, and — on the FK case — a
		// live probe of WHY the parent exploration is unreachable.
		n := e.bumpDrop(t.ID)
		diag := ""
		// On the FK-parent failure (23503) probe the live DB so the log records WHY the
		// exploration is unreachable (row gone / wrong expID) instead of just that it is.
		if isFKViolation(err) {
			storeID := t.Store.ID()
			if exists, refs, maxID, dErr := e.m.pg.ExplorationDiag(storeID); dErr != nil {
				diag = fmt.Sprintf(" | FK diagnostic query failed (store.expID=%d task.ExpID=%d): %v", storeID, t.ExpID, dErr)
			} else {
				diag = fmt.Sprintf(" | FK diagnosis: store.expID=%d task.ExpID=%d exploration exists=%v tasks referencing it=%d MAX(exploration.id)=%d",
					storeID, t.ExpID, exists, refs, maxID)
			}
		}
		log.Printf("[activity] task %s dropping activity record (%d dropped for this task so far) worker=%s kind=%s tool=%s tuid=%s reason=%s summary=%q: %v%s",
			t.ID, n, r.Worker, r.Kind, r.Tool, r.ToolUseID, dropReason(err), preview(r.Summary, 80), err, diag)
		if t.Store != nil {
			if qerr := t.Store.EnqueueActivity(r, err.Error()); qerr != nil {
				log.Printf("[activity] task %s outbox: %v", t.ID, qerr)
			}
		}
		// The row has no database id. Publish an error copy so a live session
		// does not stay on "Running" while the original return value is unchanged.
		notice := r
		notice.IsError = true
		if notice.Summary == "" {
			notice.Summary = "activity was not stored"
		} else {
			notice.Summary += " (not stored)"
		}
		if e.bc != nil {
			e.bc.Publish(t.ID, notice)
		}
		e.touch(t.ID)
		return r
	}
	r.ID = id
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now()
	}
	e.bc.Publish(t.ID, r)
	e.touch(t.ID)
	return r
}

// appendActivity persists one activity row, retrying briefly on write failure.
// Concurrent planner + worker inserts into the same exploration's activity log
// occasionally fail; a couple of quick retries recover most. Crucially, every
// failure is now LOGGED (it used to be swallowed by an `if err == nil`), so the
// underlying DB error is finally visible for diagnosis.
func (e *Engine) appendActivity(t *Task, r db.Activity) (int64, error) {
	var id int64
	var err error
	for attempt := 1; attempt <= 3; attempt++ {
		if id, err = t.Store.AppendActivity(r); err == nil {
			if attempt > 1 {
				log.Printf("[activity] task %s write retry %d succeeded (worker=%s kind=%s tool=%s)",
					t.ID, attempt, r.Worker, r.Kind, r.Tool)
			}
			return id, nil
		}
		log.Printf("[activity] task %s write failed (attempt %d/3, worker=%s kind=%s tool=%s expID=%d): %v",
			t.ID, attempt, r.Worker, r.Kind, r.Tool, t.Store.ID(), err)
		time.Sleep(time.Duration(attempt) * 25 * time.Millisecond)
	}
	return 0, err
}

// SetReadiness wires the global "an LLM provider is configured" predicate (read by
// Ready() / the llm_configured indicator). Called once at startup.
func (e *Engine) SetReadiness(fn func() bool) { e.readiness = fn }

// SetAgentResolver installs a per-task planner/worker resolver (wired by the server).
// Called once at startup before any task loop runs, so no lock is needed on reads.
func (e *Engine) SetAgentResolver(fn func(t *Task) (*agent.Planner, *agent.Worker)) {
	e.resolve = fn
	e.resolveAuthoritative = false
}

// SetAuthoritativeAgentResolver installs a resolver whose nil result must not
// fall through to the global provider. Task-level failover chains use this so a
// fully exhausted chain cannot silently bypass its configured boundary.
func (e *Engine) SetAuthoritativeAgentResolver(fn func(t *Task) (*agent.Planner, *agent.Worker)) {
	e.resolve = fn
	e.resolveAuthoritative = true
}

// SetFrontierGateResetter installs a task-scoped callback that clears cached
// planner completeness-gate state when coverage restarts.
func (e *Engine) SetFrontierGateResetter(fn func(taskID string)) {
	e.frontierGateReset = fn
}

func (e *Engine) resetFrontierGate(taskID string) {
	if e.frontierGateReset != nil {
		e.frontierGateReset(taskID)
		return
	}
	if e.m == nil || e.resolve == nil {
		return
	}
	n, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || n <= 0 {
		return
	}
	if t, ok := e.m.Task(taskID); ok {
		if p, _ := e.snapshotFor(t); p != nil {
			p.ResetFrontierGate(n)
		}
	}
}

// snapshotFor returns the planner/worker a task should run on, from the task-router
// resolver. nil,nil means the task is deliberately unavailable (e.g. an exhausted
// failover chain); there is no global-pair fallback.
func (e *Engine) snapshotFor(t *Task) (*agent.Planner, *agent.Worker) {
	if e.resolve != nil {
		p, w := e.resolve(t)
		if (p != nil && w != nil) || e.resolveAuthoritative {
			return p, w
		}
	}
	return nil, nil
}

// Ready reports whether a global LLM provider is configured (via the readiness
// predicate wired at startup).
func (e *Engine) Ready() bool {
	return e.readiness != nil && e.readiness()
}

// ReadyFor reports whether a specific task can resolve a planner/worker pair.
// An explicit task profile chain can be runnable even when no global default
// provider is configured, so task status must not rely on Ready alone.
func (e *Engine) ReadyFor(t *Task) bool {
	p, w := e.snapshotFor(t)
	return p != nil && w != nil
}

// Run starts the planner loop + N worker loops for a task. The loops always run
// but no-op until an LLM is configured (so a task created while idle picks up
// automatically once LLM is set from the UI).
func (e *Engine) Run(ctx context.Context, t *Task) bool {
	if e.scopeRefuses(t) {
		return false
	}
	if e.Started(t.ID) {
		t.Notify()
		return true
	}
	if err := e.sandboxReadiness(ctx).check(t.WorkerMemoryProfile); err != nil {
		log.Printf("[sandbox] refusing to start task %s: %v", t.ID, err)
		return false
	}
	return e.runAdmitted(ctx, t)
}

func (e *Engine) sandboxReadiness(ctx context.Context) sandboxReadiness {
	return probeSandbox(ctx, e.sandboxMode, e.sandboxClient)
}

// runAdmitted uses the health decision made before the scheduler committed
// the admission. A second probe here could lose the task's FIFO position.
func (e *Engine) runAdmitted(ctx context.Context, t *Task) bool {
	if e.scopeRefuses(t) {
		return false
	}
	if e.sandboxMode == sandbox.ModeOff && t.Store != nil {
		_, _ = t.Store.AppendActivity(db.Activity{
			Kind:    "system",
			Summary: "sandbox=off: task running without container sandbox (ARTEX_SANDBOX=off)",
		})
	}
	workers := e.m.taskWorkers(t)
	e.deleteMu.RLock()
	if e.IsDeleting(t.ID) {
		e.deleteMu.RUnlock()
		return false
	}
	if _, loaded := e.started.LoadOrStore(t.ID, true); loaded {
		e.deleteMu.RUnlock()
		t.Notify() // already running — just nudge a planning round
		return true
	}
	rt := e.registerTaskRoutines(ctx, t.ID, 2+workers)
	e.deleteMu.RUnlock()
	if rt == nil {
		e.started.Delete(t.ID)
		return false
	}
	// Loud, not silent (#830): a chat-spawned task can carry scope rows that
	// grant no egress (agent-stamped company links stay unapproved), leaving
	// the proxy allowlist empty so every connection 403s with no hint why.
	// Checked only once the task really starts: Run is called again on a task
	// that is already running (resume, intent rerun, follow-ups), and each of
	// those calls must not append another warning.
	if e.sandboxMode == sandbox.ModeRequired && e.m != nil && t.Store != nil {
		if tid, perr := strconv.ParseInt(t.ID, 10, 64); perr == nil {
			if msg := emptyEgressScopeWarning(e.m.pg, tid, taskSandboxRunInfo(e.m.pg, e.sandboxDataDir, t.ID)); msg != "" {
				log.Printf("[sandbox] task %s: %s", t.ID, msg)
				_, _ = t.Store.AppendActivity(db.Activity{Kind: "system", IsError: true, Summary: msg})
			}
		}
	}
	e.touch(t.ID)
	if !isTerminalStatus(e.m.TaskStatus(t.ID)) {
		e.putBackFinished(t) // AutoAR
	}
	runTaskRoutine(rt, func(loopCtx context.Context) { e.plannerLoop(loopCtx, t) })
	runTaskRoutine(rt, func(loopCtx context.Context) { e.claimSweepLoop(loopCtx, t, db.IntentClaimHeartbeatInterval) })
	for i := range workers {
		name := fmt.Sprintf("work#%d", i+1)
		runTaskRoutine(rt, func(loopCtx context.Context) { e.workerLoop(loopCtx, t, name) })
	}
	e.startDeadlineCoordinator(ctx, t) // task-level timeout timer (only when timeout>0; deduplicated)
	// Kick the first planning round only when there are no active intents at all
	// (open+running). For a task with seeded intents: the seed is already open, or the
	// worker just started above has claimed it as running first — both count as "work
	// exists", so skip the first planner round: the worker runs the seed intent directly and NotifyDone/heartbeat wakes the planner when done.
	// ⚠️ Do not use Frontier (counts only open): a worker claiming (open→running) races with this check and would kick spuriously. After a restart-driven auto-recovery only running intents may remain — skip then too.
	if has, _ := t.Store.HasRunnableOrRunningIntent(); !has {
		t.Notify() // kick the first planning round (acted on once LLM is ready)
	}
	return true
}

// plannerHeartbeatInterval parses a task's planner heartbeat interval.
// db.CreateTask already normalizes it; this is one more safety net against abnormal
// in-memory values, and applies the floor the server runs with now.
func plannerHeartbeatInterval(t *Task) time.Duration {
	return time.Duration(db.NormalizePlanHeartbeat(t.PlanHeartbeatSeconds)) * time.Second
}

// resetPlannerTimer safely re-arms a Timer that may already have fired (the standard Stop→drain→Reset pattern).
func resetPlannerTimer(timer *time.Timer, d time.Duration) {
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	timer.Reset(d)
}

// queueCompletionRetry queues the planning round that must follow a refused
// completion (a goal reopened after the planner judged every goal met).
// It runs after the post-round fingerprint store and invalidates that
// fingerprint, so quiet mode cannot suppress the retry as an unchanged
// edge while work is still in flight.
func (e *Engine) queueCompletionRetry(t *Task) {
	e.goalFP.Delete(t.ID)
	t.Notify()
}

// quietSkipEdge reports whether an edge-triggered planning round should be
// dropped (#79): the open-goal set is unchanged since the last completed round
// AND active work exists (open or running intents). Fails open (false) on any
// store error: when in doubt, plan, preserving the pre-quiet-mode behavior.
func (e *Engine) quietSkipEdge(t *Task) bool {
	fp, err := t.Store.OpenGoalFingerprint()
	if err != nil {
		return false
	}
	if last, ok := e.goalFP.Load(t.ID); !ok || last != fp {
		return false
	}
	active, err := t.Store.HasRunnableOrRunningIntent()
	return err == nil && active
}

// finishedWorkNeedsPlan reports whether the workers that finished since the last
// round left something to plan: a worker is free and no intent waits for it, or a
// finished intent recorded a new fact or finding. Without it, quiet mode could
// leave a worker idle until the next heartbeat. A store error counts as yes.
func (e *Engine) finishedWorkNeedsPlan(t *Task, finished []int64) bool {
	if len(finished) == 0 {
		return false
	}
	running, ready, err := t.Store.WorkerLoad()
	if err != nil || (ready == 0 && running < e.m.Workers()) {
		return true
	}
	seen, _ := e.planSeen.Load(t.ID)
	last, _ := seen.(int64)
	yielded, err := t.Store.YieldedSince(finished, last)
	return err != nil || yielded
}

// quietSkips drops the pending triggers of an edge round that quiet mode makes
// redundant, and reports whether it did. A trigger that arrives meanwhile is kept
// and planned for.
func (e *Engine) quietSkips(t *Task) bool {
	finished := t.pendingDone()
	return e.quietSkipEdge(t) && !e.finishedWorkNeedsPlan(t, finished) && t.drainTriggersIfNoOOB(len(finished))
}

// nothingNew reports whether an edge round of a task without quiet mode has nothing to
// decide on: only nudges woke it, no result, asset or proof came in since the last round,
// and an intent still waits for a worker. It then drops the triggers of findings that
// matched a known one. A store error counts as news.
func (e *Engine) nothingNew(t *Task) bool {
	node, planned := e.planSeen.Load(t.ID)
	mark, marked := e.planMarks.Load(t.ID)
	if !planned || !marked || t.mustPlan.Load() {
		return false
	}
	events := t.pendingEvents() // before the graph is read: a finding is stored before its trigger
	if _, ready, err := t.Store.WorkerLoad(); err != nil || ready == 0 {
		return false
	}
	if news, err := t.Store.NewResultSince(node.(int64)); err != nil || news {
		return false
	}
	if now, err := t.Store.PlanMark(); err != nil || now != mark {
		return false
	}
	return t.dropDuplicateFindings(events)
}

// plannerGateContext tags a planning round's context for the target gate: the
// task, the "planner" lane (so an approval request raised from the round shows
// inline in the planner transcript) and the approval scope. wait bounds how long
// a gated call may wait for a human decision.
func (e *Engine) plannerGateContext(ctx context.Context, t *Task, wait time.Duration) context.Context {
	emit := func(a db.Activity) {
		a.Worker = "planner"
		e.emitActivity(t, a)
	}
	ctx = intercept.WithTaskContext(ctx, t.ID, "planner", emit)
	if t.ctf() {
		ctx = agent.WithCTFMode(ctx)
	}
	if sg := e.statefulGuardForTask(t); sg != nil {
		ctx = intercept.WithStatefulGuard(ctx, sg)
	}
	return intercept.WithTargetScope(ctx, t.targetScope(wait))
}

// persistedTaskStateReadTimeout bounds one persisted-state read. The read
// runs outside the Manager-wide taskStateMu (see mirrorPersistedTaskState),
// so a PostgreSQL stall blocks only this task's gate, and only until the
// timeout: a timed-out read blocks the round (fail closed) and the next
// trigger retries.
const persistedTaskStateReadTimeout = 2 * time.Second

// planningBlocked reports whether autonomous planning must not run for the
// task right now. The in-memory checks (engine pause barrier, lifecycle
// snapshot) cover stops this process made itself; the persisted check covers
// stops recorded only in the database, such as an operator emergency pause
// (tasks.paused=true) or a terminal status written while this process kept
// running with stale in-memory state (#2035). A persisted stop is mirrored
// into the in-memory copies so the worker loops and the DTO see it too, and
// a database read error blocks the round: when in doubt, do not spend tokens.
//
// Mirroring a pause, queue hold or terminal state also runs the same
// cleanup the in-process Pause and enqueue paths run (cancel live
// execution, kill task processes, cancel the covered chat turn for a pause
// or terminal state). Mirroring only the flags would leave workers
// claiming work for a held task whose scheduler slot was freed, and a
// later operator Pause would return "already paused" before any cleanup.
func (e *Engine) planningBlocked(ctx context.Context, t *Task) bool {
	lifecycle := t.lifecycleSnapshot()
	if e.IsPaused(t.ID) || lifecycle.Paused || lifecycle.Queued || isTerminalStatus(lifecycle.Status) {
		return true
	}
	if t.Store == nil {
		return false
	}
	mirrored, err := e.mirrorPersistedTaskState(ctx, t)
	if err != nil {
		log.Printf("[planner] task %s cannot verify persisted state, not planning: %v", t.ID, err)
		return true
	}
	if !mirrored.applied {
		// The persisted row is runnable and no lifecycle commit raced the
		// read. Recheck the in-memory barrier anyway: it is the cheapest
		// guard against a stop installed without a lifecycle commit.
		lifecycle = t.lifecycleSnapshot()
		return e.IsPaused(t.ID) || lifecycle.Paused || lifecycle.Queued || isTerminalStatus(lifecycle.Status)
	}
	persisted := mirrored.persisted
	log.Printf("[planner] task %s not planning: persisted state status=%s paused=%v queued=%v deleted=%v",
		t.ID, persisted.Status, persisted.Paused, persisted.Queued, persisted.Deleted)
	if mirrored.cleanup {
		e.cleanupMirroredStop(ctx, t, mirrored.pause, mirrored.chatTurn, mirrored.token)
	}
	return true
}

// mirroredPersistedState is the outcome of one mirrorPersistedTaskState
// call: the persisted row as read, and whether a stop in it was applied to
// the in-memory lifecycle. chatTurn identifies the chat turn registered
// when a pause or terminal state was mirrored, so the cleanup cancels that
// turn and no later one. cleanup reports whether the mirrored stop (pause,
// queue hold or terminal state) carries a worker-cleanup obligation, and
// token is that obligation's ownership token.
type mirroredPersistedState struct {
	persisted db.PersistedTaskRunState
	pause     bool
	chatTurn  uint64
	token     uint64
	cleanup   bool
	applied   bool
}

// mirrorPersistedTaskState reads the persisted task row and, when it
// records a stop this process has not seen, mirrors it into the lifecycle
// and the engine pause barrier.
//
// The PostgreSQL read runs outside the Manager-wide taskStateMu: under
// database lock or query contention for one task, holding that lock across
// the read would block every unrelated task's Pause and admission commits.
// Instead the read is bracketed by the task's lifecycle generation. Every
// lifecycle commit (admission, pause, resume, enqueue) bumps the
// generation under taskStateMu, so after the read the mirror re-acquires
// taskStateMu and compares: an unchanged generation proves no commit
// raced the observation and it is safe to apply; a changed generation
// means the observation may be stale (for example a resume already lifted
// the pause it saw), so it is discarded and the read retried. Applying a
// stale pause after a successful resume would reinstall it in memory,
// where later gates return before ever re-reading the database.
//
// The lock wait observes ctx cancellation: StopTask cancels the task
// context and then waits for this planner goroutine, so blocking here
// behind another task's lifecycle write would stall teardown.
func (e *Engine) mirrorPersistedTaskState(ctx context.Context, t *Task) (mirroredPersistedState, error) {
	if t.Store == nil {
		return mirroredPersistedState{}, fmt.Errorf("task %s has no store", t.ID)
	}
	for attempt := 0; attempt < 8; attempt++ {
		generation := t.lifecycleGen.Load()
		if e.persistedStateCheckpoint != nil {
			e.persistedStateCheckpoint(t, "before-read")
		}
		readCtx, cancelRead := context.WithTimeout(ctx, persistedTaskStateReadTimeout)
		persisted, err := t.Store.PersistedTaskRunState(readCtx)
		cancelRead()
		if err != nil {
			return mirroredPersistedState{}, err
		}
		if e.persistedStateCheckpoint != nil {
			e.persistedStateCheckpoint(t, "after-read")
		}
		var unlock func()
		if e.m != nil {
			var ok bool
			unlock, ok = e.m.lockTaskStateCtx(ctx)
			if !ok {
				return mirroredPersistedState{}, ctx.Err()
			}
		}
		if t.lifecycleGen.Load() != generation {
			if unlock != nil {
				unlock()
			}
			continue
		}
		if persisted.Runnable() {
			if unlock != nil {
				unlock()
			}
			return mirroredPersistedState{persisted: persisted}, nil
		}
		paused := persisted.Paused || persisted.Status == "paused"
		terminal := isTerminalStatus(persisted.Status)
		// A terminal row carries the same cleanup obligation as a pause or
		// queue hold: publishing the terminal status alone would free the
		// slot and make operator Pause refuse the locally terminal task
		// while previously started work is still live.
		cleanup := paused || persisted.Queued || terminal
		var token uint64
		if cleanup {
			// Publish in marker, engine barrier, lifecycle order. The
			// barrier and the lifecycle commit each free the concurrency
			// slot on their own (and the lifecycle makes the task a FIFO
			// candidate at once), while the worker cleanup runs later,
			// after taskStateMu is released and concMu acquired.
			// Scheduler readers snapshot the lifecycle and the barrier
			// first and load the marker last, so this order guarantees
			// no reader can observe either stop signal without the
			// pending cleanup and admit a successor over still-active
			// workers. The barrier is only ever installed here, never
			// cleared: lifting the stop stays with the resume and
			// admission paths.
			token = t.installMirroredStopCleanup()
			if e.mirroredStopPublishCheckpoint != nil {
				e.mirroredStopPublishCheckpoint(t)
			}
			e.paused.Store(t.ID, true)
		}
		t.updateLifecycle(func(state *taskLifecycleState) {
			if paused {
				state.Paused = true
			}
			if persisted.Status == "paused" {
				// Mirror the stored status too: Resume admission compares
				// against it, and leaving "running" in memory would make
				// the admission UPDATE match no row, so Resume could
				// never clear a persisted status='paused'.
				state.Status = "paused"
			}
			if persisted.Queued {
				state.Queued = true
				// Carry the stored queue-entry time too: a running task has
				// QueuedAt 0 in memory, and reconcileConcurrency falls back to
				// creation time for a zero value, which would let this task
				// jump ahead of tasks that queued earlier.
				if persisted.QueuedAt != 0 {
					state.QueuedAt = persisted.QueuedAt
				}
			}
			if isTerminalStatus(persisted.Status) {
				state.Status = persisted.Status
			}
		})
		// Identify the chat turn this stop covers while taskStateMu is
		// still held: a Resume cannot commit its admission until the lock
		// is released, so a turn registered after this capture is one the
		// stop does not cover and the delayed cleanup must not cancel it.
		var chatTurn uint64
		if paused || terminal {
			e.mirroredStopHookMu.RLock()
			lookup := e.mirroredStopChatTurn
			e.mirroredStopHookMu.RUnlock()
			if lookup != nil {
				chatTurn = lookup(t)
			}
		}
		if unlock != nil {
			unlock()
		}
		return mirroredPersistedState{persisted: persisted, pause: paused, chatTurn: chatTurn, token: token, cleanup: cleanup, applied: true}, nil
	}
	// The lifecycle kept committing across every retry. Fail closed: the
	// caller blocks this round and the next trigger reads again.
	return mirroredPersistedState{}, fmt.Errorf("task %s lifecycle kept changing while reading persisted state", t.ID)
}

// cleanupMirroredStop stops live execution for a stop just mirrored from
// the persisted row. It runs after taskStateMu is released: process
// cleanup can take seconds and must not stall other tasks' lifecycle
// commits. The server hook serializes it with admission and operator
// Pause under Server.concMu and rechecks cleanup ownership there, so a
// successor run admitted in between is never cancelled by this cleanup.
// Without a server, Engine.pause runs directly and a cleanup failure is
// recorded for the next operator Pause.
func (e *Engine) cleanupMirroredStop(ctx context.Context, t *Task, pause bool, chatTurn, token uint64) {
	e.mirroredStopHookMu.RLock()
	hook := e.mirroredStopHook
	e.mirroredStopHookMu.RUnlock()
	if hook != nil {
		hook(ctx, t, pause, chatTurn, token)
		return
	}
	// Same ownership scoping as the server cleanup: a superseded token
	// means another path already discharged this cleanup and a successor
	// run owns the processes now.
	if token != 0 && t.mirroredStopCleanupPending.Load() != token {
		return
	}
	lifecycle := t.lifecycleSnapshot()
	if !lifecycle.Paused && !lifecycle.Queued && !isTerminalStatus(lifecycle.Status) {
		t.dischargeMirroredStopCleanup(token)
		return
	}
	if err := e.pause(t.ID, agent.AbortPersistedStop); err != nil {
		t.localPauseIncomplete = true
	} else {
		t.dischargeMirroredStopCleanup(token)
	}
}

func (e *Engine) plannerLoop(ctx context.Context, t *Task) {
	interval := plannerHeartbeatInterval(t)
	// Heartbeat deadlines are independent of edge traffic. Quiet-mode skips
	// cannot keep postponing the periodic supervision of an otherwise idle task.
	heartbeat := time.NewTicker(interval)
	defer heartbeat.Stop()
	// lastRoundEnd is when the last real planning round returned. A ticker
	// holds a tick that fires while a round runs; delivered when the round
	// ends, it would start a second round at once (staleHeartbeat).
	var lastRoundEnd time.Time
	var rest planRest // AutoAR: autoar_plan_pause.go
	recovery := time.NewTimer(time.Hour)
	recovery.Stop()
	defer recovery.Stop()
	var recoveryC <-chan time.Time
	armRecovery := func() {
		recovery.Stop()
		recoveryC = nil
		if e.unattended {
			e.huntStuck(ctx, t)
		}
		if e.IsDeleting(t.ID) || e.planningBlocked(ctx, t) || e.banHoldsPlanning(t) {
			return
		}
		state, err := t.Store.PlanningProgress(ctx)
		if err != nil || state.NextCheck == nil {
			return
		}
		delay := time.Until(*state.NextCheck)
		if delay < time.Second {
			delay = time.Second
		}
		resetPlannerTimer(recovery, delay)
		recoveryC = recovery.C
	}
	armRecovery()

	// runRound runs one planning round (with debounce coalescing + the guards). src is only used to tell the trigger source apart in logs.
	runRound := func(src string) {
		// debounce: coalesce a burst of changes into one planning round
		timer := time.NewTimer(e.debounce)
	drain:
		for {
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-t.notify:
			case <-timer.C:
				break drain
			}
		}
		planner, _ := e.snapshotFor(t)
		if planner == nil {
			return // idle until LLM configured
		}
		if e.IsDeleting(t.ID) {
			return
		}
		// Paused, queued or terminal task: do not plan. Covers the engine
		// pause barrier and lifecycle snapshot, and a stop recorded only in
		// the persisted task row (#2035). A resume/nudge on a terminal task,
		// e.g. auto-resume of the active task on restart, must NOT re-plan
		// (it would burn an LLM round and re-confirm a settled result).
		if e.planningBlocked(ctx, t) {
			return
		}
		// Task-level timeout settlement in progress: drop ordinary wake-ups — neither
		// worker settlement write-backs nor Resume's Notify trigger regular planning rounds; the final round is driven directly by the coordinator (settleTask), not here.
		if e.isSettling(t.ID) {
			return
		}
		// goalless (human direct-inject) branch: when the task has no open goals the
		// planner does not run — running it would re-judge met→cancelExec and kill intents
		// the user injected directly via the main agent. Whether to end is decided by the
		// frontier instead: open/running/paused intents remain → stay running and wait silently; intents all drained → land in done. The whole branch is pure Go, triggers no LLM calls, and writes no planning-round marker.
		open, err := t.Store.HasOpenGoal()
		if err == nil && !open {
			// Coverage mode: an uncovered frontier cell keeps the task open the way an
			// open goal does, so the round below plans work for it instead of this
			// branch settling done. A frontier that cannot be read settles nothing.
			if open, err = e.coverageFrontierOpen(t); err != nil {
				log.Printf("[goalless] task %s coverage frontier check failed, task stays open: %v", t.ID, err)
				return
			}
		}
		if err == nil && !open {
			t.drainTriggers() // discard accumulated done/finding triggers to avoid unbounded growth in long goalless sessions
			if active, err := t.Store.HasActiveIntent(); err == nil && !active {
				// Frontier drained and no running or paused intents → settle. The completion
				// write rechecks the goals under lock, so a goal reopened after the
				// HasOpenGoal read above (proof withdrawn) refuses the settle instead of
				// landing done under an open goal; it also keeps first-terminal-wins.
				if won, err := e.m.CompleteTaskIfGoalsSettled(t.ID); err != nil {
					log.Printf("[goalless] task %s failed to settle into done: %v", t.ID, err)
				} else if won {
					summary := "All goals have been met, the direct-injected intents have finished executing, and the task is over"
					// An operator-waived goal is settled, not met. Saying "all goals met"
					// would hide that a human signed off on the remaining work, which is
					// exactly the audit trail this waiver path exists to keep honest.
					if waived, werr := t.Store.CountAbandonedGoals(); werr == nil && waived > 0 {
						summary = fmt.Sprintf("%d goal(s) were settled by operator sign-off (waived) rather than met; the direct-injected intents have finished executing, and the task is over", waived)
					}
					e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: summary})
				} else {
					// Refused: a goal reopened after the HasOpenGoal read.
					// Wake the planner for the reopened goal instead of
					// waiting for the heartbeat or an unrelated event.
					e.queueCompletionRetry(t)
				}
			}
			return // the goalless branch never enters planner.Plan
		}
		if e.unattended && e.huntOver(ctx, t) {
			return
		}
		// Run budget (off by default): no worker affordable any more → the forced
		// wrap-up (once) instead of a normal round.
		ledger, stop := e.budgetStop(ctx, t)
		if stop {
			return
		}
		// Every host in play banned this client and there is nothing new to plan
		// with: spend no round. The end of the ban wakes the planner.
		if e.banHoldsPlanning(t) {
			return
		}
		allowed, progressErr := t.Store.PlanningAllowed(ctx, time.Now())
		if progressErr != nil {
			log.Printf("[planner] task %s cannot validate recovery state: %v", t.ID, progressErr)
			return
		}
		if !allowed && !t.approvalEndsWait(ctx) {
			return
		}
		// quiet-mode (#79): an edge round is redundant while work is in flight
		// and the open-goal set is unchanged since the last completed round —
		// there is no new decision for the plan to make, unless a finished
		// worker left a slot without work or new results. Drain the triggers so
		// they do not accumulate and let the heartbeat supervise; the next edge
		// after a goal opens or closes, or once the frontier drains and all
		// workers are idle, plans for real.
		if src == "edge" && t.planQuietMode() && e.quietSkips(t) {
			log.Printf("[planner] task %s quiet: work in flight, goals unchanged, edge round skipped", t.ID)
			return
		}
		if e.plannerRests(t, src, &rest) { // AutoAR
			return
		}
		if src == "edge" && !t.planQuietMode() && e.nothingNew(t) {
			log.Printf("[planner] task %s: nothing new since the last round, edge round skipped", t.ID)
			return
		}
		if !e.beginTaskOperation(t.ID) {
			return
		}
		defer e.decInflight(t.ID)
		e.stampFirstRun(t) // first real planning round → stamp first_run_at + compute the deadline (only for tasks with a timeout)
		e.touch(t.ID)
		emit := func(r db.Activity) { e.emitActivity(t, r) }
		execCtx := e.execContextFor(ctx, t.ID)
		ectx := e.clockCtx(execCtx, t, false) // cancellable by Pause; carries the task deadline
		if ectx.Err() != nil || e.IsDeleting(t.ID) {
			return
		}
		// Re-check at the last moment before spending tokens: a pause
		// recorded in the database while this round was being set up does
		// not cancel ectx the way an in-process Pause does.
		if e.planningBlocked(ctx, t) {
			return
		}
		log.Printf("[planner] task %s planning… (trigger: %s)", t.ID, src)
		// round marker: each Plan() is one planner round; emit a boundary so the
		// UI can separate rounds in the transcript (kind='round').
		e.emitActivity(t, db.Activity{Worker: "planner", Kind: "round",
			Summary: fmt.Sprintf("Planning round %d", e.nextPlannerRound(t.ID))})
		// what fired this round (worker done / finding; may be several — debounce
		// coalesces a burst; empty for time/heartbeat wakes).
		nudges := t.nudges.Load() // AutoAR
		t.mustPlan.Store(false)   // before the drain: what comes later has its own round
		triggers := t.drainTriggers()
		triggers = e.filterStaleTransientHints(triggers)
		seenNode, seenErr := t.Store.LastNodeID()
		mark, markErr := t.Store.PlanMark()
		if src == "recovery" {
			if state, err := t.Store.PlanningProgress(ectx); err == nil && state.State == "stalled" {
				triggers = append(triggers, agent.TriggerEvent{Kind: "planning_recovery", Detail: state.Reason})
			}
		}
		taskIDInt, _ := strconv.ParseInt(t.ID, 10, 64)
		pctx := e.withTaskSandbox(e.budgetRoundCtx(e.plannerGateContext(ectx, t, intercept.DefaultTargetWaitBound), t.ID, ledger, false), t.ID)
		pctx = e.withHostSignals(pctx, t)
		if e.plannerEscalation != nil {
			pctx = e.plannerEscalation(pctx, t, planner)
		}
		resets := t.planResets.Load()
		if e.openTournament(pctx, t) {
			emit = func(r db.Activity) {
				e.emitActivity(t, r)
				if r.Kind == "tool_result" && r.Tool == "prove_goal" {
					e.settleTournaments(t) // a goal met with what a branch found ends the others at once
				}
			}
		}
		e.BeginLLMCall(t.ID)
		met, reason, err := planner.Plan(pctx, taskIDInt, e.m.assets, t.Store, t.Goal, triggers, t.TargetGuard.Hooks(), emit)
		e.EndLLMCall(t.ID)
		lastRoundEnd = time.Now()
		rest.note(err == nil && seenErr == nil, seenNode, nudges) // AutoAR
		// A Resume during this round cleared the recovery state, and the
		// round's failure may have written it back afterwards. The operator's
		// reset wins: clear it again and plan once more.
		if t.planResets.Load() != resets {
			if err := t.Store.ResetPlanningProgress(ctx); err != nil {
				log.Printf("[planner] task %s could not clear recovery state after a resume: %v", t.ID, err)
			}
			t.Notify()
		}
		completionRetry := false
		switch {
		case err != nil && ectx.Err() == nil:
			log.Printf("[planner] task %s planning error: %v", t.ID, err)
			t.RequeueTransientHints(triggers)
		case met:
			log.Printf("[planner] task %s judged all goals met: %q", t.ID, reason)
			// All goals met → persist the task state as done (the frontend DTO shows this terminal state first).
			// The write is fenced on the goals still being settled: a goal
			// reopened after the planner read them as settled (for example
			// its sole proof binding corrected to baseline) refuses the
			// completion, and the workers must keep running for another
			// planning round instead of being cancelled under an open goal.
			won, err := e.m.CompleteTaskIfGoalsSettled(t.ID)
			if err != nil {
				log.Printf("[planner] task %s failed to persist completion: %v", t.ID, err)
			}
			if !won {
				log.Printf("[planner] task %s completion refused: a goal reopened after the planner judged completion, planning another round", t.ID)
				completionRetry = true
				break
			}
			// Task judged complete → cancel the running workers at once: whatever their
			// in-flight intents produce no longer matters. The next worker-loop pass claims
			// nothing new at the terminal gate; the cancelled ones take the "task completed" branch below and end up stopped (not blocked).
			// Bound to this round's execution: a successor run admitted
			// after a post-completion goal reopening holds a fresh exec
			// context and must not be cancelled by this round.
			e.cancelExecIfCurrent(t.ID, execCtx, agent.AbortGoalMet)
		default:
			log.Printf("[planner] task %s planning finished", t.ID)
		}
		// Record the post-round open-goal fingerprint for quiet-mode (#79):
		// goals opened or closed by this round change it, so a later edge can
		// tell "nothing changed" apart from "the plan input changed".
		if fp, err := t.Store.OpenGoalFingerprint(); err == nil {
			e.goalFP.Store(t.ID, fp)
		}
		if seenErr == nil {
			e.planSeen.Store(t.ID, seenNode)
		}
		if err == nil && seenErr == nil && markErr == nil {
			e.planMarks.Store(t.ID, mark)
		} else {
			e.planMarks.Delete(t.ID) // the next edge plans whatever woke it
		}
		if completionRetry {
			e.queueCompletionRetry(t)
		}
		if ledger != nil && !ledger.State().Plan {
			t.Notify() // this round crossed the budget: settle on the next round, not at the next heartbeat
		}
		e.touch(t.ID)
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-t.notify:
			runRound("edge") // worker finish / finding / kill / resume / seed first round
		case tick := <-heartbeat.C:
			// Periodic safety net: deadlock fallback + wake up to supervise in-flight workers (steer/kill) + periodic recheck.
			if staleHeartbeat(tick, lastRoundEnd) {
				break // fired during a round that has just planned: wait for the next one
			}
			runRound("heartbeat")
		case <-recoveryC:
			runRound("recovery")
		}
		// Recovery follows a persisted deadline. Edge traffic cannot postpone
		// either it or the independent heartbeat indefinitely.
		armRecovery()
	}
}

// staleHeartbeat reports whether a heartbeat tick fired before the last real
// planning round ended. time.Ticker keeps one tick for a slow receiver, so a
// round longer than the interval would otherwise be followed by a second
// round immediately. Rounds skipped by a guard (quiet mode, paused, no
// planner) do not move lastRoundEnd, so they never swallow a heartbeat.
func staleHeartbeat(tick, lastRoundEnd time.Time) bool {
	return !lastRoundEnd.IsZero() && tick.Before(lastRoundEnd)
}

// claimSweepLoop periodically returns this task's expired intent claims (no
// heartbeat within db.IntentClaimTTL: the claiming worker crashed or its process
// is gone) to the frontier, where the worker loops re-claim them. The startup
// reset alone would miss a claim that was still live when this process started.
//
// It also settles the tournaments of the task: a proof can come from outside a branch,
// when the reporter or an operator binds traffic later.
func (e *Engine) claimSweepLoop(ctx context.Context, t *Task, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if !e.beginTaskOperation(t.ID) {
			return
		}
		n, err := t.Store.ResetRunningIntents()
		e.endUnanswered(ctx, t) // AutoAR
		if e.tournamentBranches(ctx, t) > 0 {
			e.settleTournaments(t)
		}
		e.decInflight(t.ID)
		if err != nil {
			log.Printf("[engine] task %s expired-claim sweep failed: %v", t.ID, err)
		} else if n > 0 {
			log.Printf("[engine] task %s returned %d expired intent claims to open", t.ID, n)
		}
	}
}

// startClaimHeartbeat renews an intent claim every interval while its worker is
// busy. A heartbeat rejected with db.ErrIntentClaimLost means the claim expired
// and another worker took the intent over: the run is cancelled with
// AbortWorkClaimLost so the stale worker stops. Any other store error is logged
// and retried on the next tick. Independently of those statements, the run is
// cancelled the same way when its lease runs out: without an acknowledged
// heartbeat the claim expires db.IntentClaimTTL after the last renewal, so a
// timer, armed from claimedAt (taken before the claim statement was sent) and
// re-armed from the send time of every acknowledged heartbeat, cancels the run
// one interval before that expiry. The timer does not wait for a heartbeat
// statement to return, so a stalled or slow renewal cannot keep the run alive
// past its lease. Each heartbeat statement is bounded by half an interval. stop
// blocks until the heartbeat has ended.
func startClaimHeartbeat(store *db.ExplorationStore, interval time.Duration, label string, intentID int64, token string, claimedAt time.Time, cancel context.CancelCauseFunc) (stop func()) {
	quit, done := make(chan struct{}), make(chan struct{})
	// The claim expires db.IntentClaimTTL after its last acknowledged renewal,
	// when another worker may take the intent over, so give up one interval
	// before that.
	giveUpAfter := db.IntentClaimTTL - interval
	expired := make(chan struct{})
	// The claim statement may have been slow to return, so count the lease
	// from before it was sent, not from now.
	leaseTimer := time.AfterFunc(time.Until(claimedAt.Add(giveUpAfter)), func() {
		log.Printf("[worker %s] intent #%d claim not renewed for %v, cancelling this run before its lease expires", label, intentID, giveUpAfter)
		cancel(agent.AbortWorkClaimLost)
		close(expired)
	})
	go func() {
		defer close(done)
		defer leaseTimer.Stop()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-quit:
				return
			case <-expired:
				return
			case <-ticker.C:
			}
			// The database stamps the renewal no earlier than this, so the
			// renewed lease lasts at least until sent + db.IntentClaimTTL.
			sent := time.Now()
			hbCtx, hbCancel := context.WithTimeout(context.Background(), interval/2)
			err := store.HeartbeatIntentClaimContext(hbCtx, intentID, token)
			hbCancel()
			if errors.Is(err, db.ErrIntentClaimLost) {
				if leaseTimer.Stop() {
					log.Printf("[worker %s] intent #%d heartbeat rejected, cancelling this run: %v", label, intentID, err)
					cancel(agent.AbortWorkClaimLost)
				}
				return
			}
			if err == nil {
				if !leaseTimer.Stop() {
					return // the lease already ran out and the run was cancelled
				}
				leaseTimer.Reset(time.Until(sent.Add(giveUpAfter)))
				continue
			}
			log.Printf("[worker %s] intent #%d heartbeat failed, retrying: %v", label, intentID, err)
		}
	}()
	return func() { close(quit); <-done }
}

// workerIdlePoll bounds the wait of an idle worker. Some work comes without a signal,
// for example from another instance on the same database or from an expired claim.
const workerIdlePoll = 2 * time.Second

// waitForWork blocks an idle worker until there may be work again: after a signal on
// wake, when a scheduled intent is due, or at the latest after e.idlePoll. began is the
// start of the claim attempt that found nothing.
func (e *Engine) waitForWork(ctx context.Context, store *db.ExplorationStore, began time.Time, wake <-chan struct{}) (done bool) {
	wait, _ := store.NextIntentDue(time.Since(began), e.idlePoll)
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return true
	case <-wake:
	case <-timer.C:
	}
	return false
}

func (e *Engine) workerLoop(ctx context.Context, t *Task, name string) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		// Resolving the agents below reads their rows from the database, which an idle task must
		// not do on every tick. The checks after it stay: the state can change during that read.
		if !e.IsDeleting(t.ID) && (e.IsPaused(t.ID) || isTerminalStatus(e.m.TaskStatus(t.ID))) {
			if sleepCtx(ctx, 1000*time.Millisecond) {
				return
			}
			continue
		}
		_, worker := e.snapshotFor(t)
		if worker == nil {
			if sleepCtx(ctx, 1500*time.Millisecond) {
				return
			}
			continue
		}
		if e.IsPaused(t.ID) {
			if sleepCtx(ctx, 1000*time.Millisecond) {
				return
			}
			continue // user-paused: don't claim/execute intents
		}
		if e.IsDeleting(t.ID) {
			return
		}
		if e.isSettling(t.ID) {
			if sleepCtx(ctx, 1000*time.Millisecond) {
				return
			}
			continue // task timeout settlement in progress: claim no new intents (running ones settle themselves; the coordinator waits for them to drain)
		}
		if e.modelHeld(t.ID) {
			if sleepCtx(ctx, 1000*time.Millisecond) {
				return
			}
			continue // no model answers: try again later (autoar_end.go)
		}
		if e.budgetBlocksClaim(t.ID) {
			if sleepCtx(ctx, 1000*time.Millisecond) {
				return
			}
			continue // run budget below one worker's estimate: dispatch no new worker (the planner loop settles the task)
		}
		if isTerminalStatus(e.m.TaskStatus(t.ID)) {
			if sleepCtx(ctx, 1000*time.Millisecond) {
				return
			}
			continue // task already terminal (done/failed/timeout): stop claiming leftover intents; do not churn the frontier after completion
		}
		if !e.beginTaskOperation(t.ID) {
			return
		}
		// Both before the claim: what happens while it looks must not be lost.
		began, wake := time.Now(), t.Store.IntentWake()
		claimed := e.runWorkerStep(ctx, t, name, worker)
		e.decInflight(t.ID)
		if !claimed && e.waitForWork(ctx, t.Store, began, wake) {
			return
		}
	}
}

// Check after beginTaskOperation. Either the slot still counts this operation
// or the stop was already published and the worker must leave the intent alone.
func (e *Engine) workerMayClaim(t *Task) bool {
	state := t.lifecycleSnapshot()
	return !state.stopped() && !e.IsPaused(t.ID) && !e.isSettling(t.ID) && !e.IsDeleting(t.ID)
}

// runWorkerStep claims one intent from the frontier and fully settles it via
// runIntent. Returns false when nothing was claimable. The pool worker loop is its
// only caller.
func (e *Engine) runWorkerStep(ctx context.Context, t *Task, name string, worker *agent.Worker) bool {
	if !e.workerMayClaim(t) {
		return false
	}
	intent, token, claimedAt := e.claimNext(t, name)
	if intent == nil {
		return false
	}
	log.Printf("[worker %s] task %s claimed intent #%d", name, t.ID, intent.ID)
	return e.runWithAnswer(ctx, t, name, worker, intent, token, claimedAt)
}

// intentWorkContext resolves the cached per-task exec context and returns a
// per-intent child context with the rotated LLM profile pin attached (#85,
// #376). Attaching the pin after execContextFor ensures a cached e.execCtx
// does not drop it; attaching it after the paused/deleting check ensures a
// rolled-back claim never advances the rotation counter.
func (e *Engine) intentWorkContext(ctx context.Context, t *Task) (ectx, workCtx context.Context, workCancel context.CancelCauseFunc, ok bool) {
	ectx = e.clockCtx(e.execContextFor(ctx, t.ID), t, false) // cancellable by Pause; carries the task deadline
	if ectx.Err() != nil || e.IsDeleting(t.ID) {
		return ectx, nil, nil, false
	}
	// per-work child context so the planner's kill_work can stop just this work.
	workCtx, workCancel = context.WithCancelCause(ectx)
	// Per-intent LLM rotation (#85): each claimed worker intent runs on the
	// next chain head. The pin travels through the run context into the
	// provider resolver; non-worker roles and failover keep the active head.
	if head, pinned := t.nextRotatedProfile(); pinned {
		workCtx = withLLMProfilePin(workCtx, head)
	}
	return ectx, workCtx, workCancel, true
}

// intentFrontierTargets collects the asset IDs and normalized surface labels
// associated with an intent so coverage_frontier cells can transition to
// state='running' while the worker is active.
func (e *Engine) intentFrontierTargets(intent *db.Node) ([]int64, []string) {
	if intent == nil {
		return nil, nil
	}
	seenID := make(map[int64]bool, len(intent.Anchors))
	var assetIDs []int64
	addID := func(id int64) {
		if id > 0 && !seenID[id] {
			seenID[id] = true
			assetIDs = append(assetIDs, id)
		}
	}
	for _, id := range intent.Anchors {
		addID(id)
	}
	var payload struct {
		AssetIDs []json.RawMessage `json:"asset_ids"`
	}
	if json.Unmarshal(intent.Payload, &payload) == nil {
		for _, raw := range payload.AssetIDs {
			var n int64
			if json.Unmarshal(raw, &n) == nil {
				addID(n)
				continue
			}
			var s string
			if json.Unmarshal(raw, &s) == nil {
				if parsed, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64); err == nil {
					addID(parsed)
				}
			}
		}
	}
	var surfaces []string
	if len(assetIDs) > 0 && e.m != nil && e.m.assets != nil {
		if assets, err := e.m.assets.GetByIDs(assetIDs); err == nil {
			for _, a := range assets {
				if a == nil {
					continue
				}
				label := strings.TrimSpace(a.URL)
				if label == "" {
					label = strings.TrimSpace(a.Domain)
				}
				if label == "" {
					label = strings.TrimSpace(a.IP)
				}
				if label != "" {
					surfaces = append(surfaces, label)
				}
			}
		}
	}
	return assetIDs, surfaces
}

// runIntent executes and fully settles one already-claimed (state=running) intent.
// Both the pool worker loop (via runWorkerStep) and the human-message handler (via
// runDetachedIntent, a dedicated goroutine outside the worker pool) call it, so the
// execute/retry/state-write logic lives in exactly one place. A non-empty message
// is injected as this turn's input through ExecuteWithMessage; requestID keys the
// transcript marker that dedups re-injection across model_error retries. The caller
// must already hold one task-operation admission for the whole sequence so a delete
// cannot observe quiescence between the LLM return and the final DB writes.
// token is the unclaim token of the caller's claim, and claimedAt the time just
// before that claim statement was sent: a heartbeat renews the claim while the
// worker is busy (its lease counted from claimedAt), and every intent state write below is fenced on it,
// so a worker whose claim was taken over cannot overwrite the new claimer.
func (e *Engine) runIntent(ctx context.Context, t *Task, name string, worker *agent.Worker, intent *db.Node, token string, claimedAt time.Time, requestID, message string) bool {
	// AutoAR: the hosts it changes are taken from its claim until its run ends, also when it
	// lost the claim. Only a newer run of the intent in this engine keeps them.
	guard := e.statefulGuardForTask(t)
	release := sync.OnceFunc(func() { guard.ReleaseRun(t.ID, intent.ID, token) })
	defer release()
	defer e.closeEndedRequests(t) // AutoAR
	guard.RunStarts(t.ID, intent.ID, worker.GoesOn(t.Store, intent.ID))
	if message == "" {
		requestID, message = e.leaseMessage(t, intent)
	}
	hasChatMessage := message != ""
	ledger, budgetErr := e.budgetFor(t.ID)
	if budgetErr != nil {
		// This intent was already claimed. Park it without starting a billable run.
		if settleErr := t.Store.SettleIntentClaim(intent.ID, token, "paused"); settleErr != nil {
			log.Printf("[budget] task %s intent #%d: cannot persist pause: %v", t.ID, intent.ID, settleErr)
		}
		return true
	}
	e.askOver(t, intent.ID, requestID, message) // AutoAR
	e.stampFirstRun(t)                          // first real execution → stamp first_run_at + compute the deadline (only for tasks with a timeout)
	e.touch(t.ID)
	var lastResultActivityID atomic.Int64
	emit := func(r db.Activity) {
		stored := e.emitActivity(t, r)
		if r.Kind == "result" && stored.ID > 0 {
			lastResultActivityID.Store(stored.ID)
		}
	}
	ectx, workCtx, workCancel, ok := e.intentWorkContext(ctx, t)
	if !ok {
		release()
		if err := t.Store.SettleIntentClaim(intent.ID, token, "open"); err != nil {
			log.Printf("[worker %s] task %s intent #%d claim rollback failed: %v", name, t.ID, intent.ID, err)
		}
		return true
	}
	e.registerWorkForTask(t.ID, intent.ID, workCancel)
	stopHeartbeat := startClaimHeartbeat(t.Store, db.IntentClaimHeartbeatInterval, name, intent.ID, token, claimedAt, workCancel)
	if intent.Origin == db.OriginTournament {
		// Before the run: another branch may have won between the claim and the
		// registration above, or before a restart. After it: the mark of a lost branch.
		e.settleTournaments(t)
		defer e.settleTournaments(t)
	}
	if e.stallEscalation != nil {
		workCtx = e.stallEscalation(workCtx, t, intent)
	}
	if e.scoutProfile != nil && !hasChatMessage {
		workCtx = e.scoutProfile(workCtx, t, intent)
	}
	// wrap the guard hooks so steer_work can inject a mid-run course-correction
	// for THIS intent (drained before the worker's next tool call).
	iid := intent.ID
	taskEmit := func(a db.Activity) {
		nid := iid
		a.NodeID, a.Worker = &nid, name
		emit(a)
	}
	label := fmt.Sprintf("%s · #%d", name, iid)
	workCtx = intercept.WithTaskContext(workCtx, t.ID, label, taskEmit)
	workCtx = intercept.WithTargetScope(workCtx, t.targetScope(intercept.DefaultTargetWaitBound))
	workCtx = e.m.withJepaAdvisor(workCtx, t.ID)
	workCtx = agent.WithSessionRefresh(e.withPocRepairs(workCtx, iid))
	workCtx = agent.WithTaskLifetime(e.withTaskSandbox(workCtx, t.ID), ectx)
	if t.ctf() {
		workCtx = agent.WithCTFMode(workCtx)
	}
	if guard != nil {
		workCtx = intercept.WithStatefulGuard(workCtx, guard)
		workCtx = intercept.WithStatefulActorSummary(workCtx, t.ID, iid, intentSummaryOf(intent))
	}
	// Run budget (off by default): meter this run's calls; its effective budget is
	// min(intent budget, task remaining above the wrap-up reserve).
	workCtx, meter := e.budgetIntent(workCtx, t.ID, ledger)
	workCtx, chargeHosts := e.meterHosts(workCtx, t.ID, intent.ID, meter)
	notifyFinding := func(intentID int64, summary string, duplicate bool) {
		if duplicate {
			t.NotifyDuplicateFinding(intentID, summary)
			return
		}
		t.NotifyFinding(intentID, summary)
	}
	if intent.Origin == db.OriginTournament {
		base := notifyFinding
		notifyFinding = func(intentID int64, summary string, duplicate bool) {
			e.settleTournaments(t)
			base(intentID, summary, duplicate)
		}
	}
	if intent.Origin == "seed" {
		var window time.Duration
		if !hasChatMessage { // a reply of the operator ends the wait like a hint
			window = seedGraceLeft(ctx, t, claimedAt)
		}
		// The close at the end also covers the endings below that wake nobody, such
		// as a pause: a held wake is not lost.
		grace := newSeedGrace(window, t.Notify)
		t.seedGrace.Store(grace)
		defer grace.close()
		var seedOnce sync.Once
		workCtx = agent.WithSeedWriteNotify(workCtx, func() {
			seedOnce.Do(grace.notify)
		})
		notifyFinding = func(intentID int64, summary string, duplicate bool) {
			t.queueFinding(intentID, summary, duplicate)
			grace.notify()
		}
		if capDur := agent.SeedIntentBudget(t.lifecycleSnapshot().TimeoutSeconds, worker.RunTimeout()); capDur > 0 {
			workCtx = agent.WithSeedBudgetCap(workCtx, capDur)
		}
	}
	// nudges deliberately sits outside the model_error rerun loop: the idle-turn rerun
	// cap is a per-intent total, and one rerun round must not reset it back to zero.
	hooks := steerHooks{
		inner:   t.Guard.Hooks(),
		drain:   func() (string, bool) { return e.drainSteer(iid) },
		warnFor: func(name string, input []byte) (string, bool) { return e.drainWarnForTool(iid, name, input) },
		nudges:  &atomic.Int64{},
		limit:   e.emptyTurnNudgeLimit(),
		label:   label,
		budget:  meter,
	}
	wTaskID, _ := strconv.ParseInt(t.ID, 10, 64)
	if wTaskID > 0 && e.m != nil && e.m.assets != nil {
		assetIDs, surfaces := e.intentFrontierTargets(intent)
		if _, merr := e.m.assets.MarkFrontierCellsRunning(wTaskID, intent.ID, assetIDs, surfaces); merr != nil {
			log.Printf("[worker %s] task %s intent #%d frontier mark running failed: %v", name, t.ID, intent.ID, merr)
		}
		defer func() {
			if _, rerr := e.m.assets.ReleaseFrontierCellsRunning(wTaskID, intent.ID); rerr != nil {
				log.Printf("[worker %s] task %s intent #%d frontier release failed: %v", name, t.ID, intent.ID, rerr)
			}
		}()
	}
	var reason harness.TerminalReason
	var wrote agent.WriteCounts
	var err error
	runAttempt := func() {
		e.BeginLLMCall(t.ID)
		lastResultActivityID.Store(0)
		var attemptWrote agent.WriteCounts
		if hasChatMessage {
			reason, attemptWrote, err = worker.ExecuteWithMessage(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, notifyFinding, requestID, message)
		} else {
			reason, attemptWrote, err = worker.Execute(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, notifyFinding)
		}
		wrote.Facts += attemptWrote.Facts
		wrote.Assets += attemptWrote.Assets
		wrote.Findings += attemptWrote.Findings
		e.EndLLMCall(t.ID)
	}
	runAttempt()
	// model_error finish → a few extra reruns (retry after backoff). Retry only while
	// the intent still belongs to this work and the task is not paused/killed/cancelled
	// [and has not entered settlement]; otherwise yield to the matching branch (no retries during settlement, so backoff does not eat into other workers' graceful-settlement window).
	maxRetries, retryBackoff := e.modelErrorRetryPolicy()
	for attempt := 1; attempt <= maxRetries &&
		retryableWorkerModelError(reason, err) &&
		workCtx.Err() == nil && ectx.Err() == nil && !e.IsPaused(t.ID) && !e.isSettling(t.ID); attempt++ {
		log.Printf("[worker %s] task %s intent #%d finished with model_error, retrying after %v (%d/%d)",
			name, t.ID, intent.ID, retryBackoff, attempt, maxRetries)
		if sleepCtx(workCtx, retryBackoff) {
			break // cancelled during backoff (kill/pause) → handled by the branches below
		}
		runAttempt()
	}
	stopHeartbeat() // no longer busy: the state writes below follow within the just-renewed claim
	if meter != nil {
		meter.Finish() // feeds the per-worker cost estimate
	}
	chargeHosts(wrote)
	// Capture kill state before detachWork cancels workCtx. kill = this work's
	// ctx was cancelled (planner kill_work) while the TASK ctx kept running; a
	// pause cancels the task ctx (ectx) instead. Checking workCtx.Err() AFTER
	// unregister would always be true (unregister cancels it) → every completed
	// work would be wrongly marked stopped.
	workCause := context.Cause(workCtx)
	killed := workCtx.Err() != nil && ectx.Err() == nil
	asked := guard.RunHosts(t.ID, intent.ID) // AutoAR
	release()
	action, completeWork := e.detachWork(intent.ID)
	// A caller may stop waiting and release its in-memory reservation before the
	// agent honors cancellation. The named context cause remains authoritative and
	// still settles the stopped run into a recoverable state.
	if action == "" {
		switch {
		case errors.Is(workCause, agent.AbortWorkPausedByUser), errors.Is(workCause, agent.AbortOperatorHandoff):
			action = "pause"
		case errors.Is(workCause, agent.AbortWorkCancelledByUser):
			action = "cancel"
		}
	}
	var controlErr error
	defer func() { completeWork(controlErr) }()
	if action == "pause" {
		controlErr = t.Store.SettleIntentClaim(intent.ID, token, "paused")
		if controlErr != nil {
			log.Printf("[worker %s] task %s intent #%d failed to persist the paused state: %v", name, t.ID, intent.ID, controlErr)
			return true
		}
		log.Printf("[worker %s] task %s intent #%d paused", name, t.ID, intent.ID)
		e.touch(t.ID)
		return true
	}
	if action == "cancel" {
		// Park the stopped run in paused before handing cleanup to the API. If the
		// request disconnects after cancellation, the intent remains recoverable and
		// a later cancel can finish cleanup instead of leaving a phantom running row.
		controlErr = t.Store.SettleIntentClaim(intent.ID, token, "paused")
		if controlErr != nil {
			log.Printf("[worker %s] task %s intent #%d failed to persist the cancel barrier: %v", name, t.ID, intent.ID, controlErr)
			return true
		}
		log.Printf("[worker %s] task %s intent #%d stopped, waiting for cancel cleanup", name, t.ID, intent.ID)
		e.touch(t.ID)
		return true
	}
	// The heartbeat was rejected: the claim expired and another worker took the
	// intent over. This run's result is void and the intent state is not ours to
	// write (the fence would reject every write below).
	if errors.Is(workCause, agent.AbortWorkClaimLost) {
		log.Printf("[worker %s] task %s intent #%d claim lost to another worker, result discarded", name, t.ID, intent.ID)
		return true
	}
	if errors.Is(err, agent.ErrSweepLoopDetected) || errors.Is(workCause, agent.ErrSweepLoopDetected) {
		if t.turbo.Load() {
			e.recordPuct(t, name, intent, token, "exhausted")
			if perr := t.Store.SettleIntentClaim(intent.ID, token, "exhausted"); perr != nil {
				log.Printf("[worker %s] task %s intent #%d failed to exhaust after sweep loop: %v", name, t.ID, intent.ID, perr)
				return true
			}
			e.checkpointUnfinished(t, worker, name, intent.ID, "a loop sweeping values was detected")
			e.emitActivity(t, db.Activity{
				NodeID:  &intent.ID,
				Worker:  name,
				Kind:    "result",
				IsError: false,
				Summary: "(autonomous pivot: value sweep loop detected; intent exhausted so planner can switch approach)",
			})
			e.touch(t.ID)
			t.Notify()
			return true
		}
		workCancel(agent.AbortOperatorHandoff)
		// Settle before emitting, as for the failure loop below: a run that lost
		// its claim did not pause the intent and must not ask for a reply to it.
		if perr := t.Store.SettleIntentClaim(intent.ID, token, "paused"); perr != nil {
			log.Printf("[worker %s] task %s intent #%d failed to pause after sweep loop: %v", name, t.ID, intent.ID, perr)
			return true
		}
		e.emitSweepLoopOperatorHandoff(t, name, intent.ID)
		e.touch(t.ID)
		t.Notify() // let the planner switch approach while the operator is asked
		return true
	}
	if errors.Is(err, agent.ErrPollLoopDetected) || errors.Is(workCause, agent.ErrPollLoopDetected) {
		if t.turbo.Load() {
			e.recordPuct(t, name, intent, token, "exhausted")
			if perr := t.Store.SettleIntentClaim(intent.ID, token, "exhausted"); perr != nil {
				log.Printf("[worker %s] task %s intent #%d failed to exhaust after poll loop: %v", name, t.ID, intent.ID, perr)
				return true
			}
			e.checkpointUnfinished(t, worker, name, intent.ID, "a loop polling the same answer was detected")
			e.emitActivity(t, db.Activity{
				NodeID:  &intent.ID,
				Worker:  name,
				Kind:    "result",
				IsError: false,
				Summary: "(autonomous pivot: repeated poll loop detected; intent exhausted so planner can switch approach)",
			})
			e.touch(t.ID)
			t.Notify()
			return true
		}
		workCancel(agent.AbortOperatorHandoff)
		// Settle before emitting, as for the failure loop below.
		if perr := t.Store.SettleIntentClaim(intent.ID, token, "paused"); perr != nil {
			log.Printf("[worker %s] task %s intent #%d failed to pause after poll loop: %v", name, t.ID, intent.ID, perr)
			return true
		}
		e.emitPollLoopOperatorHandoff(t, name, intent.ID)
		e.touch(t.ID)
		return true
	}
	if errors.Is(err, agent.ErrFailLoopDetected) || errors.Is(workCause, agent.ErrFailLoopDetected) {
		var ferr *agent.FailLoopError
		if !errors.As(err, &ferr) {
			errors.As(workCause, &ferr)
		}
		if t.turbo.Load() {
			e.recordPuct(t, name, intent, token, "exhausted")
			if perr := t.Store.SettleIntentClaim(intent.ID, token, "exhausted"); perr != nil {
				log.Printf("[worker %s] task %s intent #%d failed to exhaust after failure loop: %v", name, t.ID, intent.ID, perr)
				return true
			}
			e.checkpointUnfinished(t, worker, name, intent.ID, "the same tool failure kept repeating")
			subject := "a repeated tool failure"
			if ferr != nil && strings.TrimSpace(ferr.Tool) != "" {
				subject = ferr.Tool
			}
			e.emitActivity(t, db.Activity{
				NodeID:  &intent.ID,
				Worker:  name,
				Kind:    "result",
				IsError: false,
				Summary: "(autonomous pivot: failure loop on " + subject + "; intent exhausted so planner can switch approach)",
			})
			e.touch(t.ID)
			t.Notify()
			return true
		}
		workCancel(agent.AbortOperatorHandoff)
		// Settle before emitting: when the fenced claim write fails (e.g. the
		// claim was lost to another worker) the intent is not paused by this
		// run, and the handoff below would be a phantom activity. No
		// t.Notify() here, like the operator-pause path: the operator's reply
		// moves this intent on, not a planning round.
		if perr := t.Store.SettleIntentClaim(intent.ID, token, "paused"); perr != nil {
			log.Printf("[worker %s] task %s intent #%d failed to pause after failure loop: %v", name, t.ID, intent.ID, perr)
			return true
		}
		e.emitFailLoopOperatorHandoff(t, name, intent.ID, ferr)
		e.touch(t.ID)
		return true
	}
	// if a pause cancelled this run mid-flight, return the intent to the frontier
	// so it is re-claimed on resume — the worker will resume the prior LLM
	// conversation from its transcript instead of restarting from scratch.
	if ectx.Err() != nil && taskExecutionPaused(context.Cause(ectx)) {
		if err := t.Store.SettleIntentClaim(intent.ID, token, "open"); err != nil {
			log.Printf("[worker %s] task %s intent #%d task-pause rollback failed: %v", name, t.ID, intent.ID, err)
		}
		return true
	}
	// The hard-fallback cancel of task-timeout settlement (not pause, not kill) cancelled
	// this run → classify it as exhausted (settled), not mislabeled blocked. By then the worker has usually written its result back during the settlement phase.
	if ectx.Err() != nil && (e.isSettling(t.ID) || errors.Is(context.Cause(ectx), agent.AbortSettleDrainTimeout)) {
		if err := t.Store.SettleIntentClaim(intent.ID, token, "exhausted"); err != nil {
			log.Printf("[worker %s] task %s intent #%d failed to persist the timeout-settlement state: %v", name, t.ID, intent.ID, err)
		} else {
			e.checkpointUnfinished(t, worker, name, intent.ID, db.StopTaskEnding+" and this run was cancelled")
		}
		log.Printf("[worker %s] task %s intent #%d ended by task-timeout settlement (exhausted), wrote back %s", name, t.ID, intent.ID, wrote)
		e.touch(t.ID)
		return true
	}
	// Task judged complete (done via the regular path) → cancelExec above cancelled this
	// run. The intent's result is meaningless now; mark it stopped (not blocked) and do not pollute the intent states of a completed task.
	if ectx.Err() != nil && isTerminalStatus(e.m.TaskStatus(t.ID)) {
		if err := t.Store.SettleIntentClaim(intent.ID, token, "stopped"); err != nil {
			log.Printf("[worker %s] task %s intent #%d failed to persist the terminal stop: %v", name, t.ID, intent.ID, err)
		}
		log.Printf("[worker %s] task %s intent #%d cancelled because the task completed (stopped)", name, t.ID, intent.ID)
		e.touch(t.ID)
		return true
	}
	// Process shutdown cancels the task context. Leave the claim running: AbortShutdown
	// says restart resets leftover running intents to open. Settling done or blocked
	// here would make that reset miss the intent, so the task would resume without it.
	if ectx.Err() != nil && errors.Is(context.Cause(ectx), agent.AbortShutdown) {
		log.Printf("[worker %s] task %s intent #%d shutdown: leaving the claim running", name, t.ID, intent.ID)
		return true
	}
	// killed by the planner: mark stopped (don't write back results, don't auto-reclaim).
	if killed {
		if err := t.Store.SettleIntentClaim(intent.ID, token, "stopped"); err != nil {
			log.Printf("[worker %s] task %s intent #%d failed to persist the planner stop: %v", name, t.ID, intent.ID, err)
		} else if !errors.Is(workCause, agent.AbortSiblingWon) { // a checkpoint would offer the lost branch for continuation
			e.checkpointUnfinished(t, worker, name, intent.ID, db.StopByPlanner+"; continue it only if its direction is still worth it")
		}
		log.Printf("[worker %s] task %s intent #%d killed (stopped)", name, t.ID, intent.ID)
		e.touch(t.ID)
		t.nudge() // the planner stopped it: that alone is no news to it
		return true
	}
	if err != nil {
		log.Printf("[worker %s] intent %d: %v", name, intent.ID, err)
	}
	if e.unattended && (!hasChatMessage || strings.HasPrefix(requestID, savedAnswerID)) {
		if !retryableWorkerModelError(reason, err) {
			e.modelAnswered(t.ID)
		} else if e.holdForModel(t, intent.ID, token, err) {
			e.touch(t.ID)
			return true
		}
	}
	left := e.leaseLeft(t, intent, asked) // AutoAR
	if err == nil && e.putBackForLease(t, name, intent, token, left) {
		return true
	}
	// Terminal routing: errors are blocked; interrupted or incomplete work is
	// exhausted; only a normal completion that persisted output is done.
	state, stop := "done", ""
	switch {
	case err != nil:
		state, stop = "blocked", "the run ended on an error"
		if isTaskLLMChainExhausted(err) {
			stop = db.StopNoModel
		}
	case reason == harness.ReasonMaxTurns:
		state, stop = "exhausted", "the turn limit of the run was reached"
		log.Printf("[worker %s] intent %d hit the turn cap (exhausted), wrote back %s", name, intent.ID, wrote)
	case reason == harness.ReasonTimeout:
		state, stop = "exhausted", "the time limit of the run was reached"
		log.Printf("[worker %s] intent %d ran out of time (exhausted), wrote back %s after settling", name, intent.ID, wrote)
	case reason == harness.ReasonCompleted && wrote.Total() == 0 && (!hasChatMessage || strings.HasPrefix(requestID, leaseMessageID)):
		state, stop = "exhausted", "the run ended without recording any result"
		log.Printf("[worker %s] intent %d completed without persisted output (exhausted)", name, intent.ID)
	}
	var stateErr error
	if state == "blocked" && isTaskLLMChainExhausted(err) {
		stateErr = t.Store.SettleIntentClaimBlocked(intent.ID, token, db.IntentBlockedLLMQuota)
	} else {
		e.recordPuct(t, name, intent, token, state)
		stateErr = t.Store.SettleIntentClaim(intent.ID, token, state)
	}
	if stateErr != nil {
		log.Printf("[worker %s] task %s intent #%d failed to persist terminal state %s: %v", name, t.ID, intent.ID, state, stateErr)
		if errors.Is(stateErr, db.ErrIntentClaimLost) {
			return true // taken over: the intent is not finished, its new claimer reports the result
		}
	} else if state != "done" {
		e.checkpointUnfinished(t, worker, name, intent.ID, stop)
	}
	e.leaseWaitOver(t, intent, left) // AutoAR
	log.Printf("[worker %s] task %s intent #%d finished: %s (wrote back %s)", name, t.ID, intent.ID, state, wrote)
	e.touch(t.ID)
	resultID := lastResultActivityID.Load()
	if resultID == 0 {
		resultID = -1 // this run stored no result; do not fall back to another run
	}
	t.NotifyDoneWithResult(intent.ID, resultID) // results changed the graph -> wake the planner (with the just-finished intent + exact result)
	return true
}

// checkpointUnfinished keeps what an intent left when it ended unfinished without a
// checkpoint of its own. Call it once the final state is written, which proves the
// claim was still this run's, and before the planner is woken.
func (e *Engine) checkpointUnfinished(t *Task, worker *agent.Worker, name string, intentID int64, stop string) {
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	id, err := worker.CheckpointUnfinished(t.Store, taskID, intentID, stop)
	if err != nil {
		log.Printf("[worker %s] task %s intent #%d automatic checkpoint failed: %v", name, t.ID, intentID, err)
		return
	}
	if id > 0 {
		log.Printf("[worker %s] task %s intent #%d left no checkpoint, recorded fact #%d for it", name, t.ID, intentID, id)
	}
}

// runDetachedIntent runs one paused intent OUTSIDE the worker pool in its own
// goroutine — the human-message path. It transitions the intent paused->running
// itself (never through 'open'), so the pool, which only claims 'open', can never
// race it; the "at most one run per intent" invariant still holds because winning
// the CAS is the sole entry and work[intentID] was cleared when the pause settled.
// Because it does not compete for a frontier slot, a user message continues the
// worker immediately even when all pool slots are busy (mirroring how the
// main-agent chat handler starts its run directly). The spawned goroutine owns one
// task-operation admission for the whole run and roots its context at ctx (pass the
// server root, never the HTTP request, so a disconnect cannot strand the run while
// task pause/delete/shutdown still stops it). Returns an error if the run could not
// be started; the intent is left untouched in that case.
func (e *Engine) runDetachedIntent(ctx context.Context, t *Task, intentID int64, requestID, message, agentMessage string) error {
	if !e.beginTaskOperation(t.ID) {
		return fmt.Errorf("task is not accepting work")
	}
	release := true
	defer func() {
		if release {
			e.decInflight(t.ID)
		}
	}()
	if !e.workerMayClaim(t) {
		return fmt.Errorf("%w: task is no longer accepting worker messages", db.ErrIntentStateConflict)
	}
	_, worker := e.snapshotFor(t)
	if worker == nil {
		return fmt.Errorf("worker not ready yet")
	}
	if _, err := e.budgetFor(t.ID); err != nil {
		return err
	}
	node, err := t.Store.GetNode(intentID)
	if err != nil {
		return err
	}
	if node == nil || node.Kind != db.KindIntent {
		return fmt.Errorf("intent not found")
	}
	claimedAt := time.Now()
	token, err := t.Store.ClaimPausedIntentToken(intentID)
	if err != nil {
		return err
	}
	if token == "" {
		return fmt.Errorf("%w: intent is no longer in the paused state", db.ErrIntentStateConflict)
	}
	node.State, node.Owner = "running", "chat"
	turn := e.hostTurn(t) // AutoAR
	turn.take(node, token)
	turn.done()
	// Record the human turn as a visible activity BEFORE the run starts, so it is
	// ordered ahead of any worker step and never appears without the run happening.
	// Keep the UI copy concise; ExecuteWithMessage writes the server-resolved
	// reference snapshot into the intent transcript as the LLM input.
	uid := intentID
	e.emitActivity(t, db.Activity{NodeID: &uid, Worker: "user", Kind: "user", Summary: message, Detail: message})
	release = false // ownership of the admission passes to the goroutine
	go func() {
		defer e.decInflight(t.ID)
		e.runIntent(ctx, t, "chat", worker, node, token, claimedAt, requestID, agentMessage)
	}()
	return nil
}

func taskExecutionPaused(cause error) bool {
	var abort *agent.AbortCause
	if !errors.As(cause, &abort) {
		return false
	}
	switch abort.Code {
	case "paused_by_user", "paused_by_orchestrator", "paused_on_reload", "paused_race_guard",
		"queued_for_admission", "llm_unavailable_queued", "sandbox_unavailable", "target_unhealthy", "capture_off", "task_deleted",
		// A pause or queue hold mirrored from the persisted row stops the
		// run the same way: the intent returns to open and is re-claimed
		// only after Resume or dequeue.
		"persisted_stop":
		return true
	default:
		return false
	}
}

func sleepCtx(ctx context.Context, d time.Duration) (done bool) {
	select {
	case <-ctx.Done():
		return true
	case <-time.After(d):
		return false
	}
}

// claimNext claims the first claimable intent of the ready frontier. claimedAt
// is taken just before the successful claim statement was sent: the database
// stamps the claim no earlier than that, so its lease is counted from there.
// Intents on hosts that banned this client stay open, and equal-priority intents
// on high-pressure hosts defer to other equal-priority intents across page
// boundaries while always keeping higher priorities ahead of lower ones. Both rules
// depend on state outside the database, so a claim in one statement is only tried
// while neither applies. AutoAR: the same goes for the reservation of a host, and for
// weak checks while enough of them run. See passes in autoar_lease.go. All of this is the
// order of a task that nothing is known about yet: claimPuct comes first, and leaves out
// the same checks.
func (e *Engine) claimNext(t *Task, name string) (*db.Node, string, time.Time) {
	turn := e.hostTurn(t)
	defer turn.done()
	hold, limit := e.banHold(t), 20
	if hold != nil || turn.busy || turn.weak {
		limit = banFrontier
	}
	high := e.hostBudget(t.ID).HighHosts()
	if in, token, at := e.claimPuct(t, name, hold, high, turn.passes); in != nil {
		turn.take(in, token)
		return in, token, at
	}
	turn.waits, turn.over = nil, false // the plain order asks about each check again
	if hold == nil && len(high) == 0 && !turn.busy && !turn.weak {
		claimedAt := time.Now()
		if in, token, _ := t.Store.ClaimNextReadyIntent(name); in != nil {
			turn.take(in, token)
			return in, token, claimedAt
		}
		// Nothing was free. The walk below also waits for a row that is only locked now.
	}
	tryClaim := func(in *db.Node) (*db.Node, string, time.Time) {
		claimedAt := time.Now()
		if token, _ := t.Store.ClaimIntentToken(in.ID, name); token != "" {
			turn.take(in, token)
			return in, token, claimedAt
		}
		return nil, "", time.Time{}
	}
	var deferred []*db.Node
	deferredPrio := 0
	deferredOverflow := false
	claimDeferred := func() (*db.Node, string, time.Time) {
		for _, d := range deferred {
			if in, tok, at := tryClaim(d); in != nil {
				return in, tok, at
			}
		}
		if deferredOverflow && len(deferred) > 0 {
			overCursor := deferred[len(deferred)-1].ID
			for {
				over, oerr := t.Store.ReadyFrontierAfter(deferredPrio, overCursor, limit)
				if oerr != nil || len(over) == 0 {
					break
				}
				donePrio := false
				for _, in := range over {
					if in.Priority < deferredPrio {
						donePrio = true
						break
					}
					overCursor = in.ID
					if hold != nil && e.intentHeld(hold, in) || turn.passes(in) {
						continue
					}
					if claimed, tok, at := tryClaim(in); claimed != nil {
						return claimed, tok, at
					}
				}
				if donePrio || len(over) < limit {
					break
				}
			}
		}
		deferred = deferred[:0]
		deferredOverflow = false
		return nil, "", time.Time{}
	}
	fr, err := t.Store.ReadyFrontier(limit)
	for err == nil && len(fr) > 0 {
		last := fr[len(fr)-1]
		for _, in := range fr {
			if hold != nil && e.intentHeld(hold, in) || turn.passes(in) {
				continue
			}
			if len(deferred) > 0 && in.Priority < deferredPrio {
				if claimed, tok, at := claimDeferred(); claimed != nil {
					return claimed, tok, at
				}
			}
			if e.intentHighPressure(in, high) {
				if len(deferred) == 0 {
					deferredPrio = in.Priority
				}
				if len(deferred) < banFrontier {
					deferred = append(deferred, in)
				} else {
					deferredOverflow = true
				}
				continue
			}
			if claimed, tok, at := tryClaim(in); claimed != nil {
				return claimed, tok, at
			}
		}
		if (hold == nil && len(deferred) == 0 && !turn.over) || len(fr) < limit {
			break
		}
		fr, err = t.Store.ReadyFrontierAfter(last.Priority, last.ID, limit)
	}
	return claimDeferred()
}

// statefulGuardForTask returns the guard that lets one intent at a time change a
// host, nil when it is off or the task runs in ctf mode.
func (e *Engine) statefulGuardForTask(t *Task) *intercept.StatefulTargetGuard {
	if e == nil || t.ctf() || !intercept.StatefulGuardEnabled() {
		return nil
	}
	e.statefulGuardOnce.Do(func() {
		e.statefulGuard = intercept.NewStatefulTargetGuard()
		e.statefulGuard.UseLine() // AutoAR
	})
	return e.statefulGuard
}

func (e *Engine) emitPollLoopOperatorHandoff(t *Task, workerName string, intentID int64) {
	q := "Repeated identical read-only polls detected (target state appears unchanged or waiting for an external reset). Please reset/restart the instance and reply with the new base URL or instructions to continue."
	text := "OPERATOR INPUT REQUESTED: " + q + " (this intent is pausing; reply here to resume it with your answer)"
	act := askOperatorActivity(text, nil, targetDerivedHosts(q, goalTargets(t.Goal)))
	act.NodeID = &intentID
	act.Worker = workerName
	act.IsError = false
	e.emitActivity(t, act)
	e.emitActivity(t, db.Activity{
		NodeID:  &intentID,
		Worker:  workerName,
		Kind:    "result",
		IsError: false,
		Summary: "(paused for operator input: " + agent.AbortOperatorHandoff.Short + "; waiting for operator reply)",
		Detail:  agent.AbortOperatorHandoff.Text,
	})
}

// emitFailLoopOperatorHandoff posts the OPERATOR INPUT REQUESTED activity and
// the non-error operator_handoff result after the worker kept repeating one
// deterministically failing tool call (#894). The caller invokes it only
// after the fenced SettleIntentClaim("paused") succeeded, so a lost claim
// leaves no phantom activity. ferr may be nil when the failure detail did not
// survive to the settle path; the question then stays generic.
func (e *Engine) emitFailLoopOperatorHandoff(t *Task, workerName string, intentID int64, ferr *agent.FailLoopError) {
	subject := "a tool call"
	if ferr != nil && ferr.Tool != "" {
		subject = fmt.Sprintf("the %q tool call", ferr.Tool)
	}
	q := "Repeated identical failure detected: " + subject + " kept returning the same error for the same input, so retrying it again cannot change the outcome. Please reply with guidance to continue (skip that call, change approach, or confirm the intent is complete)."
	text := "OPERATOR INPUT REQUESTED: " + q + " (this intent is pausing; reply here to resume it with your answer)"
	act := askOperatorActivity(text, nil, targetDerivedHosts(q, goalTargets(t.Goal)))
	act.NodeID = &intentID
	act.Worker = workerName
	act.IsError = false
	e.emitActivity(t, act)
	e.emitActivity(t, db.Activity{
		NodeID:  &intentID,
		Worker:  workerName,
		Kind:    "result",
		IsError: false,
		Summary: "(paused for operator input: " + agent.AbortOperatorHandoff.Short + "; failure loop on " + subject + " — waiting for operator reply)",
		Detail:  agent.AbortOperatorHandoff.Text,
	})
}

func (e *Engine) emitSweepLoopOperatorHandoff(t *Task, workerName string, intentID int64) {
	q := "Value sweep loop detected: repeated probes returned identical HTTP responses across different inputs and a gate_constant fact was recorded. Please verify target state or supply new credentials/instructions, or let the planner switch hypothesis class."
	text := "OPERATOR INPUT REQUESTED: " + q + " (this intent is pausing; reply here to resume it with your answer)"
	act := askOperatorActivity(text, nil, targetDerivedHosts(q, goalTargets(t.Goal)))
	act.NodeID = &intentID
	act.Worker = workerName
	act.IsError = false
	e.emitActivity(t, act)
	e.emitActivity(t, db.Activity{
		NodeID:  &intentID,
		Worker:  workerName,
		Kind:    "result",
		IsError: false,
		Summary: "(paused for operator input: " + agent.AbortOperatorHandoff.Short + "; gate_constant recorded — awaiting planner/operator pivot)",
		Detail:  agent.AbortOperatorHandoff.Text,
	})
}

func popQueued(box map[int64][]string, id int64) (string, bool) {
	q := box[id]
	if len(q) == 0 {
		return "", false
	}
	if len(q) == 1 {
		delete(box, id)
	} else {
		box[id] = q[1:]
	}
	return q[0], true
}
