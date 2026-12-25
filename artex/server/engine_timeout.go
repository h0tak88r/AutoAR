package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// Task-level timeout coordinator (see docs/task-timeout-and-settle-design.md §4/§8.5).
// Absolute wall clock: one timer goroutine per task with a timeout; when it fires it drives
// the ordered settle sequence:
//   ① settling → ② workers stop claiming new intents / ③ planner drops normal notifies
//   ④ wait for running workers to drain (bounded by grace) → ⑤ one final planner round → ⑥ set the terminal state (guarded)

const (
	settleDrainGrace     = 90 * time.Second // upper bound for running workers to finish gracefully; beyond it, hard cancel
	deadlinePollInterval = 2 * time.Second  // poll interval while the deadline is unstamped / the LLM is not ready
	deadlineMaxSleep     = 30 * time.Second // longest single sleep (allows periodic terminal-state re-checks)
)

var errTaskSettling = errors.New("task is settling")

// ---------- settling state ----------

func (e *Engine) taskTimeoutMu(taskID string) *sync.Mutex {
	v, _ := e.timeoutMu.LoadOrStore(taskID, &sync.Mutex{})
	return v.(*sync.Mutex)
}

func (e *Engine) isSettling(taskID string) bool {
	v, ok := e.settling.Load(taskID)
	if !ok {
		return false
	}
	if b, ok := v.(bool); ok {
		return b
	}
	return true
}

// markSettling flips settling on; returns a unique ownership token and true
// only for the first caller. The token lets a finishing settlement clear only
// its own barrier, never a successor's after a revival.
func (e *Engine) markSettling(taskID string) (any, bool) {
	token := new(byte)
	_, loaded := e.settling.LoadOrStore(taskID, token)
	if loaded {
		return nil, false
	}
	return token, true
}

// clearSettling releases the barrier only when the caller still owns it.
func (e *Engine) clearSettling(taskID string, owner any) {
	mu := e.taskTimeoutMu(taskID)
	mu.Lock()
	defer mu.Unlock()
	if current, ok := e.settling.Load(taskID); ok && current == owner {
		e.settling.Delete(taskID)
	}
}

// ownsSettling reports whether owner still holds the task's settling barrier.
func (e *Engine) ownsSettling(taskID string, owner any) bool {
	mu := e.taskTimeoutMu(taskID)
	mu.Lock()
	defer mu.Unlock()
	current, ok := e.settling.Load(taskID)
	return ok && current == owner
}

// ---------- in-flight count (worker.Execute + planner.Plan), used for drain ----------

func (e *Engine) inflightCounter(taskID string) *int64 {
	v, _ := e.inflight.LoadOrStore(taskID, new(int64))
	return v.(*int64)
}

// beginTaskOperation atomically registers a task-owned operation unless deletion
// has already installed its barrier, or the engine is draining for shutdown.
// The delete handler and Wait can therefore wait for inflight==0 without a
// check-then-start race admitting work that outlives the drain.
func (e *Engine) beginTaskOperation(taskID string) bool {
	unlock := e.lockTaskSandbox(taskID)
	defer unlock()
	e.deleteMu.RLock()
	defer e.deleteMu.RUnlock()
	if e.IsDeleting(taskID) {
		return false
	}
	e.runtimeMu.Lock()
	defer e.runtimeMu.Unlock()
	if e.draining {
		return false
	}
	atomic.AddInt64(e.inflightCounter(taskID), 1)
	return true
}

func (e *Engine) decInflight(taskID string) { atomic.AddInt64(e.inflightCounter(taskID), -1) }
func (e *Engine) inflightCount(taskID string) int64 {
	return atomic.LoadInt64(e.inflightCounter(taskID))
}

// inflightTotal is the sum of every task's admitted operations, including
// detached chat runs that are not members of a task WaitGroup.
func (e *Engine) inflightTotal() int64 {
	var n int64
	e.inflight.Range(func(_, v any) bool {
		n += atomic.LoadInt64(v.(*int64))
		return true
	})
	return n
}

// ---------- deadline ----------

func (e *Engine) taskDeadlineLocked(t *Task) int64 {
	if v, ok := e.deadline.Load(t.ID); ok {
		return v.(int64)
	}
	snap := t.lifecycleSnapshot()
	if snap.TimeoutSeconds > 0 && snap.DeadlineAt > 0 {
		e.deadline.Store(t.ID, snap.DeadlineAt)
		return snap.DeadlineAt
	}
	return 0
}

// taskDeadline returns the task's absolute deadline (unix). Prefers the in-process
// map (stamped this session); falls back to the DB-loaded value (restart), seeding
// the map. 0 = no timeout / not yet stamped.
func (e *Engine) taskDeadline(t *Task) int64 {
	if v, ok := e.deadline.Load(t.ID); ok {
		return v.(int64)
	}
	snap := t.lifecycleSnapshot()
	if snap.TimeoutSeconds <= 0 || snap.DeadlineAt <= 0 {
		return 0
	}
	mu := e.taskTimeoutMu(t.ID)
	mu.Lock()
	defer mu.Unlock()
	return e.taskDeadlineLocked(t)
}

// resetTimeoutRevival clears only the per-run timeout state after PostgreSQL has
// atomically committed timeout -> running and reset first_run_at/deadline_at. The
// configured TimeoutSeconds remains on Task, so the next real Planner/Worker run
// stamps a fresh full budget. coordStarted is reset because the coordinator that
// produced the timeout has already completed (or is in its final return path).
func (e *Engine) resetTimeoutRevival(taskID string) {
	e.resetSettledRun(taskID)
	mu := e.taskTimeoutMu(taskID)
	mu.Lock()
	e.deadline.Delete(taskID)
	e.stamped.Delete(taskID)
	e.coordStarted.Delete(taskID)
	mu.Unlock()
}

// resetSettledRun clears the settle state of a finished run (settling and the
// budget ledger) so a revived task can plan and claim again. The next ledger
// is seeded from llm_usage, so the spend already recorded still counts.
// It also clears the persisted end_reason of the previous run (ApplyTaskAdmission
// already did in the same UPDATE as the revive; this is idempotent and never
// touches a task that is terminal again).
func (e *Engine) resetSettledRun(taskID string) {
	mu := e.taskTimeoutMu(taskID)
	mu.Lock()
	e.settling.Delete(taskID)
	// A revived run needs deadline coordination re-armed: the previous
	// coordinator may already have exited on the terminal status (or be
	// in its final return path) while leaving its marker behind, which
	// would make the restart in startAdmittedTask a no-op. Deleting the
	// marker invalidates that coordinator's ownership token, so its exit
	// cannot clear a replacement's marker and its loop stops instead of
	// settling the successor run.
	e.coordStarted.Delete(taskID)
	e.budgets.Delete(taskID)
	e.clearPendingCost(taskID)
	e.clearUnpricedWarnings(taskID)
	mu.Unlock()
	e.resetFrontierGate(taskID)
	if e.m != nil && e.m.pg != nil {
		if n, err := strconv.ParseInt(taskID, 10, 64); err == nil {
			if err := e.m.pg.ClearRunEndReason(n); err != nil {
				log.Printf("[budget] task %s failed to clear end_reason: %v", taskID, err)
			}
			// ApplyTaskAdmission already resets coverage epochs atomically in the
			// same transaction as a revival; this call is an idempotent safeguard
			// for direct test callers.
			if err := e.m.pg.ResetCoverageEpochs(n); err != nil {
				log.Printf("[coverage] task %s failed to restart its coverage epochs: %v", taskID, err)
			}
		}
	}
}

// stampFirstRun records first_run_at + deadline_at on the FIRST real run (LLM ready)
// of a timeout task, once per process. No-op when the task has no timeout.
func (e *Engine) stampFirstRun(t *Task) {
	if _, loaded := e.stamped.Load(t.ID); loaded {
		return
	}
	if t.lifecycleSnapshot().TimeoutSeconds <= 0 {
		return
	}
	mu := e.taskTimeoutMu(t.ID)
	mu.Lock()
	defer mu.Unlock()
	if _, loaded := e.stamped.Load(t.ID); loaded {
		return
	}
	if t.lifecycleSnapshot().TimeoutSeconds <= 0 {
		return
	}
	dl, err := e.m.StampTaskFirstRun(t.ID)
	if err != nil {
		log.Printf("[deadline] task %s failed to stamp first_run: %v", t.ID, err)
		return
	}
	e.stamped.Store(t.ID, true)
	if dl > 0 && t.lifecycleSnapshot().TimeoutSeconds > 0 {
		e.deadline.Store(t.ID, dl)
		log.Printf("[deadline] task %s first run, deadline at %s", t.ID, time.Unix(dl, 0).Format("2006-01-02 15:04:05"))
	}
}

// clockCtx layers the task's TaskClock (absolute deadline) onto a run's context so
// worker/planner can clamp their wall-clock budget and pick per-run vs task-timeout
// wrap-up words. final marks the coordinator-driven terminal planner round.
func (e *Engine) clockCtx(base context.Context, t *Task, final bool) context.Context {
	dl := e.taskDeadline(t)
	if dl <= 0 && !final {
		return base // no timeout → unchanged behavior
	}
	return agent.WithTaskClock(base, agent.TaskClock{DeadlineUnix: dl, BudgetSeconds: t.lifecycleSnapshot().TimeoutSeconds, Final: final})
}

// ---------- coordinator ----------

// startDeadlineCoordinator launches the per-task deadline timer once (idempotent).
// Called from Run() and from the restart reload path, so non-active timeout tasks
// still get settled after their deadline even without live planner/worker loops.
func (e *Engine) startDeadlineCoordinator(ctx context.Context, t *Task) {
	if t == nil || t.lifecycleSnapshot().TimeoutSeconds <= 0 {
		return
	}
	e.deleteMu.RLock()
	if e.IsDeleting(t.ID) {
		e.deleteMu.RUnlock()
		return
	}
	owner := new(int)
	if _, loaded := e.coordStarted.LoadOrStore(t.ID, owner); loaded {
		e.deleteMu.RUnlock()
		return
	}
	rt := e.registerTaskRoutines(ctx, t.ID, 1)
	e.deleteMu.RUnlock()
	if rt == nil {
		e.clearCoordStarted(t.ID, owner)
		return
	}
	runTaskRoutine(rt, func(loopCtx context.Context) {
		defer e.clearCoordStarted(t.ID, owner)
		e.deadlineCoordinatorOwned(loopCtx, t, owner)
	})
}

// clearCoordStarted releases the coordinator marker only when owner still
// holds it, so an exiting coordinator cannot invalidate its replacement.
func (e *Engine) clearCoordStarted(taskID string, owner any) {
	mu := e.taskTimeoutMu(taskID)
	mu.Lock()
	defer mu.Unlock()
	if current, ok := e.coordStarted.Load(taskID); ok && current == owner {
		e.coordStarted.Delete(taskID)
	}
}

func (e *Engine) ownsCoordStarted(taskID string, owner any) bool {
	current, ok := e.coordStarted.Load(taskID)
	return ok && current == owner
}

// deadlineCoordinator claims coordinator ownership and runs the loop
// synchronously. Direct callers get the same single-coordinator guarantee
// as startDeadlineCoordinator: a second caller returns at once.
func (e *Engine) deadlineCoordinator(ctx context.Context, t *Task) {
	owner := new(int)
	if _, loaded := e.coordStarted.LoadOrStore(t.ID, owner); loaded {
		return
	}
	defer e.clearCoordStarted(t.ID, owner)
	e.deadlineCoordinatorOwned(ctx, t, owner)
}

// deadlineCoordinatorOwned waits until the task's absolute deadline, then runs
// the settle sequence. The budget counts running time only: it never settles
// while the task is user-paused, and resuming credits the paused interval back
// onto deadline_at (#1), so the deadline is re-read once the pause ends. The
// loop stops when ownership is invalidated (a revival re-armed coordination
// under a new token), so a predecessor coordinator never settles the
// successor run.
func (e *Engine) deadlineCoordinatorOwned(ctx context.Context, t *Task, owner any) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		if !e.ownsCoordStarted(t.ID, owner) {
			return
		}
		if isTerminalStatus(e.m.TaskStatus(t.ID)) {
			return // already finished (goals met / failed) — nothing to time out
		}
		snap := t.lifecycleSnapshot()
		if snap.TimeoutSeconds <= 0 {
			return // the time limit was removed; nothing left to settle
		}
		// User pause only (lifecycle flag): Engine.IsPaused also covers the
		// queue-admission and delete barriers, which do not freeze the budget.
		if snap.Paused {
			if sleepCtx(ctx, deadlinePollInterval) {
				return
			}
			continue
		}
		dl := e.taskDeadline(t)
		if dl <= 0 {
			if sleepCtx(ctx, deadlinePollInterval) { // not yet stamped (task hasn't really run)
				return
			}
			continue
		}
		if remaining := time.Until(time.Unix(dl, 0)); remaining > 0 {
			nap := min(remaining, deadlineMaxSleep)
			if sleepCtx(ctx, nap) {
				return
			}
			continue
		}
		owner, start, retry := e.tryBeginDeadlineSettle(t)
		if retry {
			continue
		}
		if !start {
			return
		}
		e.settleTaskMarked(ctx, t, false, owner)
		return
	}
}

// tryBeginDeadlineSettle atomically revalidates the task's deadline state and
// marks settling under the per-task timeout lock so a concurrent timeout
// removal or extension cannot race past the settle entry decision. The lock is
// released before waiting for in-flight operations to drain.
func (e *Engine) tryBeginDeadlineSettle(t *Task) (owner any, start bool, retry bool) {
	mu := e.taskTimeoutMu(t.ID)
	mu.Lock()
	defer mu.Unlock()

	if e.m != nil && isTerminalStatus(e.m.TaskStatus(t.ID)) {
		return nil, false, false
	}
	snap := t.lifecycleSnapshot()
	if snap.TimeoutSeconds <= 0 {
		e.deadline.Delete(t.ID)
		return nil, false, false
	}
	if snap.Paused {
		return nil, false, true
	}
	dl := e.taskDeadlineLocked(t)
	if snap.DeadlineAt > 0 && snap.DeadlineAt > dl {
		// A resume credited the pause or an extension moved deadline_at forward.
		dl = snap.DeadlineAt
		e.deadline.Store(t.ID, dl)
	}
	if dl <= 0 || time.Until(time.Unix(dl, 0)) > 0 {
		return nil, false, true
	}
	owner, marked := e.markSettling(t.ID)
	if !marked {
		return nil, false, false
	}
	return owner, true, false
}

// settleTask runs the ordered settle sequence once (§4 steps ①–⑥). budget = the
// task run budget is exhausted (budget.go) instead of the deadline: same sequence,
// the final round carries the budget wrap-up words.
func (e *Engine) settleTask(ctx context.Context, t *Task, budget bool) {
	mu := e.taskTimeoutMu(t.ID)
	mu.Lock()
	owner, marked := e.markSettling(t.ID)
	mu.Unlock()
	if !marked {
		return
	}
	e.settleTaskMarked(ctx, t, budget, owner)
}

func (e *Engine) settleTaskMarked(ctx context.Context, t *Task, budget bool, owner any) {
	defer func() {
		// Clear the barrier on every return path once the task is terminal, even
		// if the terminal write reported an error after another writer committed
		// the terminal state.
		if e.m != nil && isTerminalStatus(e.m.TaskStatus(t.ID)) {
			e.clearSettling(t.ID, owner)
		}
	}()
	if budget {
		log.Printf("[budget] task %s run budget exhausted, entering the settle sequence", t.ID)
	} else {
		log.Printf("[deadline] task %s reached the timeout limit, entering the settle sequence", t.ID)
	}

	// A deadline can win the race to settle an already over-budget task.
	ledger, budgetErr := e.budgetFor(t.ID)
	hardBudget := ledger != nil && ledger.State().HardExhausted
	if budgetErr != nil || hardBudget {
		// Stop in-flight calls immediately when spend cannot be verified or the
		// ledger already exceeds the ceiling including its wrap-up reserve.
		e.cancelExec(t.ID, agent.AbortSettleDrainTimeout)
	}

	// ④ wait for running workers/planners to drain (running runs enter wrap-up on their own
	// via the clamped MaxDuration); if not drained within the grace period, hard-cancel the
	// task's exec ctx (the settling-aware branches classify it correctly).
	hardStop := time.Now().Add(settleDrainGrace)
	for e.inflightCount(t.ID) > 0 {
		if time.Now().After(hardStop) {
			log.Printf("[deadline] task %s drain timed out (%s), hard-cancelling running runs", t.ID, settleDrainGrace)
			e.cancelExec(t.ID, agent.AbortSettleDrainTimeout)
			_ = sleepCtx(ctx, 3*time.Second) // give the worker branches a moment to persist/classify
			break
		}
		if sleepCtx(ctx, 500*time.Millisecond) {
			return // whole engine shutting down
		}
	}

	// ⑤ one final planner round (task-timeout words, final goal judgment, no new intents).
	// Circuit breaker: once lifetime spend has already exceeded the task budget plus
	// its wrap-up reserve, skip the final planner round so an over-budget task never
	// burns extra LLM calls while settling.
	var met bool
	if budgetErr != nil {
		log.Printf("[budget] task %s: skipping final planner round because spend is unknown", t.ID)
	} else if hardBudget || (ledger != nil && ledger.State().HardExhausted) {
		hardBudget = true
		log.Printf("[budget] task %s lifetime spend exceeded hard ceiling, skipping final planner round", t.ID)
	} else {
		met = e.runFinalPlannerRound(ctx, t, budget, ledger)
	}
	if !e.beginTaskOperation(t.ID) {
		return
	}
	defer e.decInflight(t.ID)

	// ⑥ set the terminal state: met → done (completed) only if the goals
	// are still settled at write time, otherwise timeout. The stop and
	// its end reason land either way, but a goal reopened after the
	// final planner judged completion (its last proof withdrawn) must
	// not be recorded as a successful completion. If the normal path
	// already settled done first, the first terminal writer wins. A
	// budget-exhausted run reuses the timeout state (a resource limit
	// ended it; no new task status), is marked by an activity record,
	// and stores tasks.end_reason=budget with the status (read back by
	// the coverage ledger's completeness; cleared when a revive starts
	// a new run).
	endReason := ""
	if budget {
		endReason = db.EndReasonBudget
	}
	if e.m == nil {
		return
	}
	if !e.ownsSettling(t.ID, owner) {
		log.Printf("[deadline] task %s settlement superseded before terminal write", t.ID)
		return
	}
	status, won, err := e.m.SettleTaskTerminal(t.ID, met, endReason)
	if budget && won && t.Store != nil {
		summary := "Task run budget exhausted: forced wrap-up done, task stopped (final state " + status + ")"
		if hardBudget {
			summary = "Task run budget exhausted beyond wrap-up reserve: skipped final planner round, task stopped (final state " + status + ")"
		}
		e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: summary})
	}
	switch {
	case err != nil:
		log.Printf("[deadline] task %s failed to settle the terminal state: %v", t.ID, err)
		// Keep the settling barrier while the task is still non-terminal so
		// ordinary work cannot resume just because the terminal write failed.
	case won:
		log.Printf("[deadline] task %s settle complete, terminal state=%s", t.ID, status)
		e.clearSettling(t.ID, owner)
	default:
		log.Printf("[deadline] task %s was already terminal when settling, keeping the original state", t.ID)
		e.clearSettling(t.ID, owner)
	}
}

func (e *Engine) finalPlannerRoundCtx(ctx context.Context, t *Task, budget bool, ledger *agent.BudgetLedger) context.Context {
	fctx := e.clockCtx(ctx, t, !budget)
	if ledger != nil {
		fctx = e.budgetRoundCtx(fctx, t.ID, ledger, budget)
	}
	return fctx
}

// runFinalPlannerRound drives exactly ONE terminal planner round with the
// task-timeout planner words (final goal judgment; no new intents). Waits for the
// LLM to be ready (bounded by ctx) so a completable task isn't mis-judged timeout.
func (e *Engine) runFinalPlannerRound(ctx context.Context, t *Task, budget bool, ledger *agent.BudgetLedger) (met bool) {
	if e.IsDeleting(t.ID) {
		return false
	}
	planner, _ := e.snapshotFor(t)
	for planner == nil {
		if sleepCtx(ctx, deadlinePollInterval) {
			return false
		}
		if isTerminalStatus(e.m.TaskStatus(t.ID)) {
			return false
		}
		if e.IsDeleting(t.ID) {
			return false
		}
		planner, _ = e.snapshotFor(t)
	}
	// Independent ctx (not wired to execCancel, so a pause/hard cancel cannot interrupt this
	// final round), with Final injecting the task-timeout words.
	fctx := e.finalPlannerRoundCtx(ctx, t, budget, ledger)
	label := "task timeout settle"
	if budget {
		label = "task budget settle"
	}
	if !e.beginTaskOperation(t.ID) {
		return false
	}
	defer e.decInflight(t.ID)
	emit := func(r db.Activity) { e.emitActivity(t, r) }
	e.emitActivity(t, db.Activity{Worker: "planner", Kind: "round",
		Summary: fmt.Sprintf("%s · final judgment (round %d)", label, e.nextPlannerRound(t.ID))})
	tTaskID, _ := strconv.ParseInt(t.ID, 10, 64)
	// The final round judges, it does not explore: a gated call never waits here.
	fctx = e.plannerGateContext(fctx, t, 0)
	e.BeginLLMCall(t.ID)
	triggers := e.filterStaleTransientHints(t.drainTriggers())
	met, reason, err := planner.Plan(fctx, tTaskID, e.m.assets, t.Store, t.Goal, triggers, t.TargetGuard.Hooks(), emit)
	e.EndLLMCall(t.ID)
	if err != nil {
		log.Printf("[deadline] task %s final planning error: %v", t.ID, err)
		if fctx.Err() == nil {
			t.RequeueTransientHints(triggers)
		}
	} else if met {
		log.Printf("[deadline] task %s final judgment: goal met: %q", t.ID, reason)
	}
	return met
}

// refreshTaskDeadline re-seeds the cached deadline from the live handle after an
// admission moved deadline_at (the paused interval credited back on resume).
func (e *Engine) refreshTaskDeadline(t *Task) {
	mu := e.taskTimeoutMu(t.ID)
	mu.Lock()
	defer mu.Unlock()
	snap := t.lifecycleSnapshot()
	if snap.TimeoutSeconds > 0 && snap.DeadlineAt > 0 {
		e.deadline.Store(t.ID, snap.DeadlineAt)
	} else {
		e.deadline.Delete(t.ID)
	}
}

// extendTaskTimeout serializes extending a task's time limit with deadline
// settlement and concurrent timeout mutations so DB, live lifecycle, and engine
// deadline cache stay ordered.
func (e *Engine) extendTaskTimeout(ctx context.Context, t *Task, addSeconds int) (int, int64, error) {
	mu := e.taskTimeoutMu(t.ID)
	mu.Lock()
	if e.isSettling(t.ID) {
		mu.Unlock()
		return 0, 0, errTaskSettling
	}
	newTimeout, dlUnix, err := e.m.ExtendTaskTimeout(t.ID, addSeconds)
	if err != nil {
		mu.Unlock()
		return 0, 0, err
	}
	if dlUnix > 0 {
		e.deadline.Store(t.ID, dlUnix)
	}
	mu.Unlock()
	e.startDeadlineCoordinator(ctx, t)
	return newTimeout, dlUnix, nil
}

// clearTaskTimeout serializes removing a task's time limit with deadline
// settlement and concurrent timeout mutations so DB, live lifecycle, and engine
// deadline cache stay ordered. Returns changed=true only when the task
// transitioned from bounded to unlimited.
func (e *Engine) clearTaskTimeout(t *Task) (bool, error) {
	mu := e.taskTimeoutMu(t.ID)
	mu.Lock()
	defer mu.Unlock()
	if e.isSettling(t.ID) {
		return false, errTaskSettling
	}
	changed, err := e.m.ClearTaskTimeout(t.ID)
	if err != nil {
		return false, err
	}
	e.deadline.Delete(t.ID)
	return changed, nil
}

// ExtendTaskDeadline updates the engine's cached deadline and ensures the
// deadline coordinator is running for this task.
func (e *Engine) ExtendTaskDeadline(ctx context.Context, t *Task, deadlineAt int64) {
	if e == nil || t == nil {
		return
	}
	mu := e.taskTimeoutMu(t.ID)
	mu.Lock()
	if deadlineAt > 0 && t.lifecycleSnapshot().TimeoutSeconds > 0 {
		e.deadline.Store(t.ID, deadlineAt)
	}
	mu.Unlock()
	e.startDeadlineCoordinator(ctx, t)
}

// ClearTaskDeadline drops the engine's cached deadline after the task timeout
// was removed. The coordinator observes TimeoutSeconds=0 and exits on its next
// wake-up instead of settling the task at the stale deadline.
func (e *Engine) ClearTaskDeadline(t *Task) {
	if e == nil || t == nil {
		return
	}
	mu := e.taskTimeoutMu(t.ID)
	mu.Lock()
	e.deadline.Delete(t.ID)
	mu.Unlock()
}
