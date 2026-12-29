package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

type goalSpec struct {
	Text      string
	VulnClass string
}

// launchTask runs the shared post-creation sequence for a task created via ANY
// path (HTTP createTask or orchestration spawn_task), avoiding copy-paste in both places:
//  1. seed the root assets to feed the event-driven loop;
//  2. an optional seed intent so the worker starts without waiting for the first planner round;
//  3. decompose goals asynchronously in the background (emit a "round 0 goal decomposition" round + LLM decomposition steps + each goal, visible in the UI),
//     then engine.Run once done; with skipGoals the goal is seeded as typed here and that step makes no LLM call — the engine starts only after the goal nodes are ready, avoiding a race where the planner runs before the goals exist.
//
// Asynchronous (goroutine) so the caller returns immediately; both paths behave the same: the task exists in seconds and goals decompose in the background.
func (s *Server) launchTask(t *Task, seedText string, seedFirstIntent, skipGoals bool) {
	if !s.engine.beginTaskOperation(t.ID) {
		return
	}
	s.seed(t, seedText)
	s.fingerprintTaskAsync(t, seedText)
	if seedFirstIntent {
		s.seedFirstIntent(t)
	}
	if skipGoals {
		s.skipGoalDecomposition(t)
	}
	s.engine.decInflight(t.ID)
	if _, err := s.admitTask(t, "bootstrap"); err != nil {
		log.Printf("[concurrency] task %s failed to start: %v", t.ID, err)
		s.pauseNotStarted(t, err)
	}
}

func (s *Server) startTaskEngine(t *Task) {
	ctx := s.engine.execContextFor(s.ctx, t.ID)
	if ctx.Err() != nil || s.engine.IsDeleting(t.ID) {
		return
	}
	s.engine.emitActivity(t, db.Activity{Worker: "planner", Kind: "round",
		Summary: "round 0 goal decomposition"})
	emit := func(r db.Activity) { s.engine.emitActivity(t, r) }
	goals, err := s.createGoals(ctx, t, emit)
	for err != nil && s.engine.holdGoals(ctx, t, err) {
		goals, err = s.createGoals(ctx, t, emit)
	}
	if ctx.Err() != nil || s.engine.IsDeleting(t.ID) {
		return
	}
	if err != nil {
		log.Printf("[goals] task %s goal decomposition failed: %v", t.ID, err)
		s.engine.emitActivity(t, db.Activity{
			Worker:  "planner",
			Kind:    "result",
			IsError: true,
			Summary: "Goal decomposition failed: " + err.Error(),
			Detail:  err.Error(),
		})
		if won, ferr := s.m.SetTaskStatusGuarded(t.ID, "failed", ""); ferr != nil {
			log.Printf("[goals] task %s failed to persist failed status: %v", t.ID, ferr)
		} else if won {
			go s.reconcileConcurrency()
		}
		return
	}
	for _, g := range goals {
		summary := g.Text
		if g.VulnClass != "" {
			summary = fmt.Sprintf("[%s] %s", g.VulnClass, g.Text)
		}
		s.engine.emitActivity(t, db.Activity{Worker: "planner", Kind: "text", Summary: summary})
	}
	if ctx.Err() != nil || s.engine.IsDeleting(t.ID) {
		return
	}
	// Decomposition can outlive the original health check. Do the new probe
	// outside concMu so Pause can cancel this generation while it is in flight.
	ready := s.engine.sandboxReadiness(ctx)
	s.concMu.Lock()
	defer s.concMu.Unlock()
	lifecycle := t.lifecycleSnapshot()
	if ctx.Err() != nil || s.engine.IsDeleting(t.ID) || s.engine.IsPaused(t.ID) || lifecycle.stopped() || s.engine.Started(t.ID) {
		return
	}
	if ready.check(t.WorkerMemoryProfile) == nil && s.hasExecutionSlot(t, true) && s.engine.runAdmitted(s.ctx, t) {
		return
	}
	// Goal nodes are already committed. Retrying bootstrap would create them twice.
	s.engine.holdExecution(t.ID, agent.Causef("queued_for_admission", "waiting for admission", "goals are ready and execution will resume when capacity, model and runner are available"))
	s.queueHeldTask(t, lifecycle.Status, "resume")
}

// Caller holds concMu and has already stopped admission. Preserve the FIFO
// position if the previous write committed but its response was lost.
func (s *Server) queueHeldTask(t *Task, status, mode string) {
	t.pendingQueueMode = mode
	if err := s.m.ApplyTaskAdmission(t.ID, status, status, true, mode, true, false, false); err != nil {
		log.Printf("[concurrency] task %s pending %s queue write: %v", t.ID, mode, err)
		return
	}
	t.pendingQueueMode = ""
	s.engine.startDeadlineCoordinator(s.ctx, t)
}

// Caller holds concMu. A rule-only chat can use a free slot without a model.
func (s *Server) hasExecutionSlot(t *Task, requireModel bool) bool {
	enabled, limit := s.m.ConcurrencyLimit()
	heavyLimit := s.m.HeavyConcurrencyLimit()
	heavyLimited := heavyLimit > 0 && t.isHeavy()
	if requireModel && (enabled || heavyLimited) && !s.engine.ReadyFor(t) {
		return false
	}
	running, heavy := s.runningTaskCounts(t.ID, enabled, heavyLimited)
	return (!enabled || running < limit) && (!heavyLimited || heavy < heavyLimit)
}

func (s *Server) occupiesConcurrencySlot(t *Task) bool {
	if t == nil {
		return false
	}
	// A mirrored persisted stop publishes in marker, engine barrier,
	// lifecycle order, and its worker cleanup runs later (it waits on
	// concMu). Read in the reverse order: snapshot the lifecycle, the
	// barrier and readiness first, and load the pending-cleanup marker
	// last. Any stop signal in that snapshot (Paused/Queued/terminal, or
	// the barrier) then guarantees the marker store already happened, so
	// a zero marker means the cleanup was discharged or superseded, or
	// the stop was not a mirrored one. Reading the marker before the
	// barrier instead let a reader snapshot a running lifecycle and a
	// zero marker, observe only the barrier after publication, and free
	// the slot for a successor over the predecessor's still-active
	// workers. The cleanup clears the marker and, for a genuine slot
	// release, triggers a fresh reconcile.
	if s.heavyChatActive(t) || t.localPauseIncomplete {
		return true
	}
	lifecycle := t.lifecycleSnapshot()
	barrier := s.engine.IsPaused(t.ID)
	// Deletion temporarily pauses the Engine but has not committed yet. Preserve
	// the task's slot until PostgreSQL deletion succeeds; otherwise FIFO promotion
	// during the drain window could over-admit if deletion later aborts and the
	// persisted running task is restored.
	deleting := s.engine.IsDeleting(t.ID)
	stopped := lifecycle.Queued || lifecycle.Paused || isTerminalStatus(lifecycle.Status)
	readyOrActive := false
	if !stopped && !deleting && !barrier {
		// The runner can still be executing commands after the provider
		// goes offline. Keep each slot until its own cleanup is confirmed.
		readyOrActive = (s.engine.sandboxMode == sandbox.ModeRequired && s.engine.Started(t.ID)) || s.engine.ReadyFor(t) || s.engine.ActiveLLMCalls(t.ID) > 0
	}
	if s.occupiesSlotCheckpoint != nil {
		s.occupiesSlotCheckpoint(t)
	}
	if t.mirroredStopCleanupOwed() {
		return true
	}
	if stopped {
		// Terminal publication precedes cancellation of sibling workers.
		return isTerminalStatus(lifecycle.Status) && t.isHeavy() && (s.engine.inflightCount(t.ID) > 0 ||
			s.engine.sandboxMode == sandbox.ModeRequired && t.terminalStopPending.Load())
	}
	if deleting {
		return true
	}
	return !barrier && readyOrActive
}

func (t *Task) isHeavy() bool {
	return t != nil && t.WorkerMemoryProfile == db.WorkerMemoryProfileHeavy
}

func (s *Server) heavyChatActive(t *Task) bool {
	return t.isHeavy() && s.isTaskChatBusy(t.ID)
}

// dischargePendingMirroredCleanup runs Engine cleanup for a mirrored-stop
// obligation that is still pending after an admission commit, then
// supersedes its token. Admission snapshots can predate the mirror's
// marker (published before the stopped lifecycle), and the mirror itself
// cannot publish after the admission commit without its generation check
// discarding the stale read, so this post-commit check is the last point
// where predecessor cleanup can run before the successor starts. The
// caller holds concMu, the same lock the delayed cleanup callback waits
// on. A cleanup failure is recorded like an explicit Pause records it and
// the successor is not started; the operator retries Pause, then Resume.
func (s *Server) dischargePendingMirroredCleanup(t *Task) error {
	if !t.mirroredStopCleanupOwed() {
		return nil
	}
	if err := s.engine.pause(t.ID, agent.AbortPersistedStop); err != nil {
		t.localPauseIncomplete = true
		return fmt.Errorf("process cleanup incomplete; retry pause before resuming: %w", err)
	}
	t.supersedeMirroredStopCleanup()
	return nil
}

// Count both limits from the same lifecycle observation for each task.
func (s *Server) runningTaskCounts(excludeID string, globalLimit, heavyLimit bool) (running, heavy int) {
	if !globalLimit && !heavyLimit {
		return 0, 0
	}
	for _, task := range s.m.List() {
		isHeavy := task.isHeavy()
		if task.ID == excludeID || (!globalLimit && !isHeavy) || !s.occupiesConcurrencySlot(task) {
			continue
		}
		running++
		if isHeavy {
			heavy++
		}
	}
	return running, heavy
}

// admitTask is the single admission path for new, resumed, rerun and follow-up
// work. It atomically either starts the task or appends it to the persistent FIFO
// queue. mode is bootstrap for a freshly-created task and resume otherwise.
func (s *Server) admitTask(t *Task, mode string) (queued bool, err error) {
	return s.admitTaskWhen(t, mode, false, false, false)
}

// admitDoneTaskWithOpenGoal is the operator Resume path for a done task
// whose goal reopened after completion. The open-goal precondition is
// rechecked inside the admission UPDATE, so a goal that becomes met
// again before admission commits refuses the revive instead of
// producing a done to running to done flap.
func (s *Server) admitDoneTaskWithOpenGoal(t *Task) (queued bool, err error) {
	return s.admitTaskWhen(t, "resume", false, false, true)
}

// admitPausedTask is the task-control resume path. The paused precondition is
// checked under the same scheduler lock as admission so a concurrent pause,
// dequeue or FIFO promotion cannot leave database and Engine state divergent.
func (s *Server) admitPausedTask(t *Task) (queued bool, err error) {
	return s.admitTaskWhen(t, "resume", true, false, false)
}

func (s *Server) admitTaskWhen(t *Task, mode string, requirePaused, blockTimeoutRevive, requireOpenGoal bool) (queued bool, err error) {
	if t == nil {
		return false, fmt.Errorf("task not found")
	}
	if mode != "bootstrap" {
		mode = "resume"
	}
	// Bind the initial probe to this execution. A pause, even followed
	// by a quick resume, invalidates the old bootstrap decision.
	stopGen := t.stopGen.Load()
	probeCtx := s.ctx
	if mode == "bootstrap" {
		probeCtx = s.engine.execContextFor(s.ctx, t.ID)
	}
	readiness := s.engine.sandboxReadiness(probeCtx)
	unlock, err := s.lockTaskControl(t, mode)
	if err != nil {
		return false, err
	}
	defer unlock()
	return s.admitTaskLocked(t, mode, admission{ctx: probeCtx, stopGen: stopGen, readiness: readiness}, requirePaused, blockTimeoutRevive, requireOpenGoal)
}

// admission is what admitTaskWhen looks at before it takes the scheduler lock.
type admission struct {
	ctx       context.Context
	stopGen   uint64
	readiness sandboxReadiness
}

// admitTaskLocked is admitTaskWhen for a caller that has what lockTaskControl gives.
func (s *Server) admitTaskLocked(t *Task, mode string, before admission, requirePaused, blockTimeoutRevive, requireOpenGoal bool) (queued bool, err error) {
	if t.localPauseIncomplete {
		return false, errLocalPauseIncomplete
	}
	if problem := s.guardProblem(); problem != "" {
		return false, errors.New("cannot start task: " + problem)
	}
	lifecycle := t.lifecycleSnapshot()
	if mode == "bootstrap" && (before.ctx.Err() != nil || lifecycle.Paused || lifecycle.Queued || isTerminalStatus(lifecycle.Status) || s.engine.Started(t.ID)) {
		return lifecycle.Queued, nil
	}
	if before.stopGen != t.stopGen.Load() {
		return false, fmt.Errorf("task %s stopped during admission; refresh and retry", t.ID)
	}
	if requireOpenGoal && lifecycle.Status != "done" {
		// The done check in doneWithOpenGoal ran before concMu. A delayed
		// Resume must not revive a task that has since reached timeout or
		// failed: those terminal states still refuse operator resume.
		return false, fmt.Errorf("hunt %s is no longer done; refresh and retry", t.ID)
	}
	if requirePaused {
		if isTerminalStatus(lifecycle.Status) {
			return false, fmt.Errorf("a terminal task cannot be resumed")
		}
		// Older sandbox failures (or a failed pause write) can leave only the
		// Engine paused. Allow explicit recovery, but never treat the FIFO
		// admission barrier as an operator-resumable pause. A mirrored
		// status='paused' counts as paused here even when the Paused flag
		// was never mirrored alongside it.
		if !lifecycle.Paused && lifecycle.Status != "paused" && (!s.engine.IsPaused(t.ID) || lifecycle.Queued) {
			return false, fmt.Errorf("only a paused task can be resumed")
		}
		mode = s.resumeAdmissionMode(t)
	}
	if lifecycle.Status == "paused" && !requirePaused {
		// A persisted status='paused' mirrored into the lifecycle is an
		// operator stop representation, not a state automatic revival may
		// clear. Before the mirror existed, the admission UPDATE compared
		// against the live task's old status and never matched the paused
		// row; normalizing paused to running for general admission would
		// let the orchestration goal tool, goal edits or chat goal adds
		// turn the stop into running (or queued) without an operator
		// Resume. Those callers write their goal update before attempting
		// revival, so refusing admission here preserves explicit Resume
		// without disabling ordinary goal updates.
		return false, fmt.Errorf("hunt %s is paused; resume it explicitly to lift the pause", t.ID)
	}
	wasTerminal := isTerminalStatus(lifecycle.Status)
	if s.engine.isSettling(t.ID) {
		return false, fmt.Errorf("task %s is settling and cannot be admitted", t.ID)
	}
	if blockTimeoutRevive && lifecycle.Status == "timeout" {
		return false, fmt.Errorf("task %s is timed out and cannot be revived automatically", t.ID)
	}
	if wasTerminal {
		if err := s.engine.checkPlanBudget(t.ID); err != nil {
			return false, err
		}
	}
	wasPaused := lifecycle.Paused || s.engine.IsPaused(t.ID)
	wasQueued := lifecycle.Queued
	// A mirrored stop whose cleanup is still pending (its callback waits
	// on concMu, which this admission holds) must be discharged by this
	// admission's own Engine cleanup before the successor starts, and the
	// ownership token superseded so the delayed callback cannot kill the
	// successor. The marker is published before the engine barrier and
	// the stopped lifecycle, so it can be pending even when the snapshot
	// above still reads running. Load it after the barrier reads, the
	// same reverse order occupiesConcurrencySlot uses.
	engineWasPaused := s.engine.IsPaused(t.ID)
	pendingCleanup := t.mirroredStopCleanupOwed()
	enabled, limit := s.m.ConcurrencyLimit()
	heavyLimit := s.m.HeavyConcurrencyLimit()
	heavyLimited := heavyLimit > 0 && t.isHeavy()
	ready := s.engine.ReadyFor(t)

	// Work added to a task that is already admitted only needs a wake-up. This
	// matters when the configured limit was lowered below the current running
	// count: an existing task must not suddenly mark itself queued while its
	// planner/workers are still live. Still compare-and-commit the persisted
	// status: a concurrent terminal transition must win instead of being silently
	// reported as a successful follow-up admission.
	if !wasTerminal && !wasPaused && !wasQueued && !pendingCleanup && s.engine.Started(t.ID) && (!(enabled || heavyLimited) || ready) {
		// expectedPaused is false: this wake-up must not clear a pause
		// recorded only in the database since the task started.
		if err := s.m.ApplyTaskAdmission(t.ID, lifecycle.Status, lifecycle.Status, false, "resume", false, false, false); err != nil {
			return false, err
		}
		if err := s.dischargePendingMirroredCleanup(t); err != nil {
			return false, err
		}
		s.clearPausedSandboxSeen(t.ID)
		t.Notify()
		return false, nil
	}

	// Preserve the original first-run mode across repeated admissions. Legacy
	// queued rows have an empty queue_mode, so infer bootstrap from their graph.
	if wasQueued {
		switch lifecycle.QueueMode {
		case "bootstrap":
			mode = "bootstrap"
		case "":
			mode = s.resumeAdmissionMode(t)
		}
	}

	unavailable := before.readiness.check(t.WorkerMemoryProfile) != nil
	running, heavy := s.runningTaskCounts(t.ID, enabled, heavyLimit > 0)
	heavyFull := heavyLimit > 0 && heavy >= heavyLimit
	heavyAtCapacity := heavyLimited && heavyFull
	atCapacity := enabled && running >= limit
	heavyBlocked := heavyFull || before.readiness.check(db.WorkerMemoryProfileHeavy) != nil
	readyBacklog := (enabled || heavyLimited) && s.hasReadyQueuedTaskFor(t.ID, heavyBlocked, !enabled)
	shouldQueue := unavailable || atCapacity || heavyAtCapacity || (enabled || heavyLimited) && (!ready || readyBacklog)

	// Install the execution barrier before reviving a terminal/paused task. Without
	// this ordering, its already-running worker loops can claim the newly-opened
	// intent in the gap between status=running and queued=true.
	if shouldQueue || wasTerminal || wasPaused || wasQueued || pendingCleanup {
		cause := agent.Causef("queued_for_admission", "task waiting for admission to run",
			"the task is waiting on the concurrency queue or for its admission status to commit; this execution has stopped, and intents are claimed again only once it holds a run slot")
		// A held queue entry has already stopped its worker. Started also
		// includes parked engines, so a follow-up must not require a second
		// Kill during a runner outage.
		held := wasQueued && engineWasPaused && !lifecycle.Paused && lifecycle.Status != "paused"
		fresh := !wasPaused && !s.engine.Started(t.ID)
		if (fresh || held) && !wasTerminal && !pendingCleanup && !s.isTaskChatBusy(t.ID) && s.engine.sandboxMode == sandbox.ModeRequired {
			s.engine.holdExecution(t.ID, cause)
		} else if err := s.engine.pause(t.ID, cause); err != nil {
			// Cleanup could not confirm the predecessor run's
			// processes stopped. Record it like an explicit Pause does
			// and refuse admission: persisting running and lifting the
			// barrier would let a successor overlap those processes.
			// The operator retries Pause to finish cleanup, then Resume.
			t.localPauseIncomplete = true
			return false, fmt.Errorf("process cleanup incomplete; retry pause before resuming: %w", err)
		}
		// This admission ran the predecessor cleanup itself, so any
		// pending mirrored-stop obligation is discharged: supersede its
		// token before the successor can start.
		t.supersedeMirroredStopCleanup()
	}

	status := lifecycle.Status
	if wasTerminal || status == "paused" || status == "created" && !shouldQueue {
		// AutoAR counts a hunt that has started as running; ARTEX leaves it at created.
		// A persisted status='paused' mirrored into the lifecycle resumes
		// to running, like a terminal revival. Only explicit operator
		// Resume reaches this with a paused status (general admission
		// refuses it above). Admission compares against the stored
		// "paused" and writes "running" on success.
		status = "running"
	}
	// Only a caller that knew the task was paused may clear a persisted
	// pause: the lifecycle flag, or operator Resume (requirePaused), whose
	// whole point is lifting the pause, including an engine-only barrier.
	// Automatic admissions must lose to a newer DB-only pause instead of
	// writing paused=false over it.
	expectedPaused := lifecycle.Paused || requirePaused
	if err := s.m.ApplyTaskAdmission(t.ID, lifecycle.Status, status, shouldQueue, mode, wasQueued, requireOpenGoal, expectedPaused); err != nil {
		if mode == "bootstrap" && !requirePaused && !wasQueued && !wasPaused {
			// The task is already visible and launchTask has no caller to retry it.
			s.engine.holdExecution(t.ID, agent.Causef("queued_for_admission", "waiting for admission", "the initial admission write will be retried"))
			t.pendingQueueMode = "bootstrap"
		} else if !engineWasPaused && !wasPaused && !wasQueued {
			s.engine.Resume(t)
		}
		return false, err
	}
	if err := s.dischargePendingMirroredCleanup(t); err != nil {
		return false, err
	}
	t.pendingQueueMode = ""
	s.clearPausedSandboxSeen(t.ID)
	if wasPaused {
		// Leaving a pause credits the paused interval onto deadline_at; the
		// engine's cached deadline must follow or it still fires at the old one.
		s.engine.refreshTaskDeadline(t)
	}
	if requirePaused || requireOpenGoal {
		// Publish ban-resume protection while concMu is still held and before
		// startAdmittedTask makes the task runnable, so a queued BanPauseDue
		// cannot acquire concMu and re-pause the task before ResumePlanning runs.
		s.engine.markBanResume(t)
	}
	if lifecycle.Status == "timeout" && status == "running" {
		// ApplyTaskAdmission reset this timed-out run's persisted clock. Clear the
		// matching Engine gates before either parking it in FIFO or starting work;
		// otherwise the old settling flag would make every worker skip forever.
		s.engine.resetTimeoutRevival(t.ID)
	}
	if wasTerminal && status == "running" {
		// done/failed -> running: the previous run's settle state must not gate the new one.
		s.engine.resetSettledRun(t.ID)
	}
	if shouldQueue {
		// A queued task never reaches startAdmittedTask, and the queue
		// barrier does not freeze the budget: re-arm deadline coordination
		// here so a deadline that expires before dequeue still settles.
		// This matters most for terminal revivals, whose reset above
		// invalidated the predecessor coordinator. Idempotent when a
		// coordinator is already running.
		s.engine.startDeadlineCoordinator(s.ctx, t)
		if !wasQueued {
			summary := fmt.Sprintf("Queued: concurrency limit %d reached; starts automatically once a slot frees up", limit)
			switch {
			case before.readiness.err != nil:
				summary = "Queued: sandbox runner unavailable. Execution will start when the runner recovers."
			case unavailable:
				summary = "Queued: heavy worker memory profile is unavailable on the sandbox runner; starts automatically once the profile is available"
			case heavyAtCapacity:
				summary = fmt.Sprintf("Queued: heavy task concurrency limit %d reached; starts automatically once a heavy slot frees up", heavyLimit)
			case !ready:
				summary = "Queued: no runnable LLM configuration right now; starts automatically once one is available"
			case readyBacklog:
				summary = "Queued: earlier tasks are already waiting; starts automatically in FIFO order"
			}
			s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: summary})
		}
		return true, nil
	}
	if !s.startAdmittedTask(t, mode) {
		return false, fmt.Errorf("task %s could not start during deletion or shutdown", t.ID)
	}
	return false, nil
}

func (s *Server) hasReadyQueuedTaskFor(excludeID string, queuedHeavyBlocked, heavyOnly bool) bool {
	for _, task := range s.m.List() {
		lifecycle := task.lifecycleSnapshot()
		if heavyOnly && !task.isHeavy() {
			continue
		}
		if queuedHeavyBlocked && task.isHeavy() {
			// Standard tasks may bypass a heavy task only while the heavy
			// slot or runner capability is unavailable. Eligible predecessors keep FIFO.
			continue
		}
		// A task with mirrored-stop cleanup still pending is ineligible
		// for FIFO promotion, so it does not hold a ready backlog place
		// either. The marker load is last, after the lifecycle and
		// readiness reads, matching the mirror's publication order.
		if task.ID != excludeID && lifecycle.Queued && !lifecycle.Paused && !task.localPauseIncomplete && !isTerminalStatus(lifecycle.Status) && s.engine.ReadyFor(task) && !task.mirroredStopCleanupOwed() {
			return true
		}
	}
	return false
}

func (s *Server) startAdmittedTask(t *Task, mode string) bool {
	s.pendingResume.Delete(t.ID)
	if mode == "bootstrap" {
		if !s.engine.beginTaskOperation(t.ID) {
			return false
		}
		// A first-run task may have kept the Engine pause barrier while waiting
		// in the concurrency queue. Clear it only after operation admission, or
		// startTaskEngine's first execContextFor call would return a cancelled
		// context and silently strand the dequeued task.
		if s.engine.IsPaused(t.ID) {
			s.engine.Resume(t)
		}
		go func() {
			defer s.engine.decInflight(t.ID)
			s.startTaskEngine(t)
		}()
		return true
	}
	if !s.engine.runAdmitted(s.ctx, t) {
		return false
	}
	s.engine.Resume(t)
	// Run returns early for an already-started task. Explicitly ensure a timeout
	// coordinator exists after resume; resetTimeoutRevival cleared the completed
	// coordinator's marker and the next real call will stamp a fresh deadline.
	s.engine.startDeadlineCoordinator(s.ctx, t)
	return true
}

// A failed automatic stop retains its slot and its execution barrier.
// Only persist the queue entry once the runner confirms the stop, so
// another panel restart cannot mistake a live worker for a safe waiter.
// Caller holds concMu.
func (s *Server) parkSandboxTask(ctx context.Context, t *Task, mode string, cause error) error {
	state := t.lifecycleSnapshot()
	t.localPauseIncomplete, t.sandboxParkPending = true, true
	s.engine.holdExecution(t.ID, cause)
	if err := s.engine.killSandboxTaskContext(ctx, t.ID); err != nil {
		return err
	}
	t.localPauseIncomplete, t.sandboxParkPending = false, false
	if !state.stopped() {
		// Cleanup is confirmed. Retry only the database write, including
		// reconciliation with a persisted pause that won the update.
		s.queueHeldTask(t, state.Status, mode)
	}
	return nil
}

func taskIDLess(a, b string) bool {
	left, errA := strconv.ParseInt(a, 10, 64)
	right, errB := strconv.ParseInt(b, 10, 64)
	if errA == nil && errB == nil && left != right {
		return left < right
	}
	return a < b
}

func (s *Server) reconcileConcurrency() {
	if s.engine == nil {
		return
	}
	// A queue that appeared during this snapshot can wait for the next
	// pass. Never wait for runner health with the scheduler locked.
	var readiness *sandboxReadiness
	for _, task := range s.m.List() {
		if task.lifecycleSnapshot().Queued {
			r := s.engine.sandboxReadiness(s.ctx)
			readiness = &r
			break
		}
	}
	var mirrorStops []*Task
	func() {
		s.concMu.Lock()
		defer s.concMu.Unlock()
		mirrorStops = s.reconcileConcurrencyLocked(readiness)
	}()
	// Persisted-stop reconciliation for rejected dequeues runs after the
	// scheduler lock is released: its bounded database read and worker
	// cleanup must not delay unrelated operator Pause or admission behind
	// concMu. The cleanup re-acquires concMu on its own, and the pending
	// cleanup marker keeps the task's slot occupied until it finishes.
	for _, task := range mirrorStops {
		s.mirrorPersistedStop(task)
	}
}

// reconcileConcurrencyLocked is reconcileConcurrency with concMu held. It
// returns the tasks whose persisted stop must be mirrored once the lock
// is released.
func (s *Server) reconcileConcurrencyLocked(readiness *sandboxReadiness) []*Task {
	if s.captureMissing() {
		s.pauseUnrecorded()
		return nil
	}
	if s.restoringTasks.Load() {
		return nil
	}
	var mirrorStops []*Task
	enabled, limit := s.m.ConcurrencyLimit()
	heavyLimit := s.m.HeavyConcurrencyLimit()

	// A task whose provider chain becomes unavailable cannot do useful work and
	// must not reserve a limited running slot forever. Park it persistently so a
	// later profile edit/recovery can re-enter through the same FIFO path.
	remote := s.engine.sandboxMode == sandbox.ModeRequired
	tasks := s.m.List()
	if enabled || heavyLimit > 0 || remote {
		for offset := range tasks {
			// Rotate past failed remote stops so one unavailable worker
			// cannot starve other cleanup attempts.
			i := (s.sandboxStopCursor + offset) % len(tasks)
			task := tasks[i]
			lifecycle := task.lifecycleSnapshot()
			terminal := isTerminalStatus(lifecycle.Status) && task.terminalStopPending.Load()
			if remote && (task.localPauseIncomplete || terminal) {
				if s.heavyChatActive(task) || s.engine.IsDeleting(task.ID) || task.mirroredStopCleanupOwed() ||
					terminal && s.engine.inflightCount(task.ID) > 0 {
					continue
				}
				if terminal || lifecycle.Paused || lifecycle.Status == "paused" {
					if s.engine.killSandboxTask(task.ID) == nil {
						task.localPauseIncomplete, task.sandboxParkPending = false, false
						if terminal {
							task.terminalStopPending.Store(false)
						}
					}
				} else if task.sandboxParkPending {
					if err := s.parkSandboxTask(context.Background(), task, s.resumeAdmissionMode(task), agent.AbortPausedOnReload); err != nil {
						log.Printf("[concurrency] task %s pending stop: %v", task.ID, err)
					}
				} else {
					continue // operator pause failed to persist
				}
				s.sandboxStopCursor = i + 1
				break
			}
			if !enabled && (heavyLimit == 0 || !task.isHeavy()) {
				continue
			}
			if s.heavyChatActive(task) || lifecycle.stopped() || s.engine.IsPaused(task.ID) || s.engine.IsDeleting(task.ID) ||
				s.engine.ReadyFor(task) || s.engine.ActiveLLMCalls(task.ID) > 0 {
				continue
			}
			// A mirrored stop published after the snapshot above is not
			// this parking path's to queue or, on an enqueue error, to
			// resume: its cleanup owns the barrier. The marker load is
			// last, after the lifecycle and barrier reads, matching the
			// mirror's publication order.
			if task.mirroredStopCleanupOwed() {
				continue
			}
			// Limit remote parking to one bounded Kill per scheduler pass.
			// Remaining tasks retain their slots until their turn.
			mode := s.resumeAdmissionMode(task)
			cause := agent.Causef("llm_unavailable_queued", "LLM unavailable, task moved to the wait queue",
				"the task cannot resolve a runnable Planner/Worker LLM and will continue in queue order when its configuration recovers")
			if remote {
				s.sandboxStopCursor = i + 1
				if err := s.parkSandboxTask(context.Background(), task, mode, cause); err != nil {
					log.Printf("[concurrency] task %s pending stop: %v", task.ID, err)
					break
				}
				if task.pendingQueueMode != "" {
					break // the queue write has not committed yet
				}
			} else if err := s.engine.pause(task.ID, cause); err != nil {
				task.localPauseIncomplete = true
				continue
			} else if err := s.m.EnqueueTask(task.ID, mode); err != nil {
				s.engine.Resume(task)
				log.Printf("[concurrency] task %s failed to enqueue due to LLM unavailability: %v", task.ID, err)
				continue
			}
			s.engine.emitActivity(task, db.Activity{Worker: "system", Kind: "text",
				Summary: "Queued: no runnable LLM configuration right now; starts automatically once one is available"})
			if remote {
				break
			}
		}
	}

	type queuedTask struct {
		task      *Task
		lifecycle taskLifecycleState
	}
	var queued []queuedTask
	for _, task := range tasks {
		lifecycle := task.lifecycleSnapshot()
		if mode := task.pendingQueueMode; mode != "" {
			switch {
			case s.engine.IsDeleting(task.ID):
				continue // deletion can still roll back
			case lifecycle.stopped() || task.localPauseIncomplete || !s.engine.IsPaused(task.ID) || task.mirroredStopCleanupOwed():
				task.pendingQueueMode = ""
			default:
				s.queueHeldTask(task, lifecycle.Status, mode)
				if task.pendingQueueMode != "" {
					mirrorStops = append(mirrorStops, task)
				}
				continue // probe runner health on the next pass
			}
		}
		if lifecycle.Queued && !task.localPauseIncomplete && !isTerminalStatus(lifecycle.Status) {
			queued = append(queued, queuedTask{task: task, lifecycle: lifecycle})
		}
	}
	if len(queued) == 0 {
		return mirrorStops
	}
	sort.SliceStable(queued, func(i, j int) bool {
		left, right := queued[i].lifecycle.QueuedAt, queued[j].lifecycle.QueuedAt
		if left == 0 {
			left = queued[i].task.CreatedAt * int64(1e9)
		}
		if right == 0 {
			right = queued[j].task.CreatedAt * int64(1e9)
		}
		if left != right {
			return left < right
		}
		// Old rows may not have queued_at and task creation timestamps are only
		// kept to second precision in memory. Task ids are monotonic, providing a
		// deterministic oldest-first fallback for those ties.
		return taskIDLess(queued[i].task.ID, queued[j].task.ID)
	})
	running, runningHeavy := s.runningTaskCounts("", enabled, heavyLimit > 0)
	slots := len(queued)
	if enabled {
		slots = limit - running
	}
	heavySlots := heavyLimit - runningHeavy

	for _, entry := range queued {
		if slots <= 0 {
			break
		}
		task := entry.task
		lifecycle := task.lifecycleSnapshot()
		// Keep FIFO order, but do not consume a concurrency slot for a task
		// whose explicit chain/global provider is unavailable. It will be retried
		// after the user configures or resets its LLM chain.
		if lifecycle.Status == "paused" && !lifecycle.Paused {
			// Mirror the Paused flag alongside the status so operator
			// Resume recognizes the stop; a queued task never reaches the
			// planner gate that would mirror it. Deferred until concMu
			// is released (see reconcileConcurrency).
			mirrorStops = append(mirrorStops, task)
			continue
		}
		heavy := task.isHeavy()
		if lifecycle.Paused || lifecycle.Status == "paused" || (enabled || heavy && heavyLimit > 0) && !s.engine.ReadyFor(task) {
			continue
		}
		if heavy && heavyLimit > 0 && heavySlots <= 0 {
			continue
		}
		if readiness == nil || readiness.check(task.WorkerMemoryProfile) != nil {
			continue
		}
		// The held task itself is ineligible for promotion while its
		// mirrored-stop cleanup is pending. The marker only reduces free
		// slots; with another slot available, or limiting disabled, FIFO
		// would dequeue it and lift the barrier without Engine cleanup,
		// and the delayed cleanup would then discard its obligation over
		// still-live predecessor work. Lifecycle and readiness snapshot
		// first, marker last, the reverse of the mirror's publication
		// order. The cleanup callback (or the scheduler tick after it)
		// promotes the task once the obligation discharges.
		if task.mirroredStopCleanupOwed() {
			continue
		}
		mode := lifecycle.QueueMode
		if mode != "bootstrap" && mode != "resume" {
			mode = s.resumeAdmissionMode(task)
		}
		if mode != "bootstrap" {
			mode = "resume"
		}
		if !s.engine.beginTaskOperation(task.ID) {
			continue
		}
		status := lifecycle.Status
		if status == "created" {
			status = "running" // as in admitTaskLocked
		}
		// expectedPaused is the lifecycle flag (false here, paused tasks are
		// skipped above): a DB-only pause recorded after the queue hold must
		// win over automatic dequeue, not be cleared by it.
		if err := s.m.ApplyTaskAdmission(task.ID, lifecycle.Status, status, false, mode, false, false, lifecycle.Paused); err != nil {
			s.engine.decInflight(task.ID)
			// Mirror the persisted pause the admission guard just
			// preserved. The task stays queued, and without the mirror it
			// would be stranded: the planner gate returns on the local
			// queue flag without reading the row, Resume refuses a task
			// memory says is not paused, and Pause cannot adopt a row
			// already paused in the database. With the mirror, an
			// explicit Resume recognizes and clears the stop. Deferred
			// until concMu is released (see reconcileConcurrency).
			mirrorStops = append(mirrorStops, task)
			continue
		}
		// A mirror that published between the eligibility check and this
		// commit left a pending cleanup obligation: discharge it before
		// the successor starts, the same post-commit guard admission
		// runs. On failure the task stays dequeued but unstarted, with
		// the incomplete cleanup recorded for an operator Pause retry.
		if err := s.dischargePendingMirroredCleanup(task); err != nil {
			log.Printf("[concurrency] task %s dequeue cleanup incomplete: %v", task.ID, err)
		} else if !s.startAdmittedTask(task, mode) {
			s.engine.decInflight(task.ID)
			continue
		}
		s.engine.decInflight(task.ID)
		slots--
		if heavy {
			heavySlots--
		}
	}
	return mirrorStops
}

// reviveTask brings a stopped task back to running: pull a terminal state (done/failed/timeout) back to running,
// lift the pause, and (re)start the engine loop + wake it. A task already running and not paused: only one Notify
// inside Run, nearly side-effect free. Used by "main agent set_goals adds a goal" and "rerun a blocked intent".
//
// Why revival must be explicit: the terminal-state gate of the planner/worker loops (engine.go)
// swallows ordinary notifies — graph edits + Notify cannot wake a task judged complete; after a restart its goroutine may be gone, hence Run.
func (s *Server) reviveTask(t *Task) {
	if t == nil {
		return
	}
	if _, err := s.admitTask(t, "resume"); err != nil {
		log.Printf("[revive] task %s failed to revive: %v", t.ID, err)
	}
}

// reviveTaskFromAgent is the automatic revival callback for agent tools
// (set_goals / add_intent via orchestration or mainagent). Unlike explicit UI
// actions, it refuses to pull a timed-out task back to running, and shares the
// in-flight settlement and run-budget exhaustion guards inside admitTaskWhen.
func (s *Server) reviveTaskFromAgent(t *Task) {
	if t == nil {
		return
	}
	if _, err := s.admitTaskWhen(t, "resume", false, true, false); err != nil {
		log.Printf("[revive] task %s skipped automatic agent revival: %v", t.ID, err)
	}
}

// goalDecompositionSkipped marks the goal node of a task that was created with
// skip_goal_decomposition. It lives in the graph, so it holds while the task waits in
// the queue and after a restart.
const goalDecompositionSkipped = "skipped"

// seedRawGoal makes the goal of the task, as typed, its single goal node. extra adds
// payload fields.
func seedRawGoal(t *Task, extra map[string]any) ([]goalSpec, error) {
	g := strings.TrimSpace(t.Goal)
	payload := map[string]any{"text": g}
	maps.Copy(payload, extra)
	origin, _ := t.Store.OriginFactID()
	id, err := t.Store.AddNode(db.KindGoal, payload, 0, "open", "system", nil)
	if err != nil {
		return nil, fmt.Errorf("seed raw goal: %w", err)
	}
	if origin > 0 && id > 0 {
		_ = t.Store.Link(origin, db.RelSpawns, id) // goal descends from the task root (origin fact)
	}
	return []goalSpec{{Text: g}}, nil
}

// skipGoalDecomposition seeds the goal of a new task directly, so its start does not
// wait for the model call that decomposes it. On an error the task decomposes its
// goal as usual.
func (s *Server) skipGoalDecomposition(t *Task) {
	if strings.TrimSpace(t.Goal) == "" {
		return
	}
	if _, err := seedRawGoal(t, map[string]any{"decomposition": goalDecompositionSkipped}); err != nil {
		log.Printf("[goals] task %s: %v; decomposing the goal instead", t.ID, err)
	}
}

// skippedGoals returns the goal that skipGoalDecomposition seeded, if it did.
func skippedGoals(t *Task) ([]goalSpec, error) {
	nodes, err := t.Store.ListByKind(db.KindGoal, 20)
	if err != nil {
		return nil, fmt.Errorf("read goals: %w", err)
	}
	for _, n := range nodes {
		var p struct {
			Text          string `json:"text"`
			Decomposition string `json:"decomposition"`
		}
		if json.Unmarshal(n.Payload, &p) == nil && p.Decomposition == goalDecompositionSkipped {
			return []goalSpec{{Text: p.Text}}, nil
		}
	}
	return nil, nil
}

// createGoals materializes the goal node(s) under the task root (rel objective)
// through the LLM Goal Decomposer's structured set_goals tool call. It returns an
// explicit error if the task has no goal or if the decomposer fails to submit at
// least one non-empty goal via a structured tool call (including after its single
// strict retry) — empty goals or raw fallbacks are never materialized.
// emit, when non-nil, is forwarded to DecomposeGoals so LLM steps are visible in the UI.
func (s *Server) createGoals(ctx context.Context, t *Task, emit func(db.Activity)) ([]goalSpec, error) {
	if t == nil {
		return nil, fmt.Errorf("task is nil")
	}
	if strings.TrimSpace(t.Goal) == "" {
		return nil, fmt.Errorf("task %s has empty goal", t.ID)
	}
	if goals, err := skippedGoals(t); err != nil || len(goals) > 0 {
		return goals, err
	}
	// Use the SAME LLM the task runs on (its pinned profile, else the active profile),
	// NOT agent.FromEnv() — the LLM is configured via the UI (DB profile), not env vars.
	var as *db.AssetStore
	if s.m != nil {
		as = s.m.Assets()
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	s.engine.BeginLLMCall(t.ID)
	goalRuntime := s.agentsForTask(t).runtime
	decomposed, err := agent.DecomposeGoalsWithProvider(ctx, goalRuntime, s.m.dir, t.Goal, t.Description, as, t.Store, taskID, goalRuntime.nonStreaming(), goalRuntime.maxTokens(), ssrfVerificationGuidance(s.m.pg), emit)
	s.engine.EndLLMCall(t.ID)
	if err != nil {
		if errors.Is(err, agent.ErrGoalDecompositionNoProvider) {
			// No LLM provider is configured yet: preserve the pre-existing fallback
			// so the task gets a single raw goal node linked to its origin fact and
			// stays alive until an LLM is configured. Structured contract failures
			// from an actual model remain strict and fail the task.
			log.Printf("[goals] task %s: no LLM provider configured, seeding raw goal as a single goal", t.ID)
			return seedRawGoal(t, nil)
		}
		// The model can go away after it wrote the goals down: they stand.
		if nodes, lerr := t.Store.ListByKind(db.KindGoal, 1); lerr == nil && len(nodes) > 0 {
			return nil, nil
		}
		return nil, err
	}
	var specs []goalSpec
	for _, g := range decomposed {
		if text := strings.TrimSpace(g.Text); text != "" {
			specs = append(specs, goalSpec{Text: text, VulnClass: strings.TrimSpace(g.VulnClass)})
		}
	}
	if len(specs) == 0 {
		return nil, fmt.Errorf("goal decomposition produced no valid goals")
	}
	return specs, nil
}
