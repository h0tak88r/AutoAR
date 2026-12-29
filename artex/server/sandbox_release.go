package server

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"log"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/sandbox"
)

var (
	finishedSandboxQuietWait     = 10 * time.Minute
	finishedSandboxDeleteTimeout = 2 * time.Minute
	staleSandboxHealthAttempts   = 3
	staleSandboxHealthRetryDelay = 2 * time.Second
	staleSandboxReapInterval     = 15 * time.Minute
)

func (s *Server) isTaskChatBusy(taskID string) bool {
	s.chatMu.Lock()
	busy := s.chatBusy[taskID]
	s.chatMu.Unlock()
	return busy
}

// sandboxReapTarget validates the numeric taskID and the live-operation guards
// shared by terminal and paused sandbox reaping.
func (s *Server) sandboxReapTarget(taskID string) (id string, n int64, ok bool) {
	id = strings.TrimSpace(taskID)
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil || n <= 0 {
		// Never reap non-numeric sandboxes (e.g. retest-<id>) from task lifecycle hooks.
		return "", 0, false
	}
	if s.engine != nil {
		if s.engine.IsDeleting(id) || s.engine.inflightCount(id) > 0 || s.engine.ActiveLLMCalls(id) > 0 {
			return "", 0, false
		}
	}
	if s.isTaskChatBusy(id) {
		return "", 0, false
	}
	return id, n, true
}

func taskPausedForReap(status string, paused, queued bool) bool {
	return (paused || status == "paused") && !queued && !isTerminalStatus(status)
}

// canReapTaskSandbox re-verifies right before calling runner Delete that taskID
// is a numeric task sandbox whose task is terminal or absent from PostgreSQL
// and has no active deletion, main-agent chat, or in-flight engine operation.
// Any DB lookup failure fails closed (returns false).
func (s *Server) canReapTaskSandbox(taskID string) bool {
	id, n, ok := s.sandboxReapTarget(taskID)
	if !ok {
		return false
	}
	if s.m != nil {
		if t, ok := s.m.Task(id); ok {
			return isTerminalStatus(t.lifecycleSnapshot().Status)
		}
		if s.m.pg != nil {
			row, err := s.m.pg.GetTask(n)
			if err != nil {
				log.Printf("[sandbox] skip reaping task %s: database lookup failed: %v", id, err)
				return false
			}
			if row == nil {
				return true // deleted orphan
			}
			return isTerminalStatus(row.Status)
		}
	}
	return false
}

// pausedSandboxState reports whether taskID is currently in a paused,
// non-terminal, non-queued state regardless of transient busy guards. known is
// false when the lookup failed so callers can preserve idle tracking instead of
// resetting it on a transient error.
func (s *Server) pausedSandboxState(taskID string) (paused, known bool) {
	id := strings.TrimSpace(taskID)
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil || n <= 0 {
		return false, true
	}
	if s.m == nil {
		return false, false
	}
	if t, ok := s.m.Task(id); ok {
		snap := t.lifecycleSnapshot()
		return taskPausedForReap(snap.Status, snap.Paused, snap.Queued), true
	}
	if s.m.pg != nil {
		row, err := s.m.pg.GetTask(n)
		if err != nil {
			log.Printf("[sandbox] skip reaping paused task %s: database lookup failed: %v", id, err)
			return false, false
		}
		if row == nil {
			return false, true
		}
		return taskPausedForReap(row.Status, row.Paused, row.Queued), true
	}
	return false, true
}

// canReapPausedTaskSandbox reports whether taskID's sandbox belongs to a paused
// (not queued/terminal/running) task with no active chat or engine work. The
// caller additionally applies the idle grace window before deleting.
func (s *Server) canReapPausedTaskSandbox(taskID string) bool {
	if _, _, ok := s.sandboxReapTarget(taskID); !ok {
		return false
	}
	paused, _ := s.pausedSandboxState(taskID)
	return paused
}

// The panel accepts a positive Go duration. A malformed value must never
// shorten the default grace period.
func pausedSandboxIdleWait() time.Duration {
	raw := strings.TrimSpace(os.Getenv("ARTEX_PAUSED_SANDBOX_IDLE_WAIT"))
	if d, err := time.ParseDuration(raw); err == nil && d > 0 {
		return d
	}
	return 30 * time.Minute
}

type sandboxIdleWindow struct {
	generation string
	since      time.Time
}

func (s *Server) pausedSandboxIdleEnough(taskID, generation string, now time.Time) bool {
	v, _ := s.pausedSandboxSeen.Load(taskID)
	window, ok := v.(sandboxIdleWindow)
	if !ok || window.generation != generation {
		s.pausedSandboxSeen.Store(taskID, sandboxIdleWindow{generation, now})
		return false
	}
	return now.Sub(window.since) >= pausedSandboxIdleWait()
}

func (s *Server) clearPausedSandboxSeen(taskID string) {
	s.pausedSandboxSeen.Delete(taskID)
}

// lockTaskSandbox acquires the per-task sandbox lifecycle mutex shared with
// task resume/chat admission and engine activity admission. Keyed by task id in
// the Manager so DB-only/orphan sandboxes use the same lock as loaded tasks.
// Holding it through the final eligibility check and runner Delete prevents
// deleting a sandbox just admitted for use; admissions wait until an in-progress
// delete completes.
func (s *Server) lockTaskSandbox(taskID string) func() {
	if s == nil || s.m == nil {
		return func() {}
	}
	return s.m.lockTaskSandbox(taskID)
}

type taskSandboxLock struct {
	mu   sync.Mutex
	refs int
}

func (m *Manager) lockTaskSandbox(taskID string) func() {
	id := strings.TrimSpace(taskID)
	if m == nil || id == "" {
		return func() {}
	}
	m.sandboxLockMu.Lock()
	if m.sandboxLocks == nil {
		m.sandboxLocks = map[string]*taskSandboxLock{}
	}
	entry := m.sandboxLocks[id]
	if entry == nil {
		entry = &taskSandboxLock{}
		m.sandboxLocks[id] = entry
	}
	entry.refs++
	m.sandboxLockMu.Unlock()
	entry.mu.Lock()
	return func() {
		entry.mu.Unlock()
		m.sandboxLockMu.Lock()
		entry.refs--
		if entry.refs == 0 && m.sandboxLocks[id] == entry {
			delete(m.sandboxLocks, id)
		}
		m.sandboxLockMu.Unlock()
	}
}

// releaseFinishedTask is the terminal hook. A task whose workers drained keeps its
// exec context, so its Python sessions are closed here.
func (s *Server) releaseFinishedTask(taskID string) {
	agent.ClosePyExecSessions(taskID)
	s.releaseFinishedTaskSandbox(taskID)
}

// releaseFinishedTaskSandbox asynchronously removes the worker, egress proxy,
// MCP containers, and per-task network once a terminal task becomes quiescent.
// Workspace files on disk are preserved; a later chat or revive recreates the
// worker on demand. In AutoAR mode, which has no sandbox, it stops the local
// processes the task's agents left running, and lost reports are written again.
func (s *Server) releaseFinishedTaskSandbox(taskID string) {
	if s == nil {
		return
	}
	release := s.releaseTaskSandboxWhenQuiet
	if s.autoar != nil && s.sandboxMode == sandbox.ModeOff {
		release = func(ctx context.Context, taskID string) {
			s.stopFinishedTaskProcesses(ctx, taskID)
			s.reportsAgain()
		}
	} else if s.sandboxMode != sandbox.ModeRequired || s.sandboxClient == nil {
		return
	}
	baseCtx := s.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	s.conversationWG.Add(1)
	go func() {
		defer s.conversationWG.Done()
		release(baseCtx, taskID)
	}()
}

func (s *Server) releaseTaskSandboxWhenQuiet(ctx context.Context, taskID string) {
	waitCtx, cancelWait := context.WithTimeout(ctx, finishedSandboxQuietWait)
	err := s.waitTaskQuiescent(waitCtx, taskID)
	cancelWait()
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("[sandbox] task %s stayed busy for %v after finishing; keeping worker", taskID, finishedSandboxQuietWait)
		}
		return
	}
	s.reapSandboxIfEligible(ctx, taskID, s.canReapTaskSandbox)
}

// reapSandboxIfEligible acquires the task's sandbox lifecycle lock, re-runs the
// eligibility check, and deletes the runner sandbox while still holding the lock.
// It returns true when the eligibility check passed and Delete was attempted.
func (s *Server) reapSandboxIfEligible(ctx context.Context, taskID string, eligible func(string) bool) bool {
	unlock := s.lockTaskSandbox(taskID)
	defer unlock()
	if !eligible(taskID) {
		return false
	}
	s.deleteReapableSandbox(ctx, taskID)
	return true
}

type idleSandboxClient interface {
	DeleteIfCurrent(context.Context, string, string) (sandbox.DeleteResponse, error)
}

func (s *Server) reapPausedSandboxIfIdle(ctx context.Context, taskID, generation string) {
	client, supported := s.sandboxClient.(idleSandboxClient)
	if !supported || generation == "" {
		// A runner without conditional deletion cannot safely reap a paused task.
		s.clearPausedSandboxSeen(taskID)
		return
	}
	unlock := s.lockTaskSandbox(taskID)
	defer unlock()
	if !s.canReapPausedTaskSandbox(taskID) {
		// Same rule as the outer loop: only clear tracking when the task is no
		// longer paused/reapable, not when a pending admission or engine op is
		// transiently blocking the reap.
		if paused, known := s.pausedSandboxState(taskID); known && !paused {
			s.clearPausedSandboxSeen(taskID)
		}
		return
	}
	previous, retry := s.pendingReaps.Load(taskID)
	if retry && replacedSandbox(previous, generation) {
		if err := s.finishPendingReap(ctx, taskID, previous); err != nil {
			return
		}
		retry = false
	}
	if !retry && !s.pausedSandboxIdleEnough(taskID, generation, time.Now()) {
		return
	}
	// Commit the marker before dispatch. A panel can disappear at any point
	// after this, including before it learns that the response was lost.
	token := rand.Text() + ":" + generation
	if s.m.pg != nil {
		writeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		_, err := s.m.pg.ExecContext(writeCtx, `INSERT INTO scheduler_state(key,value) VALUES ($1,$2)
			ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value`, reapKeyPrefix+taskID, token)
		cancel()
		if err != nil {
			log.Printf("[sandbox] skip paused cleanup for task %s: %v", taskID, err)
			return
		}
	}
	s.pendingReaps.Store(taskID, token)
	delCtx, cancel := context.WithTimeout(ctx, finishedSandboxDeleteTimeout)
	defer cancel()
	resp, err := client.DeleteIfCurrent(delCtx, taskID, generation)
	if err == nil && resp.Deleted {
		s.clearPausedSandboxSeen(taskID)
		s.finishPendingReap(ctx, taskID, token)
		return
	}
	// Even a 404 could be an older runner missing the conditional route.
	// Let inventory confirm absence before clearing an ambiguous attempt.
	if !retry && reapRejected(err) {
		s.finishPendingReap(ctx, taskID, token)
	}
	if err == nil {
		err = errSandboxCleanupPending
	}
	log.Printf("[sandbox] paused cleanup for task %s: %v", taskID, err)
}

// Only clear a fresh marker when we know the request could not have started
// cleanup. Even HTTP 409 can follow a partial backend removal.
func reapRejected(err error) bool {
	var op *net.OpError
	return errors.Is(err, sandbox.ErrBadRequest) || errors.Is(err, sandbox.ErrUnauthorized) ||
		(errors.As(err, &op) && op.Op == "dial")
}

const reapKeyPrefix = "sandbox-reap:"

var errSandboxCleanupPending = errors.New("sandbox cleanup not yet confirmed, try again shortly")

// Only sweeps need all markers. Publish the snapshot once the scan succeeds.
func (s *Server) restorePendingReaps(ctx context.Context) error {
	if s.m == nil || s.m.pg == nil || s.sandboxMode != sandbox.ModeRequired {
		return nil
	}
	s.reapRestoreMu.Lock()
	defer s.reapRestoreMu.Unlock()
	if s.reapsRestored.Load() {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	rows, err := s.m.pg.QueryContext(ctx, `SELECT key,value FROM scheduler_state WHERE starts_with(key,$1)`, reapKeyPrefix)
	if err != nil {
		return err
	}
	defer rows.Close()
	restored := make(map[string]string)
	for rows.Next() {
		var key, token string
		if err := rows.Scan(&key, &token); err != nil {
			return err
		}
		restored[strings.TrimPrefix(key, reapKeyPrefix)] = token
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for id, token := range restored {
		s.pendingReaps.Store(id, token)
	}
	s.reapsRestored.Store(true)
	return nil
}

// A delayed response from a previous panel must not clear a newer attempt.
func (s *Server) finishPendingReap(ctx context.Context, taskID string, token any) error {
	// Do not let a concurrent startup scan republish a retired marker.
	if !s.reapsRestored.Load() {
		s.reapRestoreMu.Lock()
		defer s.reapRestoreMu.Unlock()
	}
	if s.m != nil && s.m.pg != nil {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		if _, err := s.m.pg.ExecContext(ctx, `DELETE FROM scheduler_state WHERE key=$1 AND value=$2`, reapKeyPrefix+taskID, token); err != nil {
			log.Printf("[sandbox] clearing cleanup marker for task %s: %v", taskID, err)
			return err
		}
	}
	s.pendingReaps.CompareAndDelete(taskID, token)
	return nil
}

// Legacy markers and runners without a generation still need confirmed absence.
func replacedSandbox(token any, current string) bool {
	_, target, _ := strings.Cut(token.(string), ":")
	return target != "" && target != current && sandbox.IsWorkerGeneration(current)
}

// Check the runner outside shared locks, while the task is protected by
// its sandbox lock or an in-flight operation.
func (s *Server) checkSandboxCleanup(taskID string) error {
	base := s.ctx
	if base == nil {
		base = context.Background()
	}
	// Admission may precede the first successful sweep. Only this task's
	// marker matters, even if a bulk scan is still running or has failed.
	restored := s.reapsRestored.Load()
	token, pending := s.pendingReaps.Load(taskID)
	if !pending {
		if restored || s.m == nil || s.m.pg == nil || s.sandboxMode != sandbox.ModeRequired {
			return nil
		}
		var value string
		ctx, cancel := context.WithTimeout(base, 5*time.Second)
		err := s.m.pg.QueryRowContext(ctx, `SELECT value FROM scheduler_state WHERE key=$1`, reapKeyPrefix+taskID).Scan(&value)
		cancel()
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return errSandboxCleanupPending
		}
		token = value
	}
	if s.sandboxClient == nil {
		return errSandboxCleanupPending
	}
	ctx, cancel := context.WithTimeout(base, 5*time.Second)
	defer cancel()
	h, err := s.sandboxClient.Health(ctx)
	if err != nil || !h.OK || !h.Docker || !completeSandboxInventory(h) {
		return errSandboxCleanupPending
	}
	if slices.Contains(h.TaskIDs, taskID) && !replacedSandbox(token, h.TaskGenerations[taskID]) {
		return errSandboxCleanupPending
	}
	if err := s.finishPendingReap(ctx, taskID, token); err != nil {
		return errSandboxCleanupPending
	}
	return nil
}

// Only an explicit, consistent snapshot can confirm a worker's absence.
func completeSandboxInventory(h sandbox.HealthResponse) bool {
	return h.InventoryStatus == sandbox.InventoryComplete && h.Workers == len(h.TaskIDs)
}

func (s *Server) deleteReapableSandbox(ctx context.Context, taskID string) {
	delCtx, cancel := context.WithTimeout(ctx, finishedSandboxDeleteTimeout)
	defer cancel()
	resp, err := s.sandboxClient.Delete(delCtx, taskID)
	if err == nil && !resp.Deleted {
		err = errSandboxCleanupPending
	}
	// A 404 after failed discovery cannot settle an earlier paused cleanup.
	if errors.Is(err, sandbox.ErrNotFound) {
		return
	}
	if err != nil {
		log.Printf("[sandbox] reap task %s failed: %v", taskID, err)
		return
	}
	// The sandbox lock still excludes revival of the deleted worker.
	if s.m != nil {
		if t, ok := s.m.Task(taskID); ok {
			t.terminalStopPending.Store(false)
		}
	}
	if token, pending := s.pendingReaps.Load(taskID); pending {
		s.finishPendingReap(ctx, taskID, token)
	}
}

// startStaleSandboxReap reconciles runner-tracked sandboxes against PostgreSQL
// so containers and networks left by terminal, deleted, or long-paused tasks
// are cleaned up without issuing an unbounded burst against the runner API.
// The first sweep runs at startup; later sweeps run periodically so paused tasks
// created after startup are also handled.
func (s *Server) startStaleSandboxReap() {
	if s == nil || s.sandboxMode != sandbox.ModeRequired || s.sandboxClient == nil {
		return
	}
	baseCtx := s.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	s.conversationWG.Add(1)
	go func() {
		defer s.conversationWG.Done()
		s.reapStaleSandboxes(baseCtx)
		if baseCtx.Done() == nil {
			return // A periodic loop without cancellation would block shutdown.
		}
		interval := staleSandboxReapInterval
		if interval <= 0 {
			interval = 15 * time.Minute
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-baseCtx.Done():
				return
			case <-ticker.C:
				s.reapStaleSandboxes(baseCtx)
			}
		}
	}()
}

func (s *Server) reapStaleSandboxes(ctx context.Context) {
	if err := s.restorePendingReaps(ctx); err != nil {
		log.Printf("[sandbox] skip sweep: cannot restore pending cleanups: %v", err)
		return
	}
	var health sandbox.HealthResponse
	var herr error
	attempts := staleSandboxHealthAttempts
	if attempts < 1 {
		attempts = 1
	}
	for i := 0; i < attempts; i++ {
		if ctx.Err() != nil {
			return
		}
		hctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		health, herr = s.sandboxClient.Health(hctx)
		cancel()
		if herr == nil && health.OK && health.Docker {
			break
		}
		if i+1 < attempts {
			select {
			case <-ctx.Done():
				return
			case <-time.After(staleSandboxHealthRetryDelay):
			}
		}
	}
	if herr != nil || !health.OK || !health.Docker {
		log.Printf("[sandbox] stale sandbox reap skipped: runner health unavailable (err=%v ok=%v docker=%v)", herr, health.OK, health.Docker)
		return
	}

	complete := completeSandboxInventory(health)
	if ctx.Err() != nil || (health.InventoryStatus != "" && !complete) {
		return
	}
	// Only the startup sweep handles terminal tasks and orphans. A periodic
	// pass must never repeat their unconditional delete after a lost reply.
	startup := false
	s.startupSandboxSweep.Do(func() { startup = true })
	candidates := health.TaskIDs
	// Older runners only report a worker count.
	if startup && health.Workers > 0 && len(candidates) == 0 && s.m != nil {
		for _, t := range s.m.List() {
			if isTerminalStatus(t.lifecycleSnapshot().Status) {
				candidates = append(candidates, t.ID)
			}
		}
	}
	for _, tid := range candidates {
		if ctx.Err() != nil {
			return
		}
		// Re-check live task state right before each Delete so a task revived
		// while earlier candidates were deleting keeps its sandbox. The final
		// check and Delete run under the task's sandbox lifecycle lock.
		if startup && s.canReapTaskSandbox(tid) {
			s.clearPausedSandboxSeen(tid)
			s.reapSandboxIfEligible(ctx, tid, s.canReapTaskSandbox)
			continue
		}
		if complete && s.canReapPausedTaskSandbox(tid) {
			s.reapPausedSandboxIfIdle(ctx, tid, health.TaskGenerations[tid])
			continue
		}
		// Preserve the idle clock while a paused task is transiently busy
		// (pending admission/engine op, chat, or delete); only reset it when
		// the task is no longer in a reapable paused state.
		if paused, known := s.pausedSandboxState(tid); known && !paused {
			s.clearPausedSandboxSeen(tid)
		}
	}
	// Drop tracking for sandboxes that no longer appear in the runner health
	// snapshot (deleted externally or already released).
	if ctx.Err() != nil {
		return
	}
	active := make(map[string]bool, len(candidates))
	for _, tid := range candidates {
		active[tid] = true
	}
	if complete {
		s.pendingReaps.Range(func(key, token any) bool {
			if id := key.(string); !active[id] {
				s.finishPendingReap(ctx, id, token)
			}
			return ctx.Err() == nil
		})
	}
	s.pausedSandboxSeen.Range(func(key, _ any) bool {
		if id, ok := key.(string); !ok || !active[id] {
			s.pausedSandboxSeen.Delete(key)
		}
		return true
	})
}
