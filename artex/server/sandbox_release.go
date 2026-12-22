package server

import (
	"context"
	"errors"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

var (
	finishedSandboxQuietWait     = 10 * time.Minute
	finishedSandboxDeleteTimeout = 2 * time.Minute
	staleSandboxHealthAttempts   = 3
	staleSandboxHealthRetryDelay = 2 * time.Second
)

func (s *Server) isTaskChatBusy(taskID string) bool {
	s.chatMu.Lock()
	busy := s.chatBusy[taskID]
	s.chatMu.Unlock()
	return busy
}

// canReapTaskSandbox re-verifies right before calling runner Delete that taskID
// is a numeric task sandbox whose task is terminal or absent from PostgreSQL
// and has no active deletion, main-agent chat, or in-flight engine operation.
// Any DB lookup failure fails closed (returns false).
func (s *Server) canReapTaskSandbox(taskID string) bool {
	id := strings.TrimSpace(taskID)
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil || n <= 0 {
		// Never reap non-numeric sandboxes (e.g. retest-<id>) from task lifecycle hooks.
		return false
	}
	if s.engine != nil {
		if s.engine.IsDeleting(id) || s.engine.inflightCount(id) > 0 {
			return false
		}
	}
	if s.isTaskChatBusy(id) {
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
	if !s.canReapTaskSandbox(taskID) {
		return
	}
	delCtx, cancelDel := context.WithTimeout(ctx, finishedSandboxDeleteTimeout)
	defer cancelDel()
	if _, err := s.sandboxClient.Delete(delCtx, taskID); err != nil && !errors.Is(err, sandbox.ErrNotFound) {
		log.Printf("[sandbox] release finished task %s sandbox failed: %v", taskID, err)
	}
}

// startStaleSandboxReap reconciles runner-tracked sandboxes against PostgreSQL
// on startup so containers and networks left by terminal or deleted tasks are
// cleaned up without issuing an unbounded burst against the runner API.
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
	}()
}

func (s *Server) reapStaleSandboxes(ctx context.Context) {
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
		log.Printf("[sandbox] startup stale sandbox reap skipped: runner health unavailable (err=%v ok=%v docker=%v)", herr, health.OK, health.Docker)
		return
	}

	candidates := health.TaskIDs
	// Fallback for older runners that report Workers > 0 without TaskIDs.
	if len(candidates) == 0 && health.Workers > 0 && s.m != nil {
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
		// while earlier candidates were deleting keeps its sandbox.
		if !s.canReapTaskSandbox(tid) {
			continue
		}
		delCtx, cancel := context.WithTimeout(ctx, finishedSandboxDeleteTimeout)
		_, derr := s.sandboxClient.Delete(delCtx, tid)
		cancel()
		if derr != nil && !errors.Is(derr, sandbox.ErrNotFound) {
			log.Printf("[sandbox] startup reap task %s failed: %v", tid, derr)
		}
	}
}
