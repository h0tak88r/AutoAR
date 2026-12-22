package server

import (
	"context"
	"log"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// In AutoAR mode a restart is routine (every deploy), so running tasks come
// back a little later and one after the other instead of all in the first
// second, and a task that keeps restarting without getting anywhere is paused.
const (
	autoResumeLimit  = 3
	autoResumeWindow = 6 * time.Hour

	autoResumePauseReason = "Paused: the server restarted 3 times within 6 hours while this hunt ran and it made no progress in between. Resume it when you want it to go on."
)

// Changed by tests.
var (
	autoResumeDelay  = 20 * time.Second
	autoResumeSpread = 2 * time.Second
)

// resumeTasksLater starts the tasks that ran when the server stopped, then those a
// finished capture switch left paused, then the report writers the stop cut off.
func (s *Server) resumeTasksLater(tasks []*Task) {
	for _, t := range tasks {
		s.pendingResume.Store(t.ID, true)
	}
	boot := time.Now()
	s.resumeWG.Add(1)
	go func() {
		defer s.resumeWG.Done()
		wait := autoResumeDelay
		for _, t := range tasks {
			select {
			case <-s.ctx.Done():
				return
			case <-time.After(wait):
			}
			wait = autoResumeSpread
			s.autoResume(t, boot)
		}
		s.resumeRecorded() // when the server stopped between the switch and this
		s.reportsAgain()
	}()
}

// autoResume starts one task unless something else happened to it meanwhile.
// boot is when this server started.
func (s *Server) autoResume(t *Task, boot time.Time) {
	s.concMu.Lock()
	defer s.concMu.Unlock()
	// Gone when a resume, a rerun or the queue started the task already.
	if _, pending := s.pendingResume.LoadAndDelete(t.ID); !pending || s.ctx.Err() != nil {
		return
	}
	current, ok := s.m.Task(t.ID)
	if !ok || current != t || s.engine.IsDeleting(t.ID) {
		return
	}
	// A live worker beats every IntentClaimHeartbeatInterval, less than the delay.
	// A claim silent since the start belongs to the stopped server, so its
	// intent need not wait for the claim to expire. A task that was paused or reached
	// its deadline meanwhile does not start, but nobody works on it either.
	if n, err := t.Store.ResetSilentIntents(time.Since(boot)); err != nil {
		log.Printf("[autoar] task %s: reopen the intents of the stopped server: %v", t.ID, err)
	} else if n > 0 {
		log.Printf("[autoar] task %s: %d intent(s) of the stopped server are open again", t.ID, n)
	}
	if s.captureMissing() {
		s.pauseUnrecorded()
	}
	if lifecycle := t.lifecycleSnapshot(); lifecycle.Paused || lifecycle.Queued || isTerminalStatus(lifecycle.Status) {
		return
	}
	// Without a model the task cannot make progress, so this start does not count.
	if s.engine.ReadyFor(t) {
		allowed, err := s.recordAutoResume(t.ID)
		if err != nil {
			log.Printf("[autoar] task %s: count the automatic resumes: %v", t.ID, err)
		} else if !allowed {
			s.engine.Pause(t.ID, agent.AbortPausedOnReload)
			if err := s.m.applyTaskPause(t.ID, autoResumePauseReason); err != nil {
				log.Printf("[autoar] task %s: keep paused after repeated restarts: %v", t.ID, err)
				return
			}
			s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: autoResumePauseReason})
			go s.reconcileConcurrency()
			return
		}
	}
	mode := s.resumeAdmissionMode(t)
	if mode != "bootstrap" && !hasWork(t) {
		mode = "bootstrap" // stopped while its goals were being worked out
	}
	log.Printf("[autoar] task %s resumes after the restart", t.ID)
	s.startAdmittedTask(t, mode)
}

func (s *Server) recordAutoResume(taskID string) (bool, error) {
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(s.ctx, 10*time.Second)
	defer cancel()
	return s.m.pg.RecordAutoResume(ctx, id, autoResumeLimit, autoResumeWindow)
}

// hasWork reports whether the task has a goal or an intent. A read error counts
// as yes: working out the goals twice is worse than a planner round too many.
func hasWork(t *Task) bool {
	for _, kind := range []string{db.KindGoal, db.KindIntent} {
		nodes, err := t.Store.ListByKind(kind, 1)
		if err != nil || len(nodes) > 0 {
			return true
		}
	}
	return false
}

// stopFinishedTaskProcesses stops what the agents of a finished task left
// running: a background scan would go on against the target, and nothing else
// ends it while the container runs. Pausing and deleting a task already do this.
func (s *Server) stopFinishedTaskProcesses(ctx context.Context, taskID string) {
	waitCtx, cancel := context.WithTimeout(ctx, finishedSandboxQuietWait)
	defer cancel()
	if err := s.waitTaskQuiescent(waitCtx, taskID); err != nil {
		if ctx.Err() == nil {
			log.Printf("[autoar] task %s stayed busy for %v after finishing; its processes keep running", taskID, finishedSandboxQuietWait)
		}
		return
	}
	// Like a pause: nobody can start the task again until its processes are gone.
	s.concMu.Lock()
	defer s.concMu.Unlock()
	if s.canReapTaskSandbox(taskID) {
		_ = s.engine.killLocalTask(taskID) // logs its error
	}
}
