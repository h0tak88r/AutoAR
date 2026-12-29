package server

import (
	"cmp"
	"log"
	"slices"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// captureOffProblem is why nothing runs while traffic capture is off: requests
// inside TLS would be neither checked nor paced nor recorded.
const captureOffProblem = "traffic capture is off, so the scope guard cannot read what is sent inside TLS. An admin switches it on in the hunt engine under System Settings → Traffic capture."

// abortCaptureOff ends the runs that an admin's switch leaves without a recording.
var abortCaptureOff = agent.Causef("capture_off", "Traffic capture was switched off",
	"An admin switched traffic capture off. Without it the requests inside TLS are neither checked nor paced nor recorded, so running hunts are paused and chats are stopped until it is on again")

const captureOffPause = "Paused: " + captureOffProblem + " The hunt goes on by itself after that."

// captureMissing reports whether the scope guard is up but cannot read inside TLS.
// Only AutoAR insists on it.
func (s *Server) captureMissing() bool {
	return s.autoar != nil && s.scopeGuard != nil && !s.m.TrafficEnabled()
}

// guardProblem is why no hunt, chat or retest may start now; empty: it may.
func (s *Server) guardProblem() string {
	if s.scopeGuardProblem != "" {
		return s.scopeGuardProblem
	}
	if s.captureMissing() {
		return captureOffProblem
	}
	return ""
}

func (e *Engine) scopeProblem() string {
	if e.guardProblem == nil {
		return ""
	}
	return e.guardProblem()
}

// scopeRefuses says that t may not start now, and keeps it paused with the reason.
func (e *Engine) scopeRefuses(t *Task) bool {
	problem := e.scopeProblem()
	if problem == "" {
		return false
	}
	log.Printf("[scope] refusing to start task %s: %s", t.ID, problem)
	// A task that is paused already needs no second reason.
	if _, was := e.paused.Swap(t.ID, true); !was && t.Store != nil {
		_, _ = t.Store.AppendActivity(db.Activity{Kind: "system", IsError: true, Summary: "Not started: " + problem})
	}
	return true
}

// stopUnrecorded pauses the hunts and ends the chats that run when an admin
// switches traffic capture off.
func (s *Server) stopUnrecorded() {
	if !s.captureMissing() {
		return
	}
	s.concMu.Lock()
	if s.captureMissing() { // still, after the wait for the lock
		s.pauseUnrecorded()
	}
	s.concMu.Unlock()
	s.chatMu.Lock()
	for _, cancel := range s.chatCancel {
		cancel(abortCaptureOff)
	}
	s.chatMu.Unlock()
}

// pauseUnrecorded pauses every running or waiting hunt, with the reason. The caller
// holds concMu.
func (s *Server) pauseUnrecorded() {
	for _, t := range s.m.List() {
		if l := t.lifecycleSnapshot(); l.Paused || isTerminalStatus(l.Status) || s.engine.IsDeleting(t.ID) {
			continue
		}
		if err := s.engine.pause(t.ID, abortCaptureOff); err != nil {
			t.localPauseIncomplete = true // as in applyTaskControl
		}
		if err := s.m.applyTaskPause(t.ID, captureOffPause); err != nil {
			log.Printf("[scope] task %s: keep paused while traffic capture is off: %v", t.ID, err)
			continue
		}
		s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: captureOffPause})
	}
}

// resumeRecorded starts the hunts again that pauseUnrecorded paused, once traffic
// capture is on: first those that ran, then the others in the order they waited. It
// holds concMu to its end: a hunt that a person pauses meanwhile stays paused.
func (s *Server) resumeRecorded() {
	s.concMu.Lock()
	defer s.concMu.Unlock()
	if s.autoar == nil || s.guardProblem() != "" {
		return
	}
	var paused []*Task
	for _, t := range s.m.List() {
		if l := t.lifecycleSnapshot(); l.Paused && l.PauseReason == captureOffPause {
			paused = append(paused, t)
		}
	}
	slices.SortFunc(paused, func(a, b *Task) int {
		return cmp.Or(cmp.Compare(a.lifecycleSnapshot().QueuedAt, b.lifecycleSnapshot().QueuedAt),
			cmp.Compare(len(a.ID), len(b.ID)), cmp.Compare(a.ID, b.ID))
	})
	for _, t := range paused {
		if t.localPauseIncomplete && s.engine.pause(t.ID, abortCaptureOff) == nil {
			t.localPauseIncomplete = false
		}
		if !s.engine.beginTaskOperation(t.ID) {
			continue // being deleted
		}
		_, err := s.admitTaskLocked(t, "resume", admission{ctx: s.ctx, stopGen: t.stopGen.Load(), readiness: s.engine.sandboxReadiness(s.ctx)}, true, false, false)
		s.engine.decInflight(t.ID)
		if err != nil {
			log.Printf("[scope] task %s: resume it now that traffic capture is on: %v", t.ID, err)
			continue
		}
		s.engine.ResumePlanning(t)
	}
}
