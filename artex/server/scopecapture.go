package server

import (
	"log"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// captureOffProblem is why nothing runs while traffic capture is off: requests
// inside TLS would be neither checked nor paced nor recorded.
const captureOffProblem = "traffic capture is off, so the scope guard cannot read what is sent inside TLS. An admin switches it on in the hunt engine under System Settings → Traffic capture."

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

// stopUnrecorded pauses the hunts and ends the chats that run when an admin
// switches traffic capture off.
func (s *Server) stopUnrecorded() {
	if !s.captureMissing() {
		return
	}
	s.concMu.Lock()
	s.pauseUnrecorded()
	s.concMu.Unlock()
	s.chatMu.Lock()
	for _, cancel := range s.chatCancel {
		cancel(agent.AbortCaptureOff)
	}
	s.chatMu.Unlock()
}

// pauseUnrecorded pauses every running or waiting hunt, with the reason. The caller
// holds concMu.
func (s *Server) pauseUnrecorded() {
	const reason = "Paused: " + captureOffProblem + " Resume the hunt after that; it goes on where it stopped."
	for _, t := range s.m.List() {
		if l := t.lifecycleSnapshot(); l.Paused || isTerminalStatus(l.Status) || s.engine.IsDeleting(t.ID) {
			continue
		}
		if err := s.engine.pause(t.ID, agent.AbortCaptureOff); err != nil {
			t.localPauseIncomplete = true // as in applyTaskControl
		}
		if err := s.m.applyTaskPause(t.ID, reason); err != nil {
			log.Printf("[scope] task %s: keep paused while traffic capture is off: %v", t.ID, err)
			continue
		}
		s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: reason})
	}
}
