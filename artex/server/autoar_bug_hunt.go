package server

import (
	"context"
	"log"
	"net/http"
	"strconv"
)

// A hunt has one of two modes. Bug hunt, which it has until a person chooses the other, leaves out what can only end in a low, and records no
// low (agent/autoar_bug_hunt.go). Pentest records every weakness, as ARTEX does. A person can
// change it while the hunt runs: the planner has it from its next round on, a check from its
// start on, and a report of a low is judged by the mode of that moment.

// startsAsBugHunt is the mode of a new hunt: the one that was asked for, else Bug hunt, whichever
// way it was created. A lab (ctf) has no bounty program, so nothing is left out there.
func startsAsBugHunt(asked *bool, ctf bool) bool {
	if asked != nil {
		return *asked
	}
	return !ctf
}

// spawnMode is the mode of a hunt that an agent starts: that of the hunt it belongs to, which a
// person chose, and nil, the usual one, when it belongs to none or that cannot be read.
func (s *Server) spawnMode(caller int64, parentRef string) *bool {
	id := strconv.FormatInt(caller, 10)
	if caller <= 0 {
		id = parentRef
	}
	t, ok := s.m.Task(id)
	if !ok || t.Store == nil {
		return nil
	}
	on, err := t.Store.BugHunt()
	if err != nil {
		log.Printf("[tasks] the mode of #%s was not read, the hunt it starts is a Bug hunt: %v", id, err)
		return nil
	}
	return &on
}

// switchBugHunt is the choice on the page of a hunt.
func (s *Server) switchBugHunt(w http.ResponseWriter, r *http.Request, t *Task, on bool) bool {
	id, err := strconv.ParseInt(t.ID, 10, 64)
	if err == nil {
		err = s.m.PG().SetBugHunt(r.Context(), id, on, s.approver(r), clientIP(r, s.trustedProxies))
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return false
	}
	return true
}

// bugHunts are the hunts in the mode Bug hunt, for the answers of the API.
func (s *Server) bugHunts(ctx context.Context) map[string]bool {
	on, err := s.m.PG().BugHunts(ctx)
	if err != nil {
		log.Printf("[tasks] which hunts are in the mode Bug hunt: %v", err)
	}
	return on
}
