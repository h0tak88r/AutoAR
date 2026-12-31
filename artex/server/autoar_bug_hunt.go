package server

import (
	"context"
	"log"
	"net/http"
	"strconv"
)

// A hunt has one of two modes. Bug hunt leaves out what can only end in a low, and records no
// low (agent/autoar_bug_hunt.go). Pentest records every weakness, as ARTEX does. A person can
// change it while the hunt runs: the planner has it from its next round on, a check from its
// start on, and a report of a low is judged by the mode of that moment.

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
