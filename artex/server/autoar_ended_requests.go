package server

import (
	"context"
	"log"
	"strconv"
)

// closeEndedRequests closes what the calls of ended checks still ask a person for: when a check
// ends, and once when the engine starts. Before that such a request stayed on the page for ever.
func (e *Engine) closeEndedRequests(t *Task) {
	hunt, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || e.m.interceptor == nil {
		return
	}
	ids, err := e.m.PG().EndedCallRequests(context.Background(), hunt)
	if err == nil && len(ids) > 0 {
		ids, err = e.m.interceptor.CloseEnded(ids)
	}
	if err != nil {
		log.Printf("[requests] task %s: the requests of ended checks: %v", t.ID, err)
	}
	if len(ids) > 0 {
		log.Printf("[requests] task %s: closed the requests %v, whose checks have ended", t.ID, ids)
	}
}
