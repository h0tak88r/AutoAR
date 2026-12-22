package server

import (
	"fmt"
	"log"
	"time"

	"github.com/Autumn-27/artex/db"
)

const (
	reportAgent   = "reporter"
	reportsMaxAge = 3 * 24 * time.Hour // of a finding whose report writer starts again
)

var reportsWait = 30 * time.Second // changed by tests

// reportsAgain starts the report writer once more for new findings that have no report.
// ARTEX starts it when a finding is recorded; a restart, a model outage or one failed model
// call ends that run for good. It is called after a restart, after an outage and at the end
// of a hunt.
func (s *Server) reportsAgain() {
	if s.m.pg == nil || !s.reportsMu.TryLock() {
		return // no database, or another call waits already
	}
	defer s.reportsMu.Unlock()
	for {
		// First this list, then who is at work: the scheduler queues a run before it marks
		// the call as seen, so no finding can fall between the two.
		calls, err := s.m.pg.CallsWithoutReport(s.ctx, time.Now().Add(-reportsMaxAge))
		if err != nil {
			log.Printf("[autoar] findings without a report: %v", err)
			return
		}
		if len(calls) == 0 {
			return
		}
		if !s.triggerBusy(reportAgent) {
			s.triggerReports(calls)
			return
		}
		if sleepCtx(s.ctx, reportsWait) {
			return
		}
	}
}

func (s *Server) triggerBusy(agentKey string) bool {
	s.queueMu.Lock()
	defer s.queueMu.Unlock()
	return s.triggerActive[agentKey] > 0 || len(s.triggerQ[agentKey]) > 0
}

// triggerReports does what the scheduler did for the calls (Scheduler.fireToolCalls).
func (s *Server) triggerReports(calls []db.TaskEvent) {
	triggers, err := s.m.pg.ListEnabledTriggers()
	if err != nil {
		log.Printf("[autoar] findings without a report: %v", err)
		return
	}
	for _, e := range calls {
		for _, tr := range activatedTriggers(triggers, e, func(tr *db.AgentTrigger) *time.Time { return tr.ToolCallEnabledAt }) {
			if tr.AgentKey == reportAgent && tr.OnToolCall && containsFold(tr.ToolNames, e.Tool) {
				log.Printf("[autoar] task %d: the report writer starts again for a finding without a report", e.TaskID)
				s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("Tool trigger · %s · task#%d", e.Tool, e.TaskID), tr.ToolCallMessage+toolCallTriggerContext(e), e.TaskID, true, e.TaskDesc, e.TaskGoal)
			}
		}
	}
}
