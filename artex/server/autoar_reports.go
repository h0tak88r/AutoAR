package server

import (
	"cmp"
	"fmt"
	"log"
	"net/http"
	"strings"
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
				s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("Tool trigger · %s · hunt#%d", e.Tool, e.TaskID), tr.ToolCallMessage+toolCallTriggerContext(e), e.TaskID, true, e.TaskDesc, e.TaskGoal)
			}
		}
	}
}

// questionMax bounds what AutoAR asks about one finding, in characters.
const questionMax = 600

// autoarFindingQuestion gives a running hunt a question of AutoAR about one of its findings:
// the check of the report misses a proof that only another request brings. A hunt that is
// paused or over is left alone.
func (s *Server) autoarFindingQuestion(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Finding  int64  `json:"finding"`
		Created  string `json:"created"`
		Question string `json:"question"`
	}
	if err := decode(w, r, &req); err != nil || strings.TrimSpace(req.Question) == "" {
		writeErr(w, 400, "bad json")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	f, err := pg.GetFinding(req.Finding)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var task int64
	if f != nil && f.TaskID != nil && f.NodeID != nil && f.CreatedAt.UTC().Format(time.RFC3339) == req.Created {
		task = *f.TaskID
	}
	t := s.linkedTask(w, r, task)
	if t == nil {
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "the task is being deleted")
		return
	}
	defer s.engine.decInflight(t.ID)
	if status := s.resolvedTaskStatus(t); isTerminalStatus(status) || status == "paused" || status == "queued" || !s.engine.Started(t.ID) || t.Store == nil {
		writeErr(w, 409, "the task does not run")
		return
	}
	// The answer reaches the report as a fact that names the finding (db.LaterProofs): no agent
	// but the report writer can add to the evidence of a finding, and it has run already.
	hint := fmt.Sprintf("AutoAR checked the report of finding %d (%s) and asks: %s "+
		"Look among the recorded requests first and send only what is missing. "+
		"Record the answer as a verified fact that begins with \"Answer to AutoAR's question about finding %d:\" and names the ids of the recorded requests. "+
		"AutoAR adds it to the report. Do not submit this finding again.",
		*f.NodeID, preview(cmp.Or(f.Name, f.VulnClass), 160), preview(req.Question, questionMax), *f.NodeID)
	if _, err := t.Store.AddNode(db.KindHint, map[string]any{"text": hint}, 0, "active", "human", nil); err != nil {
		log.Printf("[autoar] question about finding %d: %v", req.Finding, err)
		writeErr(w, 500, "the question could not be saved")
		return
	}
	t.NotifyHint("human", []string{hint})
	writeJSON(w, 200, map[string]any{"ok": true})
}
