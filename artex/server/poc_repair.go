package server

import (
	"context"
	"log"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// This file connects the repair contexts of a failed confirmation
// (agent/poc_repair.go) with the running workers: each run gets a counter, and the
// evidence check of a report, which runs later in the reporter's conversation,
// tells the worker that found the defect when its proof does not carry the claim.

// withPocRepairs gives the run of an intent its counter, which the reruns of the
// run and the evidence check share.
func (e *Engine) withPocRepairs(ctx context.Context, intentID int64) context.Context {
	ctx, repairs := agent.WithPocRepairs(ctx)
	e.workMu.Lock()
	defer e.workMu.Unlock()
	if run := e.work[intentID]; run != nil {
		run.repairs = repairs
	}
	return ctx
}

func (e *Engine) pocRepairs(intentID int64) *agent.PocRepairs {
	e.workMu.Lock()
	defer e.workMu.Unlock()
	if run := e.work[intentID]; run != nil {
		return run.repairs
	}
	return nil
}

// steerPocRepair explains a failed evidence check to the worker that yielded the
// finding, while it still runs. The report and its status are saved already.
func (s *Server) steerPocRepair(ctx context.Context, finding *db.DBFinding, status, note string) {
	if status != db.VerificationUnverified || finding.TaskID == nil || finding.NodeID == nil {
		return
	}
	// Any other note is about the bookkeeping of the report, which the worker cannot change.
	refuted := strings.HasPrefix(note, "CORS proof validation failed")
	if !refuted && !strings.HasPrefix(note, "quote not found in bound evidence") {
		return
	}
	task := s.m.ResolveTask(strconv.FormatInt(*finding.TaskID, 10))
	if task == nil {
		return
	}
	intents, err := task.Store.FindingIntents()
	if err != nil {
		log.Printf("[repair] task %s: cannot read the intent of finding %d: %v", task.ID, finding.ID, err)
		return
	}
	intentID := intents[*finding.NodeID]
	repairs := s.engine.pocRepairs(intentID)
	if repairs == nil {
		return
	}
	bound, err := s.m.pg.GetFindingTraffic(ctx, finding.ID)
	if err != nil {
		log.Printf("[repair] task %s: cannot read the traffic of finding %d: %v", task.ID, finding.ID, err)
		return
	}
	text := repairs.ExplainReport(ctx, s.evidenceStore(), finding, *finding.NodeID, bound, refuted)
	if text == "" {
		return
	}
	if err := s.engine.SteerWork(intentID, text); err != nil {
		log.Printf("[repair] task %s: %v", task.ID, err) // it ended meanwhile
	}
}
