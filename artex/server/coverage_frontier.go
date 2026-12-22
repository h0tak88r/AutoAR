package server

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// coverageFrontierOpen reports whether a coverage-mode task still has uncovered
// frontier cells or a capped candidate enumeration left cells out. Like the
// planner's own gate it first refreshes the frontier from the task's in-scope
// assets, so both read the same map; a failed refresh is an error because a
// stale map could read as covered. Goal-mode tasks report false without a
// query.
func (e *Engine) coverageFrontierOpen(t *Task) (bool, error) {
	as := e.m.assets
	if t.TaskMode != db.TaskModeCoverage || as == nil {
		return false, nil
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		return false, err
	}
	if _, _, err := as.RefreshFrontierFromTaskAssets(taskID); err != nil {
		return false, err
	}
	rep, err := as.CoverageFrontierSummary(taskID, 1)
	if err != nil {
		return false, err
	}
	return rep.BlockingOpenCountForDevice(sandbox.ADBDeviceConfigured()) > 0 || rep.CandidatesOmitted, nil
}

// taskCoverageFrontier returns the Active-SLAM coverage frontier report for a task.
func (s *Server) taskCoverageFrontier(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store not enabled")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	if _, _, err := as.RefreshFrontierFromTaskAssets(taskID); err != nil {
		log.Printf("[coverage] frontier refresh failed for task %d: %v", taskID, err)
	}
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 200 {
			limit = n
		}
	}
	rep, err := s.searchDB(r).Assets().CoverageFrontierSummary(taskID, limit)
	if err != nil {
		log.Printf("[coverage] frontier query failed for task %d: %v", taskID, err)
		writeErr(w, 500, "coverage frontier query failed")
		return
	}
	writeJSON(w, 200, rep)
}

type waiveCoverageFrontierReq struct {
	Cells  []db.FrontierKey `json:"cells"`
	Reason string           `json:"reason"`
}

// waiveTaskCoverageFrontier lets an authenticated operator waive open frontier
// cells (with a mandatory reason) so coverage-mode tasks can complete without
// probing intentionally skipped surfaces.
func (s *Server) waiveTaskCoverageFrontier(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store not enabled")
		return
	}
	var req waiveCoverageFrontierReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	updated, err := as.WaiveFrontierCells(taskID, req.Cells, req.Reason, s.approver(r))
	if err != nil {
		if errors.Is(err, db.ErrWaiverReasonRequired) || errors.Is(err, db.ErrFrontierInvalidInput) {
			writeErr(w, 400, err.Error())
			return
		}
		log.Printf("[coverage] frontier waiver failed for task %d: %v", taskID, err)
		writeErr(w, 500, "coverage frontier waiver failed")
		return
	}
	rep, err := s.searchDB(r).Assets().CoverageFrontierSummary(taskID, 50)
	if err != nil {
		log.Printf("[coverage] frontier summary failed after waiver for task %d: %v", taskID, err)
		writeErr(w, 500, "coverage frontier query failed")
		return
	}
	writeJSON(w, 200, map[string]any{
		"waived":   updated,
		"frontier": rep,
	})
}
