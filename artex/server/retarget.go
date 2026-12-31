package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// retargetCommittedError means the task was retargeted in PostgreSQL, but some
// intents on the old host may still be active. The retarget must not be undone.
type retargetCommittedError struct{ err error }

func (e *retargetCommittedError) Error() string {
	return "task retargeted; intents on the old host may still be active: " + e.err.Error()
}

func (e *retargetCommittedError) Unwrap() error { return e.err }

// RetargetTask updates a task when the operator provisions a fresh target
// instance with a new hostname/URL: updates tasks.goal, open goal payloads,
// constraints, and task_scope, kills running/open stale intents targeting
// oldHost, seeds the new URL, and wakes the planner. A failure to stop those
// intents returns the result together with a retargetCommittedError.
func (s *Server) RetargetTask(ctx context.Context, taskID, oldHost, newBaseURL string) (*db.RetargetResult, int, error) {
	t, ok := s.m.Task(taskID)
	if !ok {
		return nil, 0, fmt.Errorf("task %s not found", taskID)
	}
	idNum, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil {
		return nil, 0, err
	}
	res, err := s.m.pg.RetargetTask(ctx, idNum, oldHost, newBaseURL)
	if err != nil {
		return nil, 0, err
	}
	s.m.mu.Lock()
	t.setGoal(res.UpdatedGoal)
	s.m.mu.Unlock()

	// Kill running or open intents still targeting oldHost.
	staleCount, failedCount := 0, 0
	var staleErr, stopErr error
	if t.Store != nil {
		intents, err := t.Store.ActiveIntents()
		if err != nil {
			staleErr = fmt.Errorf("read active intents: %w", err)
		}
		for _, in := range intents {
			var p struct {
				Summary string `json:"summary"`
			}
			_ = json.Unmarshal(in.Payload, &p)
			if !db.MentionsHost(p.Summary, res.OldHost) {
				continue
			}
			stopped, err := t.Store.StopActiveIntent(in.ID)
			if s.engine != nil && (stopped || err != nil) {
				_ = s.engine.KillWork(in.ID) // no-op unless a worker is running it
			}
			if err != nil {
				if failedCount == 0 {
					stopErr = fmt.Errorf("stop intent %d: %w", in.ID, err)
				}
				failedCount++
			}
			if stopped {
				staleCount++
			}
		}
		if failedCount > 1 {
			stopErr = fmt.Errorf("%w (and %d more)", stopErr, failedCount-1)
		}
		staleErr = errors.Join(staleErr, stopErr)
	}
	s.seed(t, newBaseURL)
	if s.engine != nil {
		summary := fmt.Sprintf("Task retargeted from %s to %s (%d stale intent(s) stopped)", res.OldHost, res.NewHost, staleCount)
		if staleErr != nil {
			summary += "; other intents on the old host may still be active"
		}
		s.engine.emitActivity(t, db.Activity{
			Worker:  "system",
			Kind:    "text",
			Summary: summary,
		})
	}
	t.Notify()
	log.Printf("[retarget] task %s retargeted %s -> %s (stale_intents=%d)", taskID, res.OldHost, res.NewHost, staleCount)
	if staleErr != nil {
		log.Printf("[retarget] task %s: stop stale intents: %v", taskID, staleErr)
		return res, staleCount, &retargetCommittedError{err: staleErr}
	}
	return res, staleCount, nil
}

// retargetTaskHandler handles POST /api/tasks/{id}/retarget with JSON body
// {"old_host":"...","new_base_url":"https://..."}.
func (s *Server) retargetTaskHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := s.m.Task(id); !ok {
		writeErr(w, 404, "task not found")
		return
	}
	var req struct {
		OldHost    string `json:"old_host"`
		NewBaseURL string `json:"new_base_url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	oldHost := strings.TrimSpace(req.OldHost)
	newBaseURL := strings.TrimSpace(req.NewBaseURL)
	if oldHost == "" || newBaseURL == "" {
		writeErr(w, 400, "old_host and new_base_url are required")
		return
	}
	u, err := url.Parse(newBaseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		writeErr(w, 400, "new_base_url must be a valid http or https URL")
		return
	}
	if s.engine != nil {
		if !s.engine.beginTaskOperation(id) {
			writeErr(w, 409, "task is being deleted")
			return
		}
		defer s.engine.decInflight(id)
	}
	res, staleCount, err := s.RetargetTask(r.Context(), id, oldHost, newBaseURL)
	var committed *retargetCommittedError
	if err != nil && !errors.As(err, &committed) {
		writeErr(w, 400, err.Error())
		return
	}
	out := map[string]any{
		"task_id":       id,
		"old_host":      res.OldHost,
		"new_host":      res.NewHost,
		"updated_goal":  res.UpdatedGoal,
		"stale_intents": staleCount,
		"retargeted":    res,
	}
	if committed != nil {
		out["stale_intents_warning"] = committed.Error()
	}
	writeJSON(w, 200, out)
}
