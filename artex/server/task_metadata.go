package server

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

const (
	maxTaskNameRunes           = 200
	maxTaskMetadataRequestSize = 16 << 10
)

// updateTaskMetadata changes list-only task metadata. It intentionally does not
// touch lifecycle state, scheduling, or the task's immutable description/goal.
func (s *Server) updateTaskMetadata(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	t, ok := s.m.Task(taskID)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxTaskMetadataRequestSize)
	var request struct {
		Name          *string `json:"name"`
		Pinned        *bool   `json:"pinned"`
		PlanQuietMode *bool   `json:"plan_quiet_mode"`
		TargetGate    *bool   `json:"target_gate"`
		Turbo         *bool   `json:"turbo"`
		AutoOpenHosts *bool   `json:"auto_open_hosts"` // AutoAR
		BugHunt       *bool   `json:"bug_hunt"`        // AutoAR
		NoAccounts    *bool   `json:"no_accounts"`     // AutoAR
	}
	if err := decode(w, r, &request); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "request body too large")
		} else {
			writeErr(w, http.StatusBadRequest, err.Error())
		}
		return
	}
	if request.Name == nil && request.Pinned == nil && request.PlanQuietMode == nil && request.TargetGate == nil && request.Turbo == nil && request.AutoOpenHosts == nil && request.BugHunt == nil && request.NoAccounts == nil {
		writeErr(w, http.StatusBadRequest, "at least one of name, pinned, plan_quiet_mode, target_gate, turbo, auto_open_hosts, bug_hunt or no_accounts must be provided")
		return
	}
	if request.Name != nil {
		name := strings.TrimSpace(*request.Name)
		if name == "" {
			writeErr(w, http.StatusBadRequest, "task name cannot be empty")
			return
		}
		if utf8.RuneCountInString(name) > maxTaskNameRunes {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("task name must be at most %d characters", maxTaskNameRunes))
			return
		}
		request.Name = &name
	}
	if request.AutoOpenHosts != nil && !s.switchOpensHosts(w, r, t, *request.AutoOpenHosts) {
		return
	}
	if request.BugHunt != nil && !s.switchBugHunt(w, r, t, *request.BugHunt) {
		return
	}
	if request.NoAccounts != nil && !s.switchNoAccounts(w, r, t, *request.NoAccounts) {
		return
	}
	patch := db.TaskPatch{Name: request.Name, Pinned: request.Pinned, PlanQuietMode: request.PlanQuietMode, TargetGate: request.TargetGate, Turbo: request.Turbo}
	if patch.TargetGate != nil || patch.Turbo != nil {
		patch.ChangedBy = s.approver(r)
		patch.ClientIP = clientIP(r, s.trustedProxies)
	}
	task, err := s.m.UpdateTaskMetadata(taskID, patch)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if task == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	dto := taskDTO(task, s.resolvedTaskStatus(task))
	dto.AutoOpenHosts, dto.BugHunt, dto.NoAccounts = s.opensHosts(r.Context())[taskID], s.bugHunts(r.Context())[taskID], s.noAccountsHunts(r.Context())[taskID]
	writeJSON(w, http.StatusOK, dto)
}
