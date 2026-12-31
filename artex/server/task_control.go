package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

const maxBatchControlIDs = 100

var errLocalPauseIncomplete = errors.New("pause is incomplete; retry pause before resuming")

type taskControlResult struct {
	ID     string `json:"id"`
	Paused bool   `json:"paused"`
	Queued bool   `json:"queued"`
	Status string `json:"status"`
}

type intentControlResult struct {
	ID      int64             `json:"id"`
	State   string            `json:"state"`
	Deleted *db.IntentCleanup `json:"deleted,omitempty"`
}

// parsedTaskID carries one requested batch id together with whether it parsed.
// Invalid ids are kept rather than dropped so the response can name them.
type parsedTaskID struct {
	id    string
	valid bool
}

// normalizeBatchTaskIDs trims, canonicalizes and de-duplicates the ids of one
// batch request while preserving the caller's order. Shared by every batch
// endpoint so they agree on what counts as a duplicate.
func normalizeBatchTaskIDs(raw []string) []parsedTaskID {
	seen := map[string]bool{}
	seenInvalid := map[string]bool{}
	taskIDs := make([]parsedTaskID, 0, len(raw))
	for _, item := range raw {
		trimmed := strings.TrimSpace(item)
		id, valid := canonicalTaskID(trimmed)
		if !valid {
			if seenInvalid[trimmed] {
				continue
			}
			seenInvalid[trimmed] = true
			taskIDs = append(taskIDs, parsedTaskID{id: trimmed})
			continue
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		taskIDs = append(taskIDs, parsedTaskID{id: id, valid: true})
	}
	return taskIDs
}

type batchControlItem struct {
	ID     string `json:"id"`
	OK     bool   `json:"ok"`
	Status string `json:"status,omitempty"`
	Queued bool   `json:"queued,omitempty"`
	Error  string `json:"error,omitempty"`
}

func (s *Server) resumeAdmissionMode(t *Task) string {
	if t == nil {
		return "resume"
	}
	lifecycle := t.lifecycleSnapshot()
	if lifecycle.QueueMode == "bootstrap" {
		return "bootstrap"
	}
	if lifecycle.FirstRunAt == 0 {
		goals, err := t.Store.ListByKind(db.KindGoal, 1)
		if err == nil && len(goals) == 0 {
			return "bootstrap"
		}
	}
	return "resume"
}

// Wait for an ongoing reap before taking the scheduler lock. The in-flight
// operation prevents a new reap while we wait for concMu. Deletion may have
// completed during either wait, so recheck both the handle and the barrier.
func (s *Server) lockTaskControl(t *Task, action string) (func(), error) {
	if !s.engine.beginTaskOperation(t.ID) {
		return nil, errors.New("task is being deleted")
	}
	// A pause must remain available even if the runner cannot report health.
	// Only freshly created IDs enter as bootstrap. They cannot have a
	// previous panel's marker, but still honor any local cleanup.
	_, pending := s.pendingReaps.Load(t.ID)
	if action != "pause" && (action != "bootstrap" || pending) {
		if err := s.checkSandboxCleanup(t.ID); err != nil {
			s.engine.decInflight(t.ID)
			return nil, err
		}
	}
	s.concMu.Lock()
	unlock := func() {
		s.engine.decInflight(t.ID)
		s.concMu.Unlock()
	}
	if current, ok := s.m.Task(t.ID); !ok || current != t || s.engine.IsDeleting(t.ID) {
		unlock()
		return nil, errors.New("task is being deleted")
	}
	return unlock, nil
}

// doneWithOpenGoal reports whether a completed task has open work again,
// for example a goal reopened when its sole proof was withdrawn after the
// completion committed. The completion is not undone automatically, but
// the operator Resume controls revive such a task through admission
// instead of refusing the terminal state. Other terminal states and a
// done task with every goal settled still refuse.
func (s *Server) doneWithOpenGoal(t *Task) bool {
	if t == nil || t.Store == nil || t.lifecycleSnapshot().Status != "done" {
		return false
	}
	open, err := t.Store.HasOpenGoal()
	return err == nil && open
}

// applyTaskControl is shared by the single and batch endpoints. Task resume is
// deliberately limited to paused tasks, plus a done task whose goal was
// reopened after completion; reruns and finding follow-ups use admitTask
// directly when they need to revive a terminal task.
func (s *Server) applyTaskControl(t *Task, action string) (taskControlResult, error) {
	return s.applyTaskControlWithCause(t, action, agent.AbortPausedByUser)
}

func (s *Server) applyTaskControlWithCause(t *Task, action string, pauseCause error) (taskControlResult, error) {
	return s.applyTaskControlWithCauseCheck(t, action, pauseCause, nil)
}

// applyTaskControlWithCauseCheck is applyTaskControlWithCause with an optional
// check executed after acquiring concMu and before any pause is authorized.
// Target-health uses it to revalidate its outage and execution generation at
// the final control boundary.
func (s *Server) applyTaskControlWithCauseCheck(t *Task, action string, pauseCause error, check func() error) (taskControlResult, error) {
	if t == nil {
		return taskControlResult{}, fmt.Errorf("task not found")
	}
	out := taskControlResult{ID: t.ID}
	switch action {
	case "pause":
		unlock, err := s.lockTaskControl(t, action)
		if err != nil {
			return out, err
		}
		defer unlock()
		if check != nil {
			if err := check(); err != nil {
				return out, err
			}
		}
		lifecycle := t.lifecycleSnapshot()
		if isTerminalStatus(lifecycle.Status) && !t.localPauseIncomplete {
			return out, fmt.Errorf("cannot pause a task in a terminal state")
		}
		takeOver := lifecycle.Paused && lifecycle.PauseReason == captureOffPause
		if lifecycle.Paused && !t.localPauseIncomplete && !takeOver {
			return out, fmt.Errorf("task is already paused")
		}
		wasQueued := lifecycle.Queued
		wasEnginePaused := s.engine.IsPaused(t.ID)
		if pauseCause == nil {
			pauseCause = agent.AbortPausedByUser
		}
		t.sandboxParkPending = false
		cleanupErr := s.engine.pause(t.ID, pauseCause)
		if cleanupErr != nil {
			t.localPauseIncomplete = true
		} else {
			// This cleanup also discharges any pending mirrored-stop
			// cleanup, including the retry after one failed. Superseding
			// the token keeps a delayed mirrored-stop callback from
			// killing processes of a later admission.
			t.supersedeMirroredStopCleanup()
		}
		if isTerminalStatus(lifecycle.Status) {
			// Only reachable as a cleanup retry after admission recorded
			// an incomplete local cleanup on a terminal task. There is
			// no pause state to persist; clearing the record is what
			// unblocks Resume.
			if cleanupErr != nil {
				return out, fmt.Errorf("retry pause to finish process cleanup: %w", cleanupErr)
			}
			t.localPauseIncomplete = false
			out.Status = lifecycle.Status
			return out, nil
		}
		var persistErr error
		if !lifecycle.Paused {
			persistErr = s.m.ApplyTaskPause(t.ID)
		} else if takeOver {
			persistErr = s.m.keepTaskPaused(t.ID)
		}
		if persistErr != nil {
			// A failed local cleanup keeps the pause in place until a retry
			// succeeds. A sandbox safety pause also keeps its engine barrier.
			if !t.localPauseIncomplete && !wasEnginePaused && !wasQueued && !errors.Is(pauseCause, agent.AbortSandboxUnavailable) {
				s.engine.Resume(t)
			}
			if t.localPauseIncomplete || errors.Is(pauseCause, agent.AbortSandboxUnavailable) {
				s.cancelTaskChat(t.ID, pauseCause)
			}
			return out, errors.Join(persistErr, cleanupErr)
		}
		// The pause is persisted. Cancel the independent chat turn as well.
		s.cancelTaskChat(t.ID, agent.AbortChatPausedWithTask)
		// A new pause starts a fresh idle-paused grace timer.
		s.clearPausedSandboxSeen(t.ID)
		out.Paused, out.Status = true, "paused"
		if cleanupErr != nil {
			return out, fmt.Errorf("task paused; retry pause to finish process cleanup: %w", cleanupErr)
		}
		t.localPauseIncomplete = false
		go s.reconcileConcurrency()
	case "resume":
		// Admission lifts the pause through Engine.Resume, or keeps it as the
		// queue barrier until the task is dequeued. Then the operator's resume
		// also clears the planner recovery state. A done task with a goal
		// reopened after completion revives through the same admission.
		//
		// Reconcile a persisted stop memory has not seen first: a queued
		// task paused only in the database is otherwise stranded, because
		// the planner gate returns on the local queue flag without reading
		// the row and admission refuses a task memory says is not paused.
		// Mirroring the pause (and running its cleanup) makes this Resume
		// recognize and clear it. A mirror error leaves the admission
		// checks below to refuse as before.
		if lifecycle := t.lifecycleSnapshot(); !lifecycle.Paused && t.Store != nil && !isTerminalStatus(lifecycle.Status) {
			if mirrored, err := s.engine.mirrorPersistedTaskState(context.Background(), t); err == nil && mirrored.applied && mirrored.cleanup {
				s.cleanupMirroredStop(context.Background(), t, mirrored.pause, mirrored.chatTurn, mirrored.token)
			}
		}
		admit := s.admitPausedTask
		if s.doneWithOpenGoal(t) {
			admit = s.admitDoneTaskWithOpenGoal
		}
		queued, err := admit(t)
		if err != nil {
			return out, err
		}
		if s.engine.beginTaskOperation(t.ID) {
			s.engine.ResumePlanning(t)
			s.engine.decInflight(t.ID)
		}
		out.Queued = queued
		out.Status = map[bool]string{true: "queued", false: "running"}[queued]
	case "resume_planning":
		// A paused task takes the full resume, which clears the planner
		// recovery state as well. A done task with a reopened goal takes
		// the same revival. Otherwise only planning is resumed.
		if t.lifecycleSnapshot().Paused || s.doneWithOpenGoal(t) {
			return s.applyTaskControlWithCause(t, "resume", pauseCause)
		}
		unlock, err := s.lockTaskControl(t, action)
		if err != nil {
			return out, err
		}
		defer unlock()
		lifecycle := t.lifecycleSnapshot()
		if isTerminalStatus(lifecycle.Status) {
			return out, fmt.Errorf("a terminal task cannot resume planning")
		}
		if t.localPauseIncomplete {
			return out, errLocalPauseIncomplete
		}
		if lifecycle.Paused {
			return out, fmt.Errorf("task was paused meanwhile, resume it instead")
		}
		// A queued task keeps its Engine pause: it is the admission barrier,
		// lifted when the task is dequeued.
		out.Queued = lifecycle.Queued || t.pendingQueueMode != ""
		if !out.Queued {
			s.engine.Resume(t)
		}
		s.engine.ResumePlanning(t)
		out.Status = map[bool]string{true: "queued", false: "running"}[out.Queued]
	default:
		return out, fmt.Errorf("action must be pause|resume|resume_planning")
	}
	slog.Info("[task] task state changed", "task_id", t.ID, "action", map[string]string{"pause": "paused", "resume": "resumed", "resume_planning": "planning resumed"}[action])
	return out, nil
}

// cleanupMirroredStop runs the operator-Pause cleanup for a stop mirrored
// from the persisted task row (#2035): cancel live execution contexts,
// kill task processes, and for a pause or terminal state cancel the chat
// turn the stop covered. It runs under concMu, the same lock as admission
// and operator Pause, and rechecks cleanup ownership there: if another
// path already discharged this cleanup and admitted a successor, this
// callback must not cancel the successor run. A cleanup failure is
// recorded in localPauseIncomplete so a later operator Pause retries it
// instead of returning "already paused", and admission stays refused
// until then.
//
// The concMu wait observes ctx cancellation. The planner gate calls this
// synchronously from the task goroutine, and StopTask cancels that context
// and then waits for the goroutine: an unconditional lock wait behind
// another task's admission database work would stall teardown on unrelated
// work. On cancellation the cleanup still runs, without concMu: a
// cancelled planner context means teardown owns the task (the delete
// barrier, or engine draining for shutdown, both refuse new admission
// through beginTaskOperation), so no successor run can be admitted while
// it runs, and the lifecycle and chat-turn identity checks below still
// guard every cancellation. Process and chat cleanup is therefore never
// abandoned to a teardown path that might not perform it.
func (s *Server) cleanupMirroredStop(ctx context.Context, t *Task, pause bool, chatTurn, token uint64) {
	if s.mirroredStopCleanupWaitCheckpoint != nil {
		s.mirroredStopCleanupWaitCheckpoint()
	}
	unlock, ok := lockMutexCtx(ctx, &s.concMu)
	if ok {
		defer unlock()
		// A failed queue write can discover a newer persisted stop. The
		// held execution already has a confirmed stop and cannot restart
		// before admission. A separate chat would still need cleanup.
		if s.engine.sandboxMode == sandbox.ModeRequired && t.pendingQueueMode != "" && !t.localPauseIncomplete &&
			token != 0 && t.mirroredStopCleanupPending.Load() == token && !s.isTaskChatBusy(t.ID) {
			t.pendingQueueMode = ""
			t.dischargeMirroredStopCleanup(token)
			if pause {
				s.clearPausedSandboxSeen(t.ID)
			}
			return
		}
	}
	s.cleanupMirroredStopLocked(t, pause, chatTurn, token)
}

// mirrorPersistedStop reconciles a persisted stop memory has not seen,
// then runs the mirrored-stop cleanup. reconcileConcurrency defers it
// until after concMu is released when automatic dequeue is rejected by a
// newer database pause: without the mirror the locally queued task is
// stranded outside Pause and Resume, because the planner gate returns on
// the local queue flag without reading the row. Running the persisted
// read (bounded by its read timeout) and the cleanup outside the
// scheduler lock keeps one task's slow read from delaying unrelated
// operator Pause and admission; only the cleanup itself re-acquires
// concMu, the same hold operator Pause runs its own cleanup under. The
// background context keeps the read bound independent of loop
// cancellation.
func (s *Server) mirrorPersistedStop(t *Task) {
	if t.Store == nil {
		return
	}
	mirrored, err := s.engine.mirrorPersistedTaskState(context.Background(), t)
	if err != nil || !mirrored.applied {
		return
	}
	if mirrored.cleanup {
		s.cleanupMirroredStop(context.Background(), t, mirrored.pause, mirrored.chatTurn, mirrored.token)
	}
}

// cleanupMirroredStopLocked is cleanupMirroredStop with concMu already held
// (or, on the cancellation path above, with teardown owning the task).
func (s *Server) cleanupMirroredStopLocked(t *Task, pause bool, chatTurn, token uint64) {
	// Ownership, not lifecycle generation, scopes this cleanup. Only a
	// path that discharged or superseded the cleanup (operator Pause, an
	// admission that ran Engine cleanup first) clears the token, so a
	// name or pin update in between does not discard the obligation, and
	// a callback arriving after Pause discharged it and Resume re-queued
	// the task cannot kill the successor admission's processes. That is
	// the process-level counterpart of the chat-turn identity check
	// below.
	if token != 0 && t.mirroredStopCleanupPending.Load() != token {
		return
	}
	lifecycle := t.lifecycleSnapshot()
	if !lifecycle.Paused && !lifecycle.Queued && !isTerminalStatus(lifecycle.Status) {
		t.dischargeMirroredStopCleanup(token)
		return
	}
	if err := s.engine.pause(t.ID, agent.AbortPersistedStop); err != nil {
		// Transfer this callback's reservation to the retry path under
		// concMu. A later mirror must keep its own cleanup token.
		t.localPauseIncomplete = true
		if s.engine.sandboxMode == sandbox.ModeRequired {
			t.sandboxParkPending = true
			t.dischargeMirroredStopCleanup(token)
		}
	} else {
		t.dischargeMirroredStopCleanup(token)
		if !lifecycle.Queued {
			// A genuine slot release: reconcile so a queued successor is
			// admitted without waiting for the next scheduler tick. A
			// task that remains queued gets no immediate reconcile: its
			// own admission may be the one that keeps being rejected
			// (an unresolved archive fence), and reconcile would retry
			// it, re-mirror the stop, clean up and reconcile again in a
			// tight loop. The scheduler tick drives that retry.
			defer func() { go s.reconcileConcurrency() }()
		}
	}
	// Cancel the chat only when the task is still paused or terminal and
	// the registered turn is the one this stop covered. A Resume that
	// moved the task into the FIFO queue leaves Queued=true and
	// Paused=false, and a turn accepted after that Resume must survive
	// this delayed cleanup; the turn identity check covers the same race
	// when a newer pause has since set Paused=true again.
	if (pause && lifecycle.Paused) || isTerminalStatus(lifecycle.Status) {
		s.cancelTaskChatTurn(t.ID, chatTurn, agent.AbortChatPausedWithTask)
	}
	if pause && lifecycle.Paused {
		// A new pause starts a fresh idle-paused grace timer.
		s.clearPausedSandboxSeen(t.ID)
	}
}

// intentSummaryOf extracts the summary from the intent payload so the deletion notification has a record before the intent node disappears (hard delete).
func intentSummaryOf(n *db.Node) string {
	if n == nil {
		return ""
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) == nil {
		if s, ok := p["summary"].(string); ok {
			return s
		}
	}
	return ""
}

func (s *Server) applyIntentControl(ctx context.Context, t *Task, iid int64, action, reason, mode string) (intentControlResult, error) {
	out := intentControlResult{ID: iid}
	node, err := t.Store.GetNode(iid)
	if err != nil {
		return out, err
	}
	if node == nil {
		if inherited, sourceErr := t.Store.GetNodeWithSources(iid); sourceErr == nil && inherited != nil && inherited.Inherited {
			return out, fmt.Errorf("inherited intents are read-only and cannot be controlled")
		}
		return out, fmt.Errorf("intent not found")
	}
	if node.Kind != db.KindIntent {
		return out, fmt.Errorf("node is not an intent")
	}
	switch action {
	case "pause", "pause_handoff":
		if node.State != "running" {
			return out, fmt.Errorf("only running intents can be paused")
		}
		var ctrlErr error
		if action == "pause_handoff" {
			ctrlErr = s.engine.ControlWorkWithCause(ctx, iid, "pause", agent.AbortOperatorHandoff)
		} else {
			ctrlErr = s.engine.ControlWork(ctx, iid, "pause")
		}
		if ctrlErr != nil {
			return out, ctrlErr
		}
		out.State = "paused"
	case "resume":
		if node.State != "paused" {
			return out, fmt.Errorf("only paused intents can be resumed")
		}
		changed, err := t.Store.CompareAndSetIntentState(iid, "paused", "open")
		if err != nil {
			return out, err
		}
		if !changed {
			return out, fmt.Errorf("%w: intent is no longer in the paused state", db.ErrIntentStateConflict)
		}
		t.Notify()
		out.State = "open"
	case "cancel":
		// Deletion supports two modes:
		//   soft (default, soft delete): the intent moves to state='deleted', the deletion
		//     reason goes into the delete_reason field; the intent node and all outputs/lineage are kept, and no extra fact is hung on the graph.
		//   hard (hard delete): physically deletes the intent and the exclusive descendants "supported only by it" (cascading to leaves),
		//     avoiding orphaned data; shared nodes, goals, registered tunnels, and the task root fact are kept.
		// Both modes use the cancelled trigger to inform the planner (intent content + deletion reason) so it can replan accordingly.
		if node.State != "running" && node.State != "paused" && node.State != "open" {
			return out, fmt.Errorf("only open/running/paused intents can be deleted")
		}
		reason = strings.TrimSpace(reason)
		if reason == "" {
			return out, fmt.Errorf("a deletion reason is required")
		}
		if node.State == "running" {
			if err := s.engine.ControlWork(ctx, iid, "cancel"); err != nil {
				return out, err
			}
		}
		summary := intentSummaryOf(node)
		if mode == "hard" {
			cleanup, err := t.Store.CancelIntent(iid)
			if err != nil {
				return out, err
			}
			s.cancelWorkerSide(t.ID, t.ExpID, iid)
			t.NotifyCancelled(iid, summary, reason)
			out.Deleted = &cleanup
			out.State = "" // node deleted; the frontend removes it from the list via Deleted
		} else {
			if _, err := t.Store.SoftDeleteIntent(iid, reason); err != nil {
				return out, err
			}
			s.cancelWorkerSide(t.ID, t.ExpID, iid)
			t.NotifyCancelled(iid, summary, reason)
			out.State = db.StateIntentDeleted
		}
	default:
		return out, fmt.Errorf("action must be pause|resume|cancel")
	}
	return out, nil
}

func (s *Server) controlTasksBatch(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	var req struct {
		TaskIDs []string `json:"task_ids"`
		Action  string   `json:"action"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if req.Action != "pause" && req.Action != "resume" {
		writeErr(w, 400, "action must be pause|resume")
		return
	}
	taskIDs := normalizeBatchTaskIDs(req.TaskIDs)
	if len(taskIDs) == 0 || len(taskIDs) > maxBatchControlIDs {
		writeErr(w, 400, fmt.Sprintf("task_ids count must be 1-%d", maxBatchControlIDs))
		return
	}
	items := make([]batchControlItem, 0, len(taskIDs))
	for _, parsed := range taskIDs {
		item := batchControlItem{ID: parsed.id}
		if !parsed.valid {
			item.Error = "bad task id"
			items = append(items, item)
			continue
		}
		t, ok := s.m.Task(parsed.id)
		if !ok {
			item.Error = "task not found"
			items = append(items, item)
			continue
		}
		result, err := s.applyTaskControl(t, req.Action)
		if err != nil {
			item.Error = err.Error()
		} else {
			item.OK, item.Status, item.Queued = true, result.Status, result.Queued
		}
		items = append(items, item)
	}
	writeJSON(w, 200, map[string]any{"items": items})
}
