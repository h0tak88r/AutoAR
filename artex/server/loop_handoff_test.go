package server

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// bashScriptProvider is a worker model that asks for one Bash command per turn
// and finishes when it runs out of commands.
type bashScriptProvider struct {
	commands []string
	turn     atomic.Int64
}

func (p *bashScriptProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	events := []llm.StreamEvent{{Type: llm.SETextDelta, Text: "done"}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}}
	if n := int(p.turn.Add(1)); n <= len(p.commands) {
		input, _ := json.Marshal(map[string]string{"command": p.commands[n-1]})
		events = []llm.StreamEvent{
			{Type: llm.SEToolUseStart, ToolID: fmt.Sprintf("call-%d", n), ToolName: "Bash"},
			{Type: llm.SEToolInputJSON, Text: string(input)},
			{Type: llm.SEMessageDelta, StopReason: "tool_use"},
		}
	}
	return func(yield func(llm.StreamEvent, error) bool) {
		for _, event := range events {
			if !yield(event, nil) {
				return
			}
		}
	}
}

func (p *bashScriptProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return accumulateStreamForTest(ctx, p.Stream, req)
}

// sweepLoopCommands probe one route with a different header value each time.
func sweepLoopCommands(target string) []string {
	var out []string
	for i := range 10 {
		out = append(out, fmt.Sprintf("curl -s -i -H 'X-Peer: peer-%d' %s/api/v1/deploy", i, target))
	}
	return out
}

// pollLoopCommands repeat one read-only request with a wait in between.
func pollLoopCommands(target string) []string {
	poll := "curl -s " + target + "/api/v1/estate"
	return []string{poll, "sleep 0", poll, "sleep 0", poll, "sleep 0", poll}
}

// runLoopingIntent runs one claimed intent whose worker executes commands
// against a target that always gives the same answer. With loseClaim the run
// carries a token that is not the intent's current one, as after a takeover.
// It returns the intent, its state and whether the operator was asked for input.
func (f *targetScopeFixture) runLoopingIntent(t *testing.T, task *Task, commands func(target string) []string, loseClaim bool) (intentID int64, state string, asked bool) {
	t.Helper()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"invalid peer certificate"}`))
	}))
	t.Cleanup(target.Close)

	intentID, err := task.Store.AddIntent(map[string]any{"summary": "Probe " + target.URL}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	token, err := task.Store.ClaimIntentToken(intentID, "work#1")
	if err != nil || token == "" {
		t.Fatalf("claim: token=%q err=%v", token, err)
	}
	if loseClaim {
		token = "superseded-" + token
	}
	intent, err := task.Store.GetNode(intentID)
	if err != nil || intent == nil {
		t.Fatalf("intent=%v err=%v", intent, err)
	}
	worker := agent.NewWorker(&bashScriptProvider{commands: commands(target.URL)}, "test-model", f.m.dir, nil, 0, 20)
	if !f.e.beginTaskOperation(task.ID) {
		t.Fatal("beginTaskOperation failed")
	}
	f.e.runIntent(context.Background(), task, "work#1", worker, intent, token, time.Now(), "", "")
	f.e.decInflight(task.ID)

	if intent, err = task.Store.GetNode(intentID); err != nil || intent == nil {
		t.Fatalf("intent=%v err=%v", intent, err)
	}
	acts, _, err := task.Store.ActivityList(&intentID, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range acts {
		asked = asked || strings.Contains(a.Summary, "OPERATOR INPUT REQUESTED:")
	}
	return intentID, intent.State, asked
}

// wakePlanner wakes a running planner loop and returns once a round has looked at
// the task, as a heartbeat does every few minutes.
func wakePlanner(t *testing.T, f *targetScopeFixture, task *Task, intentID int64) {
	t.Helper()
	// A round discards the triggers before it decides whether the task is
	// finished, and rounds do not overlap: when the second one has discarded
	// its trigger, the first one has decided.
	for range 2 {
		task.NotifyDone(intentID)
		waitUntil(t, "a planner round", func() bool {
			task.trigMu.Lock()
			defer task.trigMu.Unlock()
			return len(task.pendingTriggers) == 0 || isTerminalStatus(f.m.TaskStatus(task.ID))
		})
	}
}

// An intent that waits for the operator keeps a task with no open goal open, on
// every planner wake-up: a done task would refuse the reply. Once the operator
// has answered or deleted the intent, the task settles done.
func TestPausedIntentKeepsTaskWithoutOpenGoalOpen(t *testing.T) {
	for name, tc := range map[string]struct {
		commands func(string) []string
		handler  func(*Server) http.HandlerFunc
		body     string
	}{
		"sweep loop, operator replies": {sweepLoopCommands,
			func(s *Server) http.HandlerFunc { return s.sendWorkerMessage }, `{"message":"use the new credentials","request_id":"reply-1"}`},
		"poll loop, operator deletes the intent": {pollLoopCommands,
			func(s *Server) http.HandlerFunc { return s.controlIntent }, `{"action":"cancel","reason":"not needed"}`},
	} {
		t.Run(name, func(t *testing.T) {
			f := newTargetScopeFixture(t)
			f.usePlanner(newScopeProbeProvider())
			task := f.newTaskWithMetGoal(t, db.TaskCreateOptions{})
			intentID, state, asked := f.runLoopingIntent(t, task, tc.commands, false)
			if state != "paused" || !asked {
				t.Fatalf("intent state=%q operator asked=%v, want a paused intent that asked the operator", state, asked)
			}
			f.runPlannerLoop(t, task)
			wakePlanner(t, f, task, intentID)
			if st := f.m.TaskStatus(task.ID); isTerminalStatus(st) {
				t.Fatalf("task settled %q while its paused intent waits for the operator", st)
			}

			req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(tc.body))
			req.SetPathValue("id", task.ID)
			req.SetPathValue("iid", fmt.Sprint(intentID))
			rec := httptest.NewRecorder()
			tc.handler(f.s)(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("operator request: HTTP %d: %s", rec.Code, rec.Body)
			}
			waitUntil(t, "the task to settle done", func() bool { return f.m.TaskStatus(task.ID) == "done" })
			waitUntil(t, "the run to finish", func() bool { return f.e.inflightCount(task.ID) == 0 })
		})
	}
}

// A run that lost its claim cannot pause the intent, so it must not tell the
// operator that the intent is paused and waiting for a reply.
func TestLoopHandoffAsksNothingAfterLostClaim(t *testing.T) {
	for name, commands := range map[string]func(string) []string{
		"sweep loop": sweepLoopCommands,
		"poll loop":  pollLoopCommands,
	} {
		t.Run(name, func(t *testing.T) {
			f := newTargetScopeFixture(t)
			task := f.newTask(t)
			// The same commands do end in a handoff while the claim is held.
			if _, state, asked := f.runLoopingIntent(t, task, commands, false); state != "paused" || !asked {
				t.Fatalf("held claim: state=%q operator asked=%v, want a paused intent that asked the operator", state, asked)
			}
			if _, state, asked := f.runLoopingIntent(t, task, commands, true); state != "running" || asked {
				t.Fatalf("lost claim: state=%q operator asked=%v, want the new claimer's running intent and no question", state, asked)
			}
		})
	}
}
