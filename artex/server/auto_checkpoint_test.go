package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// Every way an intent ends exhausted leaves a checkpoint when the worker recorded
// none, and a run that lost its claim writes nothing.
func TestExhaustedIntentLeavesAnAutomaticCheckpoint(t *testing.T) {
	repeat := func(command string, n int) []string {
		var out []string
		for range n {
			out = append(out, command)
		}
		return out
	}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"invalid peer certificate"}`))
	}))
	t.Cleanup(target.Close)
	for name, tc := range map[string]struct {
		commands  []string
		maxTurns  int
		timeout   time.Duration
		turbo     bool
		loseClaim bool
		settle    bool
		state     string
		stop      string // "" = no checkpoint
	}{
		"turn limit":      {commands: []string{"echo data > loot.txt", "echo two", "echo three", "echo four"}, maxTurns: 2, state: "exhausted", stop: "turn limit"},
		"time limit":      {commands: []string{"echo data > loot.txt", "sleep 30"}, timeout: 5 * time.Second, state: "exhausted", stop: "time limit"},
		"no result":       {commands: []string{"echo data > loot.txt"}, state: "exhausted", stop: "without recording any result"},
		"sweep loop":      {commands: append([]string{"echo data > loot.txt"}, sweepLoopCommands(target.URL)...), turbo: true, state: "exhausted", stop: "sweeping values"},
		"poll loop":       {commands: []string{"echo data > loot.txt", "cat loot.txt", "sleep 0", "cat loot.txt", "sleep 0", "cat loot.txt", "sleep 0", "cat loot.txt"}, turbo: true, state: "exhausted", stop: "polling"},
		"failure loop":    {commands: append([]string{"echo data > loot.txt"}, repeat("cat /missing-file", 4)...), turbo: true, state: "exhausted", stop: "same tool failure"},
		"task settlement": {commands: []string{"echo data > loot.txt", "sleep 30"}, settle: true, state: "exhausted", stop: "task was ending"},
		"lost claim":      {commands: []string{"echo data > loot.txt"}, loseClaim: true, state: "running"},
		"nothing done":    {state: "exhausted"},
	} {
		t.Run(name, func(t *testing.T) {
			if name == "sweep loop" {
				t.Setenv("ARTEX_GATE_CONSTANT_STRICT", "1") // without it a sweep ends no run in Turbo mode
			}
			f := newTargetScopeFixture(t)
			task := f.newTask(t)
			task.turbo.Store(tc.turbo)
			intentID, err := task.Store.AddIntent(map[string]any{"summary": "Probe the form"}, 5, nil, "planner")
			if err != nil {
				t.Fatal(err)
			}
			token, err := task.Store.ClaimIntentToken(intentID, "work#1")
			if err != nil || token == "" {
				t.Fatalf("claim: token=%q err=%v", token, err)
			}
			if tc.loseClaim {
				token = "superseded-" + token
			}
			intent, err := task.Store.GetNode(intentID)
			if err != nil || intent == nil {
				t.Fatalf("intent=%v err=%v", intent, err)
			}
			if tc.maxTurns == 0 {
				tc.maxTurns = 20
			}
			worker := agent.NewWorker(&bashScriptProvider{commands: tc.commands}, "test-model", f.m.dir, nil, 0, tc.maxTurns)
			worker.SetRunTimeout(tc.timeout)
			if !f.e.beginTaskOperation(task.ID) {
				t.Fatal("beginTaskOperation failed")
			}
			finished := make(chan struct{})
			go func() {
				defer close(finished)
				defer f.e.decInflight(task.ID)
				f.e.runIntent(context.Background(), task, "work#1", worker, intent, token, time.Now(), "", "")
			}()
			if tc.settle {
				waitUntil(t, "the second command", func() bool {
					acts, _, _ := task.Store.ActivityList(&intentID, 0, 100)
					for _, a := range acts {
						if a.Kind == "tool_use" && strings.Contains(a.Summary, "sleep 30") {
							return true
						}
					}
					return false
				})
				f.e.cancelExec(task.ID, agent.AbortSettleDrainTimeout)
			}
			<-finished

			if intent, err = task.Store.GetNode(intentID); err != nil || intent.State != tc.state {
				t.Fatalf("intent state=%v err=%v, want %s", intent, err, tc.state)
			}
			ids, err := task.Store.FactsYielded(intentID)
			if err != nil {
				t.Fatal(err)
			}
			// A sweep is also recorded as a gate_constant fact of the intent.
			ids = slices.DeleteFunc(ids, func(id int64) bool {
				n, err := task.Store.GetNode(id)
				var p struct{ Subtype string }
				return err == nil && json.Unmarshal(n.Payload, &p) == nil && p.Subtype == db.FactSubtypeGateConstant
			})
			if tc.stop == "" {
				if len(ids) != 0 {
					t.Fatalf("facts=%v, want none", ids)
				}
				return
			}
			if len(ids) != 1 {
				t.Fatalf("facts=%v, want one checkpoint", ids)
			}
			fact, err := task.Store.GetNode(ids[0])
			if err != nil || fact == nil || fact.Kind != db.KindFact {
				t.Fatalf("fact=%v err=%v", fact, err)
			}
			var p struct{ Outcome, Checkpoint string }
			if err := json.Unmarshal(fact.Payload, &p); err != nil {
				t.Fatal(err)
			}
			if stop, _, _ := strings.Cut(p.Checkpoint, "\n"); p.Outcome != "incomplete" || !strings.Contains(stop, tc.stop) ||
				!strings.Contains(p.Checkpoint, "loot.txt (5 bytes)") || !strings.Contains(p.Checkpoint, "- Bash: ") {
				t.Fatalf("outcome=%q checkpoint:\n%s", p.Outcome, p.Checkpoint)
			}
		})
	}
}
