package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// Uses the real Planner and tool handlers; only the provider response is scripted.
type progressProbeProvider struct {
	calls    int
	response func(int, llm.CompletionRequest) (llm.Message, string, error)
}

func (p *progressProbeProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls++
	m, stop, err := p.response(p.calls, req)
	return m, stop, llm.Usage{}, err
}
func (p *progressProbeProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) { yield(llm.StreamEvent{}, context.Canceled) }
}
func progressText(s string) llm.Message {
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockText, Text: s}}}
}
func progressTool(name string, input any) llm.Message {
	raw, _ := json.Marshal(input)
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "progress-call", Name: name, Input: raw}}}
}
func progressFixture(t *testing.T, provider *progressProbeProvider) (*Planner, *db.ExplorationStore, int64) {
	t.Helper()
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("Offline planning regression: use only supplied fixture facts; no network or command execution.", "Produce the missing comparison from supplied fixture facts", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	s := d.Exploration(task.ExplorationID)
	if _, err = s.AddGoal(map[string]any{"text": "Produce the missing comparison from supplied fixture facts"}, "fixture"); err != nil {
		t.Fatal(err)
	}
	p := NewPlanner(provider, "fixture", t.TempDir(), nil, 100000, 4)
	p.SetNonStreaming(func() bool { return true })
	return p, s, task.ID
}

func TestPlannerProgressRejectsSilentEmptyRound(t *testing.T) {
	provider := &progressProbeProvider{response: func(int, llm.CompletionRequest) (llm.Message, string, error) {
		return progressText("I have planned the next steps."), "end_turn", nil
	}}
	p, s, id := progressFixture(t, provider)
	met, _, err := p.Plan(t.Context(), id, nil, s, "Produce the missing comparison from supplied fixture facts", nil, nil, nil)
	active, queryErr := s.HasRunnableOrRunningIntent()
	if queryErr != nil {
		t.Fatal(queryErr)
	}
	t.Logf("observed: met=%v active=%v provider_calls=%d error=%v", met, active, provider.calls, err)
	if met || active || err == nil {
		t.Fatal("unmet goal and empty queue must not be reported as a successful planning round")
	}
}

func TestPlannerProgressRecoversAndPersistsRealIntent(t *testing.T) {
	sawRecovery := false
	provider := &progressProbeProvider{response: func(call int, req llm.CompletionRequest) (llm.Message, string, error) {
		if call == 1 {
			return progressText("I will handle it later."), "end_turn", nil
		}
		if call == 2 {
			raw, _ := json.Marshal(req)
			sawRecovery = strings.Contains(string(raw), "previous round left no executable work")
			return progressTool("add_intent", map[string]any{"summary": "Compare the two supplied fixture observations and record missing fields"}), "tool_use", nil
		}
		return progressText("The comparison is queued."), "end_turn", nil
	}}
	p, s, id := progressFixture(t, provider)
	met, _, err := p.Plan(t.Context(), id, nil, s, "Produce the missing comparison", nil, nil, nil)
	if err != nil || met || !sawRecovery {
		t.Fatalf("met=%v recovery=%v err=%v", met, sawRecovery, err)
	}
	ready, err := s.ReadyFrontier(10)
	if err != nil || len(ready) != 1 {
		t.Fatalf("ready=%v err=%v", ready, err)
	}
	if won, err := s.ClaimIntent(ready[0].ID, "regression-worker"); err != nil || !won {
		t.Fatalf("claim=%v err=%v", won, err)
	}
	if err := s.SetIntentState(ready[0].ID, "done"); err != nil {
		t.Fatal(err)
	}
	open, err := s.HasOpenGoal()
	if err != nil || !open {
		t.Fatal("dispatch must not complete the goal", err)
	}
	state, err := s.PlanningProgress(t.Context())
	if err != nil || state.State != "active" {
		t.Fatal(state, err)
	}
}

func TestPlannerProgressExistingWorkDoesNotDuplicate(t *testing.T) {
	for _, state := range []string{"open", "running"} {
		t.Run(state, func(t *testing.T) {
			provider := &progressProbeProvider{response: func(int, llm.CompletionRequest) (llm.Message, string, error) {
				return progressText("Existing work is advancing the goal."), "end_turn", nil
			}}
			p, s, id := progressFixture(t, provider)
			intent, err := s.AddIntent(map[string]any{"summary": "existing comparison"}, 0, nil, "fixture")
			if err != nil {
				t.Fatal(err)
			}
			if state == "running" {
				if _, err = s.ClaimIntent(intent, "existing-worker"); err != nil {
					t.Fatal(err)
				}
			}
			met, _, err := p.Plan(t.Context(), id, nil, s, "comparison", nil, nil, nil)
			if err != nil || met || provider.calls != 1 {
				t.Fatalf("met=%v calls=%d err=%v", met, provider.calls, err)
			}
		})
	}
}

func TestPlannerProgressWaitReferencesAndRecovery(t *testing.T) {
	for _, kind := range []string{"future", "paused", "blocked_fact", "invented", "exhausted", "malformed_schedule"} {
		t.Run(kind, func(t *testing.T) {
			var ref int64
			provider := &progressProbeProvider{response: func(call int, _ llm.CompletionRequest) (llm.Message, string, error) {
				if call == 1 {
					return progressTool("report_planning_wait", map[string]any{"prerequisite_ids": []int64{ref}, "reason": "All remaining comparison work needs this existing prerequisite"}), "tool_use", nil
				}
				return progressText("Waiting for that prerequisite."), "end_turn", nil
			}}
			p, s, id := progressFixture(t, provider)
			var err error
			switch kind {
			case "future":
				ref, err = s.AddIntent(map[string]any{"summary": "scheduled fixture observation", "not_before": time.Now().Add(time.Hour).Format(time.RFC3339)}, 0, nil, "fixture")
			case "paused", "exhausted":
				ref, err = s.AddIntent(map[string]any{"summary": "existing fixture"}, 0, nil, "fixture")
				if err == nil {
					err = s.SetIntentState(ref, kind)
				}
			case "blocked_fact":
				ref, err = s.AddNode("fact", map[string]any{"summary": "Fixture B unavailable", "outcome": "blocked", "evidence": "fixture log: no B supplied", "revisit_condition": "operator provides fixture B"}, 0, "confirmed", "fixture", nil)
			case "invented":
				ref = 9223372036854770000
			case "malformed_schedule":
				ref, err = s.AddIntent(map[string]any{"summary": "bad imported schedule", "not_before": time.Now().Add(time.Hour).Format(time.RFC3339)}, 0, nil, "fixture")
				if err == nil {
					d := testDB(t)
					_, err = d.Exec(`UPDATE exploration_nodes SET payload=payload||'{"not_before":"bad","not_before_unix":"bad"}'::jsonb WHERE id=$1`, ref)
					d.Close()
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			met, _, err := p.Plan(t.Context(), id, nil, s, "comparison", nil, nil, nil)
			valid := kind == "future" || kind == "paused" || kind == "blocked_fact"
			progress, queryErr := s.PlanningProgress(t.Context())
			if queryErr != nil {
				t.Fatal(queryErr)
			}
			if met || (valid && (err != nil || progress.State != "waiting" || provider.calls != 2)) || (!valid && (err == nil || progress.State != "stalled")) {
				t.Fatalf("met=%v calls=%d state=%+v err=%v", met, provider.calls, progress, err)
			}
			if valid {
				allowed, err := s.PlanningAllowed(t.Context(), time.Now())
				if err != nil || allowed {
					t.Fatalf("wait was not held: %v %v", allowed, err)
				}
			}
		})
	}
}

func TestPlannerProgressBoundedAcrossRoundsAndNewEvidence(t *testing.T) {
	provider := &progressProbeProvider{response: func(int, llm.CompletionRequest) (llm.Message, string, error) {
		return progressText("No concrete next step."), "end_turn", nil
	}}
	p, s, id := progressFixture(t, provider)
	for range 3 {
		if _, _, err := p.Plan(t.Context(), id, nil, s, "comparison", nil, nil, nil); err == nil {
			t.Fatal("accepted empty round")
		}
	}
	state, err := s.PlanningProgress(t.Context())
	if err != nil || state.State != "needs_attention" || state.Failures != 3 || provider.calls != 6 {
		t.Fatal(state, provider.calls, err)
	}
	allowed, err := s.PlanningAllowed(t.Context(), time.Now().Add(24*time.Hour))
	if err != nil || allowed {
		t.Fatal("unchanged empty rounds must stop consuming model calls", allowed, err)
	}
	if _, err = s.AddNode("hint", map[string]any{"text": "Compare newly supplied fixture C"}, 0, "active", "user", nil); err != nil {
		t.Fatal(err)
	}
	allowed, err = s.PlanningAllowed(t.Context(), time.Now())
	if err != nil || !allowed {
		t.Fatal("new user input must restore planning", allowed, err)
	}
	if err = s.ResetPlanningProgress(t.Context()); err != nil {
		t.Fatal(err)
	}
	state, err = s.PlanningProgress(t.Context())
	if err != nil || state.State != "" {
		t.Fatal(state, err)
	}
}

func TestPlannerProgressRefusalNotRetried(t *testing.T) {
	provider := &progressProbeProvider{response: func(int, llm.CompletionRequest) (llm.Message, string, error) {
		return progressText("Request refused."), "content_filter", nil
	}}
	p, s, id := progressFixture(t, provider)
	_, _, err := p.Plan(t.Context(), id, nil, s, "comparison", nil, nil, nil)
	if err == nil || provider.calls != 1 {
		t.Fatal("provider refusal retried", provider.calls, err)
	}
	state, e := s.PlanningProgress(t.Context())
	if e != nil || state.State != "needs_attention" {
		t.Fatal(state, e)
	}
}

func TestPlannerProgressCancellationDoesNotRetryOrBlock(t *testing.T) {
	provider := &progressProbeProvider{response: func(int, llm.CompletionRequest) (llm.Message, string, error) {
		return llm.Message{}, "", context.Canceled
	}}
	p, s, id := progressFixture(t, provider)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, _, err := p.Plan(ctx, id, nil, s, "comparison", nil, nil, nil)
	if !errors.Is(err, context.Canceled) || provider.calls != 0 {
		t.Fatal(provider.calls, err)
	}
	state, e := s.PlanningProgress(t.Context())
	if e != nil || state.State != "" {
		t.Fatal(state, e)
	}
}

type progressDeadlineProvider struct{ calls int }

func (p *progressDeadlineProvider) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls++
	<-ctx.Done()
	return llm.Message{}, "", llm.Usage{}, ctx.Err()
}
func (p *progressDeadlineProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(y func(llm.StreamEvent, error) bool) { y(llm.StreamEvent{}, context.Canceled) }
}
func TestPlannerProgressRoundTimeoutSchedulesRecovery(t *testing.T) {
	stub := &progressProbeProvider{response: func(int, llm.CompletionRequest) (llm.Message, string, error) {
		return progressText("unused"), "end_turn", nil
	}}
	p, s, id := progressFixture(t, stub)
	deadlineProvider := &progressDeadlineProvider{}
	p.prov = deadlineProvider
	// The budget must outlive the round's own database work: a deadline shorter
	// than one planning snapshot expires before the provider is called, and the
	// test would then prove nothing about the provider-stall path. The provider
	// blocks until the deadline, so the expiry itself is deterministic.
	p.SetRunTimeout(2 * time.Second)
	p.settlementGrace = 50 * time.Millisecond
	_, _, err := p.Plan(t.Context(), id, nil, s, "comparison", nil, nil, nil)
	if !errors.Is(err, context.DeadlineExceeded) || deadlineProvider.calls != 1 {
		t.Fatal(deadlineProvider.calls, err)
	}
	state, err := s.PlanningProgress(t.Context())
	if err != nil || state.State != "retrying" || state.NextCheck == nil {
		t.Fatal(state, err)
	}
}

// A round that spends its run budget must not park the task in needs_attention
// without a timer: the stored row is retrying, and its next check is what wakes
// the engine. The harness only checks the wall-clock budget at a TOOL-turn
// boundary (norma harness/query.go: a text-only turn finishes as ReasonCompleted
// even after the deadline), so the round crosses the budget with a read-only tool
// call and ends with final text during settlement.
func TestPlannerProgressBudgetTimeoutRetriesWithNextCheck(t *testing.T) {
	var calls int
	slow := &progressProbeProvider{response: func(int, llm.CompletionRequest) (llm.Message, string, error) {
		calls++
		if calls == 1 {
			time.Sleep(150 * time.Millisecond) // runs past the 20 ms round budget
			return progressTool("list_goals", map[string]any{}), "tool_use", nil
		}
		return progressText("I reviewed the graph and have nothing to dispatch."), "end_turn", nil
	}}
	p, s, id := progressFixture(t, slow)
	p.SetRunTimeout(20 * time.Millisecond)
	met, _, err := p.Plan(t.Context(), id, nil, s, "Produce the missing comparison from supplied fixture facts", nil, nil, nil)
	if met {
		t.Fatal("a budget-ended round must not report the goal as met")
	}
	var empty *PlanningNoProgressError
	if !errors.As(err, &empty) || !empty.TimedOut {
		t.Fatalf("round error = %v, want a PlanningNoProgressError marked TimedOut", err)
	}
	progress, queryErr := s.PlanningProgress(t.Context())
	if queryErr != nil {
		t.Fatal(queryErr)
	}
	if progress.State != "retrying" || progress.NextCheck == nil {
		t.Fatalf("stored progress = %+v, want retrying with a next check", progress)
	}
	if ok, allowedErr := s.PlanningAllowed(t.Context(), time.Now()); allowedErr != nil || ok {
		t.Fatalf("planning allowed before the next check: ok=%v err=%v", ok, allowedErr)
	}
	if ok, allowedErr := s.PlanningAllowed(t.Context(), progress.NextCheck.Add(time.Second)); allowedErr != nil || !ok {
		t.Fatalf("planning not allowed at the next check: ok=%v err=%v", ok, allowedErr)
	}
}

func TestPlannerProgressToolFailureIsNotDispatch(t *testing.T) {
	sawFailure := false
	provider := &progressProbeProvider{response: func(call int, r llm.CompletionRequest) (llm.Message, string, error) {
		if call == 1 {
			return progressTool("add_intent", map[string]any{"intents": []any{map[string]any{"summary": ""}}}), "tool_use", nil
		}
		if call == 3 {
			raw, _ := json.Marshal(r)
			sawFailure = strings.Contains(string(raw), "summary must not be empty")
			return progressTool("add_intent", map[string]any{"summary": "Compare supplied records and record the missing evidence fields"}), "tool_use", nil
		}
		return progressText("Planning response ended."), "end_turn", nil
	}}
	p, s, id := progressFixture(t, provider)
	met, _, err := p.Plan(t.Context(), id, nil, s, "comparison", nil, nil, nil)
	n, e := s.CountReadyIntents()
	if err != nil || e != nil || met || n != 1 || !sawFailure {
		t.Fatal(met, n, sawFailure, err, e)
	}
}

func TestPlannerProgressPausedWorkVisibleBeyondRecentWindow(t *testing.T) {
	provider := &progressProbeProvider{response: func(int, llm.CompletionRequest) (llm.Message, string, error) {
		return progressText("unused"), "end_turn", nil
	}}
	_, s, _ := progressFixture(t, provider)
	paused, err := s.AddIntent(map[string]any{"summary": "human-paused direction"}, 0, nil, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	if err = s.SetIntentState(paused, "paused"); err != nil {
		t.Fatal(err)
	}
	for range 305 {
		id, err := s.AddIntent(map[string]any{"summary": "unrelated terminal direction"}, 0, nil, "fixture")
		if err != nil {
			t.Fatal(err)
		}
		if err = s.SetIntentState(id, "done"); err != nil {
			t.Fatal(err)
		}
	}
	overview := NewToolSet(s, "planner").graphOverviewData()
	data, err := json.Marshal(overview["paused_intents"])
	if err != nil {
		t.Fatal(err)
	}
	if overview["paused_intents_total"] != 1 || !strings.Contains(string(data), "human-paused direction") {
		t.Fatalf("paused work hidden: %v", overview["paused_intents"])
	}
}

// Proof-gate tests deliberately leave rejected goals with no work. The new
// scheduling error is expected, while all their evidence assertions still apply.
func isEmptyPlanningRound(err error) bool {
	var empty *PlanningNoProgressError
	return errors.As(err, &empty)
}

// A future time/window wait should be expressed as a delayed intent plus
// report_planning_wait, so no worker spins in sleep until its run budget expires.
func TestPlannerProgressSchedulesFutureIntentThenWaits(t *testing.T) {
	due1 := time.Now().Add(4 * time.Minute).UTC().Truncate(time.Second)
	due2 := due1.Add(4 * time.Minute)
	var (
		s           *db.ExplorationStore
		earliestID  int64
		firstReq    llm.CompletionRequest
		sawFirstReq bool
	)
	provider := &progressProbeProvider{response: func(call int, req llm.CompletionRequest) (llm.Message, string, error) {
		switch call {
		case 1:
			firstReq, sawFirstReq = req, true
			return progressTool("add_intent", map[string]any{
				"intents": []any{
					map[string]any{"summary": "fixture scheduled checkpoint one", "not_before": due1.Format(time.RFC3339)},
					map[string]any{"summary": "fixture scheduled checkpoint two", "not_before": due2.Format(time.RFC3339)},
				},
			}), "tool_use", nil
		case 2:
			nodes, err := s.ListByKind(db.KindIntent, 10)
			if err != nil {
				return llm.Message{}, "", err
			}
			if len(nodes) != 2 {
				return llm.Message{}, "", errors.New("scheduled intents were not created")
			}
			ids := make([]int64, 0, len(nodes))
			earliest := time.Time{}
			for _, n := range nodes {
				ids = append(ids, n.ID)
				var p struct {
					NotBefore string `json:"not_before"`
				}
				if err := json.Unmarshal(n.Payload, &p); err != nil {
					return llm.Message{}, "", err
				}
				due, err := time.Parse(time.RFC3339Nano, p.NotBefore)
				if err != nil {
					return llm.Message{}, "", err
				}
				if earliest.IsZero() || due.Before(earliest) {
					earliest = due
					earliestID = n.ID
				}
			}
			return progressTool("report_planning_wait", map[string]any{
				"prerequisite_ids": ids,
				"reason":           "All remaining comparison work is scheduled for a future window",
			}), "tool_use", nil
		default:
			return progressText("Waiting for the scheduled work."), "end_turn", nil
		}
	}}
	p, store, id := progressFixture(t, provider)
	s = store
	met, _, err := p.Plan(t.Context(), id, nil, s, "Produce the missing comparison", nil, nil, nil)
	if err != nil || met {
		t.Fatalf("met=%v err=%v", met, err)
	}
	if !sawFirstReq {
		t.Fatal("provider did not capture the first planning request")
	}
	if sys := strings.Join(firstReq.System, "\n"); !strings.Contains(sys, "Never encode waiting as worker sleep") {
		t.Fatal("rendered planner prompt is missing the scheduled-wait guidance")
	}
	descs := map[string]string{}
	var schemaJSON strings.Builder
	for _, tool := range firstReq.Tools {
		descs[tool.Name] = tool.Description
		if b, err := json.Marshal(tool.InputSchema); err == nil {
			schemaJSON.Write(b)
		}
	}
	if !strings.Contains(descs["add_intent"], "Future-scheduled work") ||
		!strings.Contains(descs["add_intent"], "existing matching future intent") {
		t.Fatalf("rendered add_intent description is missing scheduled-wait guidance: %q", descs["add_intent"])
	}
	if !strings.Contains(descs["report_planning_wait"], "existing matching future intent") ||
		!strings.Contains(descs["report_planning_wait"], "no ready or running work remains") {
		t.Fatalf("rendered report_planning_wait description is missing wait guidance: %q", descs["report_planning_wait"])
	}
	if !strings.Contains(schemaJSON.String(), "existing matching future intent") {
		t.Fatalf("rendered tool schema is missing not_before wait guidance: %s", schemaJSON.String())
	}
	progress, err := s.PlanningProgress(t.Context())
	if err != nil || progress.State != "waiting" || progress.NextCheck == nil {
		t.Fatalf("progress=%+v err=%v, want a scheduled waiting state", progress, err)
	}
	if progress.NextCheck.Before(due1.Add(-time.Microsecond)) || progress.NextCheck.After(due1.Add(time.Microsecond)) {
		t.Fatalf("next_check=%v, want earliest scheduled due %v", progress.NextCheck, due1)
	}
	ready, err := s.ReadyFrontier(10)
	if err != nil || len(ready) != 0 {
		t.Fatalf("delayed intent became ready before its not_before: ready=%v err=%v", ready, err)
	}
	if allowed, err := s.PlanningAllowed(t.Context(), due1.Add(-time.Second)); err != nil || allowed {
		t.Fatalf("planner allowed before earliest due: allowed=%v err=%v", allowed, err)
	}
	if allowed, err := s.PlanningAllowed(t.Context(), due1.Add(time.Second)); err != nil || !allowed {
		t.Fatalf("planner not allowed at earliest due: allowed=%v err=%v", allowed, err)
	}
	// Make the earliest scheduled intent due, then plan another round: it must
	// become ready and the later scheduled intent must stay hidden.
	d := testDB(t)
	if _, err := d.Exec(`UPDATE exploration_nodes SET payload=jsonb_set(payload,'{not_before_unix}',to_jsonb(extract(epoch FROM now())-1)) WHERE id=$1`, earliestID); err != nil {
		d.Close()
		t.Fatal(err)
	}
	d.Close()
	ready, err = s.ReadyFrontier(10)
	if err != nil || len(ready) != 1 || ready[0].ID != earliestID {
		t.Fatalf("ready=%v err=%v, want only the earliest scheduled intent %d", ready, err, earliestID)
	}
	met, _, err = p.Plan(t.Context(), id, nil, s, "Produce the missing comparison", nil, nil, nil)
	if err != nil || met {
		t.Fatalf("second round failed while scheduled work became ready: met=%v err=%v", met, err)
	}
	if progress, err := s.PlanningProgress(t.Context()); err != nil || progress.State != "active" {
		t.Fatalf("progress=%+v err=%v, want active after ready work appeared", progress, err)
	}
}

// Even if the planner tries to register a wait for a scheduled future intent,
// existing ready work must keep the round active instead of parking the task.
func TestPlannerProgressWaitIgnoredWhenReadyWorkExists(t *testing.T) {
	var futureID int64
	provider := &progressProbeProvider{response: func(call int, _ llm.CompletionRequest) (llm.Message, string, error) {
		if call == 1 {
			return progressTool("report_planning_wait", map[string]any{
				"prerequisite_ids": []int64{futureID},
				"reason":           "The future work is scheduled but another direction is ready now",
			}), "tool_use", nil
		}
		return progressText("Continue the ready work."), "end_turn", nil
	}}
	p, s, id := progressFixture(t, provider)
	var err error
	futureID, err = s.AddIntent(map[string]any{
		"summary":    "future scheduled fixture",
		"not_before": time.Now().Add(time.Hour).Format(time.RFC3339),
	}, 0, nil, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	readyID, err := s.AddIntent(map[string]any{"summary": "ready fixture direction"}, 0, nil, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	met, _, err := p.Plan(t.Context(), id, nil, s, "Produce the missing comparison", nil, nil, nil)
	if err != nil || met {
		t.Fatalf("met=%v err=%v", met, err)
	}
	progress, err := s.PlanningProgress(t.Context())
	if err != nil || progress.State != "active" {
		t.Fatalf("progress=%+v err=%v, ready work must keep the planner active", progress, err)
	}
	ready, err := s.ReadyFrontier(10)
	if err != nil || len(ready) != 1 || ready[0].ID != readyID {
		t.Fatalf("ready=%v err=%v, want the ready intent %d", ready, err, readyID)
	}
	if allowed, err := s.PlanningAllowed(t.Context(), time.Now()); err != nil || !allowed {
		t.Fatalf("planner was parked despite ready work: allowed=%v err=%v", allowed, err)
	}
}

func TestPlannerWaitCandidatesOverviewAndStructuredError(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("wait_candidates", "g", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	s := d.Exploration(task.ExplorationID)
	paused, err := s.AddIntent(map[string]any{"summary": "paused prerequisite"}, 0, nil, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetIntentState(paused, "paused"); err != nil {
		t.Fatal(err)
	}
	done, err := s.AddIntent(map[string]any{"summary": "finished prerequisite"}, 0, nil, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetIntentState(done, "done"); err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(s, "planner")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	ov := ts.graphOverviewDataFor(t.Context(), true)
	cands, ok := ov["wait_candidates"].([]db.PlanningWaitCandidate)
	if !ok || len(cands) != 1 || cands[0].NodeID != paused || cands[0].ReasonCode != "PAUSED" {
		t.Fatalf("wait_candidates = %#v", ov["wait_candidates"])
	}
	if more, ok := ov["wait_candidates_has_more"].(bool); !ok || more {
		t.Fatal("expected an explicit false has_more on one candidate")
	}
	if _, ok := compactPlannerControlOverview(ov)["wait_candidates"]; !ok {
		t.Fatal("compact view lost the prerequisite list")
	}
	if _, ok := ts.graphOverviewDataFor(t.Context(), false)["wait_candidates"]; ok {
		t.Fatal("non-planning overview exposed wait candidates")
	}
	main := NewToolSet(s, "human")
	main.SetTaskID(task.ID)
	found := false
	for _, tool := range main.MainAgentTools() {
		if tool.Name() == "graph_overview" {
			found = true
			r := callGuardTool(t, tool, `{}`)
			var fields map[string]json.RawMessage
			if err := json.Unmarshal([]byte(r.Flatten()), &fields); r.IsError || err != nil || len(fields) == 0 {
				t.Fatalf("invalid main overview: isError=%v, err=%v", r.IsError, err)
			}
			for _, key := range []string{"wait_candidates", "wait_candidates_has_more", "wait_candidates_error"} {
				if _, present := fields[key]; present {
					t.Errorf("main overview included %s", key)
				}
			}
		}
	}
	if !found {
		t.Fatal("main session missing graph_overview")
	}
	res := callGuardTool(t, ts.reportPlanningWait(), fmt.Sprintf(`{"prerequisite_ids":[%d],"reason":"waiting on finished work"}`, done))
	out := res.Flatten()
	want := fmt.Sprintf("WAIT_INVALID id=%d kind=intent state=done reason=ALREADY_FINISHED", done)
	if !res.IsError || !strings.Contains(out, want) || !strings.Contains(out, "wait_candidates") {
		t.Fatalf("structured wait error = isErr=%v %q", res.IsError, out)
	}
	if _, err := s.AddIntent(map[string]any{"summary": "ready"}, 0, nil, "fixture"); err != nil {
		t.Fatal(err)
	}
	if _, ok := ts.graphOverviewDataFor(t.Context(), true)["wait_candidates"]; ok {
		t.Fatal("overview retained wait candidates after work became ready")
	}
}

func TestReportPlanningWaitHintRequiresInvalidPrerequisite(t *testing.T) {
	d := testDB(t)
	ts := NewToolSet(d.Exploration(1), "planner")
	tool := ts.reportPlanningWait()
	check := func(ctx context.Context, input, want string) {
		t.Helper()
		res, err := tool.Call(ctx, json.RawMessage(input), nil)
		out := res.Flatten()
		if err != nil || !res.IsError || !strings.Contains(out, want) || strings.Contains(out, "wait_candidates") || strings.Contains(out, "graph_overview") {
			t.Errorf("expected %q without a candidate hint, got %q (err=%v)", want, out, err)
		}
	}
	const input = `{"prerequisite_ids":[1],"reason":"fixture"}`
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	check(ctx, input, "context canceled")
	expired, stop := context.WithDeadline(t.Context(), time.Unix(1, 0))
	defer stop()
	check(expired, input, "context deadline exceeded")
	check(t.Context(), `{"prerequisite_ids":[1],"reason":" "}`, "waiting needs a reason")
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	check(t.Context(), input, "database is closed")
	if ts.planningOutcome.get() != nil {
		t.Fatal("failed validation recorded a wait")
	}
}

func TestReportPlanningWaitDescriptionUpgradePreservesCustom(t *testing.T) {
	t.Parallel()
	base := NewToolSet(nil, "planner").reportPlanningWait()
	legacy := DecorateTool(base, legacyReportPlanningWaitDescription, nil)
	if !strings.Contains(legacy.Description(), "wait_candidates") {
		t.Fatalf("legacy default description was not upgraded: %q", legacy.Description())
	}
	custom := DecorateTool(base, "Operator custom waiting guidance", nil)
	if custom.Description() != "Operator custom waiting guidance" {
		t.Fatalf("custom description lost: %q", custom.Description())
	}
}
