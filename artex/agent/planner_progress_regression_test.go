package agent

import (
	"context"
	"encoding/json"
	"errors"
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
	p.SetRunTimeout(2 * time.Second) // the database work before the first call must fit in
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
