package agent

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// These use the real Planner and tool handlers with a scripted provider, and
// need PostgreSQL (ARTEX_PG_DSN); they skip without it.

// retryBackoff is the schedule after the 1st, 2nd and 3rd provider failure.
var retryBackoff = []time.Duration{30 * time.Second, 5 * time.Minute, 30 * time.Minute}

// nextCheckAfter reports whether a stored next_check is wait after the failure
// time, which Plan takes between before and after. PostgreSQL keeps
// microseconds, so the bounds allow one.
func nextCheckAfter(p db.PlanningProgress, before, after time.Time, wait time.Duration) bool {
	return p.NextCheck != nil &&
		!p.NextCheck.Before(before.Add(wait-time.Microsecond)) &&
		!p.NextCheck.After(after.Add(wait+time.Microsecond))
}

// A persistent provider error is a failed round like an empty one: the
// retry budget is bounded and the counter is not reset by each retrying save.
// The waits grow, 30 s, 5 min, then 30 min, and the failure after the 30 min
// wait reaches needs_attention: four provider attempts in all. The loop
// stands in for the engine: it plans only when PlanningAllowed says so, with
// the clock moved to each stored next_check.
func TestPlannerProgressPersistentProviderErrorIsBounded(t *testing.T) {
	provider := &progressProbeProvider{response: func(int, llm.CompletionRequest) (llm.Message, string, error) {
		return llm.Message{}, "", errors.New("synthetic provider outage: HTTP 503")
	}}
	p, s, id := progressFixture(t, provider)
	rounds := 0
	callsPerRound := 0
	var waits []time.Duration
	for now := time.Now(); rounds < 20; {
		allowed, err := s.PlanningAllowed(t.Context(), now)
		if err != nil {
			t.Fatal(err)
		}
		if !allowed {
			break
		}
		rounds++
		before := provider.calls
		start := time.Now()
		if _, _, err := p.Plan(t.Context(), id, nil, s, "comparison", nil, nil, nil); err == nil {
			t.Fatal("a provider error was reported as a successful round")
		}
		end := time.Now()
		if callsPerRound == 0 {
			callsPerRound = provider.calls - before
		}
		state, err := s.PlanningProgress(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if state.Failures != rounds {
			t.Fatalf("round %d: failures=%d; a retrying save must count, not reset", rounds, state.Failures)
		}
		if rounds > len(retryBackoff) {
			continue // no next_check: PlanningAllowed ends the loop
		}
		wait := retryBackoff[rounds-1]
		if state.State != "retrying" || !nextCheckAfter(state, start, end, wait) {
			t.Fatalf("round %d: state=%+v, want retrying with next_check %v after the failure", rounds, state, wait)
		}
		if held, err := s.PlanningAllowed(t.Context(), state.NextCheck.Add(-time.Second)); err != nil || held {
			t.Fatalf("round %d: planning allowed before the %v wait ended (%v)", rounds, wait, err)
		}
		waits = append(waits, wait)
		now = *state.NextCheck
	}
	state, err := s.PlanningProgress(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("observed: rounds=%d waits=%v provider_calls=%d state=%s failures=%d", rounds, waits, provider.calls, state.State, state.Failures)
	if rounds != db.MaxPlanningFailures+1 || state.State != "needs_attention" || state.NextCheck != nil {
		t.Fatalf("rounds=%d state=%+v, want %d rounds ending in needs_attention", rounds, state, db.MaxPlanningFailures+1)
	}
	if provider.calls != rounds*callsPerRound {
		t.Fatalf("provider calls=%d, want %d rounds x %d", provider.calls, rounds, callsPerRound)
	}
}

// A person reads the sentence of the provider, not its JSON: in the notes of the
// planner and in the reason shown beside its state.
func TestPlannerNoteOfAProviderFailureIsASentence(t *testing.T) {
	provider := &progressProbeProvider{response: func(int, llm.CompletionRequest) (llm.Message, string, error) {
		return llm.Message{}, "", errors.New(`openai: status 503: {"error":{"code":"503","message":"no worker model is available"}}`)
	}}
	p, s, id := progressFixture(t, provider)
	var notes []string
	_, _, err := p.Plan(t.Context(), id, nil, s, "comparison", nil, nil, func(a db.Activity) {
		if a.IsError {
			notes = append(notes, a.Summary+"\n"+a.Detail)
		}
	})
	if err == nil {
		t.Fatal("a provider error was reported as a successful round")
	}
	state, err := s.PlanningProgress(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if state.Reason != "no worker model is available" {
		t.Errorf("reason of the state: %q", state.Reason)
	}
	if len(notes) == 0 {
		t.Fatal("no note of the failure")
	}
	for _, note := range notes {
		if !strings.Contains(note, "no worker model is available") || strings.Contains(note, `"code"`) || strings.Contains(note, `\"code`) {
			t.Errorf("note: %s", note)
		}
	}
}

// Nodes the planner writes itself do not count as new input: a planner that
// records a fact or a hint on every failed round still trips the breaker.
func TestPlannerProgressPlannerWritesDoNotRearmBreaker(t *testing.T) {
	var s *db.ExplorationStore
	provider := &progressProbeProvider{response: func(call int, _ llm.CompletionRequest) (llm.Message, string, error) {
		// What a planner tool call leaves behind (origin 'planner').
		if _, err := s.AddNode("fact", map[string]any{"summary": "planner note", "n": call}, 0, "confirmed", "planner", nil); err != nil {
			return llm.Message{}, "", err
		}
		if _, err := s.AddNode("hint", map[string]any{"text": "planner hint"}, 0, "active", "planner", nil); err != nil {
			return llm.Message{}, "", err
		}
		return progressText("No concrete next step."), "end_turn", nil
	}}
	p, store, id := progressFixture(t, provider)
	s = store
	rounds := 0
	for now := time.Now(); rounds < 20; now = now.Add(time.Hour) {
		allowed, err := s.PlanningAllowed(t.Context(), now)
		if err != nil {
			t.Fatal(err)
		}
		if !allowed {
			break
		}
		rounds++
		if _, _, err := p.Plan(t.Context(), id, nil, s, "comparison", nil, nil, nil); err == nil {
			t.Fatal("accepted empty round")
		}
	}
	state, err := s.PlanningProgress(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if rounds != db.MaxPlanningFailures || state.State != "needs_attention" {
		t.Fatalf("rounds=%d state=%+v: planner writes re-armed the breaker", rounds, state)
	}
	// A worker's fact is new input and reopens planning.
	if _, err := s.AddNode("fact", map[string]any{"summary": "worker observed fixture C"}, 0, "confirmed", "worker-1", nil); err != nil {
		t.Fatal(err)
	}
	if allowed, err := s.PlanningAllowed(t.Context(), time.Now()); err != nil || !allowed {
		t.Fatalf("worker input did not reopen planning: %v %v", allowed, err)
	}
}

// Input that arrives while a failing round runs (a goal edit, an operator
// hint, a Resume that clears the state) must not be absorbed into that
// round's failure: the failure is recorded against the input the round was
// given, so the new input still reopens planning afterwards.
func TestPlannerProgressInputDuringFailingRoundReopens(t *testing.T) {
	for _, kind := range []string{"goal_edit", "hint"} {
		t.Run(kind, func(t *testing.T) {
			var s *db.ExplorationStore
			var goalID int64
			provider := &progressProbeProvider{response: func(call int, _ llm.CompletionRequest) (llm.Message, string, error) {
				if call == 1 {
					var err error
					switch kind {
					case "goal_edit":
						err = s.UpdateNodePayload(goalID, []byte(`{"text":"Produce the comparison and also fixture C"}`))
					case "hint":
						_, err = s.AddNode("hint", map[string]any{"text": "Operator: fixture C is now supplied"}, 0, "active", "human", nil)
					}
					if err == nil {
						err = s.ResetPlanningProgress(t.Context()) // a Resume landing mid-round
					}
					if err != nil {
						return llm.Message{}, "", err
					}
				}
				// A refusal is not retried and leaves needs_attention without a deadline.
				return progressText("Request refused."), "content_filter", nil
			}}
			p, store, id := progressFixture(t, provider)
			s = store
			goals, err := s.ListByKind(db.KindGoal, 10)
			if err != nil || len(goals) != 1 {
				t.Fatalf("goals=%v err=%v", goals, err)
			}
			goalID = goals[0].ID
			if _, _, err := p.Plan(t.Context(), id, nil, s, "comparison", nil, nil, nil); err == nil {
				t.Fatal("refused round reported success")
			}
			state, err := s.PlanningProgress(t.Context())
			if err != nil || state.State != "needs_attention" || state.NextCheck != nil {
				t.Fatalf("state=%+v err=%v", state, err)
			}
			allowed, err := s.PlanningAllowed(t.Context(), time.Now().Add(24*time.Hour))
			if err != nil || !allowed {
				t.Fatalf("the %s made during the failing round was absorbed into its failure: allowed=%v err=%v", kind, allowed, err)
			}
		})
	}
}
