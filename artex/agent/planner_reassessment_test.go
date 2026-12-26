package agent

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// One completed round is one count, however many attempts it took. A failed round leaves
// the count, and a round on a second model or without the signal clears it.
func TestReassessmentRounds(t *testing.T) {
	queue := func(call int) (llm.Message, string, error) {
		switch call {
		case 1:
			return progressText("I will look into it."), "end_turn", nil // no work: the round has a second attempt
		case 2:
			return progressTool("add_intent", map[string]any{"summary": "Compare fixture C with fixture D"}), "tool_use", nil
		}
		return progressText("Queued."), "end_turn", nil
	}
	outage := func(int) (llm.Message, string, error) { return llm.Message{}, "", errors.New("HTTP 401") }
	provider := &progressProbeProvider{}
	p, s, id := progressFixture(t, provider)
	round := func(name string, ctx context.Context, answer func(int) (llm.Message, string, error), want int) {
		t.Helper()
		provider.calls = 0
		provider.response = func(call int, _ llm.CompletionRequest) (llm.Message, string, error) { return answer(call) }
		_, _, _ = p.Plan(ctx, id, nil, s, "comparison", nil, nil, nil)
		if got := p.ReassessmentRounds(); got != want {
			t.Fatalf("%s: %d rounds, want %d", name, got, want)
		}
	}
	ctx := t.Context()
	var last int64
	for range 3 {
		last = addGuardNode(t, s, db.KindIntent, map[string]any{"summary": "Test SQL injection on http://b.test/login"}, "done")
	}
	round("two attempts", ctx, queue, 1)
	if provider.calls < 3 {
		t.Fatalf("the round had no second attempt (%d calls)", provider.calls)
	}
	done := func(int) (llm.Message, string, error) { return progressText("Nothing to add."), "end_turn", nil }
	round("work is queued already", ctx, done, 2)
	round("provider error", ctx, outage, 2)
	second := WithSecondModel(ctx, func() (SecondModel, bool) { return SecondModel{Window: 64_000}, true })
	round("second model", second, done, 0)
	round("after the second model", ctx, done, 1)
	gave := WithSecondModel(ctx, func() (SecondModel, bool) { return SecondModel{}, false })
	round("second model out of use, failed round", gave, outage, 0)
	round("the signal is still there", ctx, done, 1)
	finding := addGuardNode(t, s, db.KindFinding, map[string]any{"summary": "x on http://b.test/login", "status": "pending"}, "confirmed")
	if err := s.Link(last, db.RelYields, finding); err != nil {
		t.Fatal(err)
	}
	round("the signal is gone", ctx, done, 0)
}

// A planning session fits the second model as well: its smaller window compacts the
// input, and it does not stream when that model cannot.
func TestPlannerSessionFitsSecondModel(t *testing.T) {
	turns, summaries := 0, 0
	provider := &progressProbeProvider{response: func(_ int, req llm.CompletionRequest) (llm.Message, string, error) {
		if len(req.Tools) == 0 {
			summaries++
			return progressText("Goals listed."), "end_turn", nil
		}
		if turns++; turns < 7 { // a compaction keeps the last messages, so it needs more than a few
			return progressTool("list_goals", map[string]any{}), "tool_use", nil
		}
		return progressText("Nothing to add."), "end_turn", nil
	}}
	p, s, id := progressFixture(t, provider) // a window of 100000 tokens
	p.maxTurns = 0
	p.SetNonStreaming(func() bool { return false })
	addGuardNode(t, s, db.KindIntent, map[string]any{"summary": "Compare fixture C with fixture D"}, "running")
	for _, tc := range []struct {
		window  int
		compact bool
	}{{200_000, false}, {50_000, true}} {
		turns, summaries = 0, 0
		ctx := WithSecondModel(t.Context(), func() (SecondModel, bool) { return SecondModel{Window: tc.window, NonStreaming: true}, true })
		if _, _, err := p.Plan(ctx, id, nil, s, strings.Repeat("compare ", 12_000), nil, nil, nil); err != nil {
			t.Fatal(err)
		}
		if turns != 7 || (summaries > 0) != tc.compact {
			t.Errorf("window %d: %d turns, %d summaries; want 7 turns, compaction %v", tc.window, turns, summaries, tc.compact)
		}
	}
}
