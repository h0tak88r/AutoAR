package sidequestion

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/llmpolicy"
	"github.com/Autumn-27/norma/llm"
)

func replayFixture(history []Exchange, memory *Memory) Replay {
	return Replay{Memory: *memory, Load: func(_ context.Context, after int64) ([]Exchange, error) {
		var page []Exchange
		for _, e := range history {
			if e.Ordinal > after && e.Status == "completed" {
				page = append(page, e)
			}
			if len(page) == 20 {
				break
			}
		}
		return page, nil
	}, Save: func(_ context.Context, value Memory) error { *memory = value; return nil }}
}

func TestSideTwentyExchangeBoundaryAndRestart(t *testing.T) {
	for _, n := range []int{19, 20, 21, 50} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			var history []Exchange
			for i := 1; i <= n; i++ {
				history = append(history, Exchange{Ordinal: int64(i), Question: fmt.Sprintf("question-%d", i), Answer: "historical answer", Status: "completed", SnapshotAt: time.Unix(int64(i), 0)})
			}
			history[0].Answer = "EARLY-DECISION-ALPHA"
			var requests []llm.CompletionRequest
			summaries := 0
			p := fakeProvider{complete: func(_ context.Context, r llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
				if len(r.Tools) == 0 && len(r.System) > 0 && r.System[0] == summaryInstruction {
					summaries++
					if !strings.Contains(r.Messages[0].Text(), "EARLY-DECISION-ALPHA") {
						t.Fatal("rolling update lost prior summary")
					}
					return assistant("EARLY-DECISION-ALPHA; historical discussion, not current evidence"), "end_turn", llm.Usage{InputTokens: 11}, nil
				}
				requests = append(requests, r)
				return assistant("answer"), "end_turn", llm.Usage{InputTokens: 7}, nil
			}}
			snap := Snapshot{Request: fixture(), Model: Model{WindowTokens: 200000}}
			var memory Memory
			out, info, err := (SideQuestionService{p}).Respond(t.Context(), snap, "what was my first decision?", replayFixture(history, &memory), ContextOptions{}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if info.RecentExchanges != min(n, 20) || memory.Through != int64(max(0, n-20)) {
				t.Fatalf("boundary: %+v %+v", info, memory)
			}
			if out.Usage.InputTokens != 11*summaries+7 {
				t.Fatal("summary usage missing")
			}
			if !strings.Contains(string(mustJSON(t, requests[0])), "EARLY-DECISION-ALPHA") {
				t.Fatal("first-round decision absent after round 20")
			}
			before := summaries
			_, _, err = (SideQuestionService{p}).Respond(t.Context(), snap, "continue after restart", replayFixture(history, &memory), ContextOptions{}, nil)
			if err != nil || summaries != before {
				t.Fatalf("persisted summary not reused: %v", err)
			}
		})
	}
}

func TestSideBudgetCountsContentNotJSONCharacters(t *testing.T) {
	snap := Snapshot{Request: fixture(), Model: Model{WindowTokens: 200000}}
	snap.Request.MaxTokens = 32768
	snap.Request.Messages = append(snap.Request.Messages, llm.UserText(strings.Repeat("<script>const result = api.response;</script>\n", 5500)))
	before := mustJSON(t, snap)
	if len(before) < 200000 {
		t.Fatal("fixture too small to exercise regression")
	}
	req, err := (&contextBuilder{}).prepare(t.Context(), snap, "progress?", ContextOptions{}, false)
	if err != nil {
		t.Fatalf("valid code-heavy snapshot rejected: %v", err)
	}
	if req.MaxTokens != 8192 || EstimateInputTokens(req) >= 200000 {
		t.Fatalf("budget: %d %d", req.MaxTokens, EstimateInputTokens(req))
	}
	if string(before) != string(mustJSON(t, snap)) {
		t.Fatal("snapshot mutated")
	}
	baseline := EstimateInputTokens(llm.CompletionRequest{Messages: []llm.Message{llm.UserText("x")}})
	if EstimateInputTokens(llm.CompletionRequest{Messages: []llm.Message{llm.UserText("x")}, System: []string{strings.Repeat(string(rune(0x4e2d)), 3000)}, Tools: fixture().Tools}) <= baseline+3000 {
		t.Fatal("system/schema/CJK omitted")
	}
}

func TestSideLongExchangeAndSnapshotCompactionAreBounded(t *testing.T) {
	for _, hugeHistory := range []bool{true, false} {
		t.Run(fmt.Sprint(hugeHistory), func(t *testing.T) {
			snap := Snapshot{Request: fixture(), Model: Model{WindowTokens: 32000}}
			var history []Exchange
			if hugeHistory {
				history = []Exchange{{Ordinal: 1, Question: "earlier", Answer: strings.Repeat("historical evidence ABC ", 14000), Status: "completed"}}
			} else {
				snap.Request.Messages = append([]llm.Message{llm.UserText(strings.Repeat("old tool evidence text ", 9000))}, snap.Request.Messages...)
			}
			original := mustJSON(t, snap)
			calls, answers := 0, 0
			var final llm.CompletionRequest
			p := fakeProvider{complete: func(_ context.Context, r llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
				if IsSummaryRequest(r) {
					calls++
					if len(r.Tools) != 0 || EstimateInputTokens(r)+r.MaxTokens > 32000 || !utf8.ValidString(r.Messages[0].Text()) {
						t.Fatal("unsafe summary request")
					}
					return assistant("goal, evidence and unresolved questions"), "end_turn", llm.Usage{OutputTokens: 3}, nil
				}
				answers++
				final = r
				return assistant("done"), "end_turn", llm.Usage{OutputTokens: 5}, nil
			}}
			var memory Memory
			out, info, err := (SideQuestionService{p}).Respond(t.Context(), snap, "progress?", replayFixture(history, &memory), ContextOptions{}, nil)
			if err != nil || calls < 2 || calls > 12 || answers != 1 || out.Usage.OutputTokens != 3*calls+5 {
				t.Fatalf("calls=%d answers=%d info=%+v err=%v", calls, answers, info, err)
			}
			if info.EstimatedInputTokens > info.InputBudget {
				t.Fatal("oversized final request")
			}
			if !reflect.DeepEqual(final.Messages, llm.MessagesForAPI(final.Messages)) {
				t.Fatal("tool pairing broken")
			}
			if !strings.Contains(string(mustJSON(t, final)), "verified asset") {
				t.Fatal("recent tool evidence discarded")
			}
			if string(original) != string(mustJSON(t, snap)) {
				t.Fatal("main snapshot modified")
			}
			before := calls
			_, _, err = (SideQuestionService{p}).Respond(t.Context(), snap, "another question", replayFixture(history, &memory), ContextOptions{}, nil)
			if err != nil || calls != before {
				t.Fatalf("summary cache not reused: %v", err)
			}
			if !hugeHistory {
				snap.Version++
				_, _, err = (SideQuestionService{p}).Respond(t.Context(), snap, "new snapshot", replayFixture(history, &memory), ContextOptions{}, nil)
				if err != nil || calls == before {
					t.Fatalf("stale snapshot cache reused: %v", err)
				}
			}
		})
	}
}

func TestSideOverflowRecoveryOnceAndFailureUsage(t *testing.T) {
	for _, twice := range []bool{false, true} {
		t.Run(fmt.Sprint(twice), func(t *testing.T) {
			answers, summaries := 0, 0
			p := fakeProvider{complete: func(_ context.Context, r llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
				if IsSummaryRequest(r) {
					summaries++
					return assistant("summary"), "end_turn", llm.Usage{InputTokens: 3}, nil
				}
				answers++
				if answers == 1 || twice {
					return llm.Message{}, "", llm.Usage{InputTokens: 5}, errors.New("context_length_exceeded")
				}
				return assistant("recovered"), "end_turn", llm.Usage{InputTokens: 7}, nil
			}}
			snap := Snapshot{Request: fixture(), Model: Model{WindowTokens: 32000}}
			snap.Request.Messages = append([]llm.Message{llm.UserText(strings.Repeat("old context ", 2000))}, snap.Request.Messages...)
			out, info, err := (SideQuestionService{p}).Respond(t.Context(), snap, "question", Replay{}, ContextOptions{}, nil)
			if answers != 2 || summaries != 1 || !info.OverflowRetried || (err != nil) != twice {
				t.Fatalf("retry limit: %d %d %+v %v", answers, summaries, info, err)
			}
			want := 15
			if twice {
				want = 13
			}
			if out.Usage.InputTokens != want {
				t.Fatalf("usage=%+v", out.Usage)
			}
		})
	}
	// A stream that already exposed text must never replay it as a fresh answer.
	count := 0
	p := fakeProvider{stream: func(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
		return func(y func(llm.StreamEvent, error) bool) {
			count++
			y(llm.StreamEvent{Type: llm.SETextDelta, Text: "partial"}, nil)
			y(llm.StreamEvent{}, errors.New("context_length_exceeded"))
		}
	}}
	out, _, err := (SideQuestionService{p}).Respond(t.Context(), Snapshot{Request: fixture(), Model: Model{Streaming: true}}, "q", Replay{}, ContextOptions{}, nil)
	if err == nil || out.Text != "partial" || count != 1 {
		t.Fatal("partial stream retried")
	}
}

func TestSideSummaryCancellationAndFailureDoNotAdvanceMemory(t *testing.T) {
	for _, mode := range []string{"cancel", "error", "empty", "truncated", "too-large", "tool", "save-failed"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls := 0
			p := fakeProvider{complete: func(_ context.Context, r llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
				calls++
				usage := llm.Usage{InputTokens: 9}
				if !IsSummaryRequest(r) {
					t.Fatal("failed summary continued to answer")
				}
				switch mode {
				case "cancel":
					cancel()
					return assistant("late"), "end_turn", usage, nil
				case "error":
					return llm.Message{}, "", usage, errors.New("unavailable")
				case "empty":
					return assistant(""), "end_turn", usage, nil
				case "truncated":
					return assistant("partial"), "length", usage, nil
				case "too-large":
					return assistant(strings.Repeat(string(rune(0x4e2d)), 5000)), "end_turn", usage, nil
				case "tool":
					return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "forbidden", Name: "Bash"}}}, "tool_use", usage, nil
				}
				return assistant("summary"), "end_turn", usage, nil
			}}
			var history []Exchange
			for i := 1; i <= 21; i++ {
				history = append(history, Exchange{Ordinal: int64(i), Question: "q", Answer: "a", Status: "completed"})
			}
			var memory Memory
			replay := replayFixture(history, &memory)
			if mode == "save-failed" {
				replay.Save = func(context.Context, Memory) error { return errors.New("cleared") }
			}
			out, _, err := (SideQuestionService{p}).Respond(ctx, Snapshot{Request: fixture()}, "q", replay, ContextOptions{}, nil)
			if err == nil || calls != 1 || memory.Through != 0 || out.Usage.InputTokens != 9 {
				t.Fatalf("failed preparation: %+v %+v %v", memory, out, err)
			}
		})
	}
}

func TestSideSummarizeChunkFitsWindow(t *testing.T) {
	for _, window := range []int{4096, 8192, 16384, 32000, 32768} {
		t.Run(fmt.Sprint(window), func(t *testing.T) {
			text := strings.Repeat("a", min(200000, 8*window))
			var failed []int
			for n := 1; n <= 24; n++ {
				prior := strings.Repeat("s", n)
				p := fakeProvider{complete: func(_ context.Context, r llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
					return assistant(prior), "end_turn", llm.Usage{}, nil
				}}
				b := &contextBuilder{service: SideQuestionService{p}, window: window}
				if _, err := b.summarize(t.Context(), prior, text); errors.Is(err, ErrContextBudget) {
					failed = append(failed, n)
				} else if err != nil {
					t.Fatalf("prior length %d: %v", n, err)
				}
			}
			if len(failed) > 0 {
				t.Fatalf("summarize refused the chunk it sized itself (ErrContextBudget) for prior summary lengths %v", failed)
			}
		})
	}
}

func TestSideSummarizeChunksStayWithinWindow(t *testing.T) {
	const window = 16384
	calls := 0
	p := fakeProvider{complete: func(_ context.Context, r llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		calls++
		if EstimateInputTokens(r)+r.MaxTokens+512 > window {
			t.Fatalf("summary request uses %d tokens, window is %d", EstimateInputTokens(r)+r.MaxTokens+512, window)
		}
		return assistant("summary"), "end_turn", llm.Usage{}, nil
	}}
	b := &contextBuilder{service: SideQuestionService{p}, window: window}
	if _, err := b.summarize(t.Context(), "", strings.Repeat("a", 200000)); err != nil {
		t.Fatal(err)
	}
	if calls < 2 {
		t.Fatalf("calls=%d", calls)
	}
}

// Fitting a chunk to the window takes only the few bytes it has to: a text that
// just fits in the 12 calls of the limit still does.
func TestSideSummarizeKeepsCallLimit(t *testing.T) {
	const window = 16384
	calls := 0
	p := fakeProvider{complete: func(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		calls++
		return assistant("s"), "end_turn", llm.Usage{}, nil
	}}
	overhead := EstimateInputTokens(llm.CompletionRequest{System: []string{summaryInstruction}, Messages: []llm.Message{llm.UserText("[Prior summary]\ns\n[New material fragment]\n")}})
	chunk := 3 * (window - 2048 - overhead - 512 - 3) // 3 tokens for rounding
	b := &contextBuilder{service: SideQuestionService{p}, window: window}
	if _, err := b.summarize(t.Context(), "", strings.Repeat("a", 12*chunk)); err != nil || calls != 12 {
		t.Fatalf("err=%v calls=%d, want 12 calls", err, calls)
	}
}

func TestSideSummarizeRejectsWindowTooSmall(t *testing.T) {
	for _, window := range []int{2048, 3000} {
		t.Run(fmt.Sprint(window), func(t *testing.T) {
			calls := 0
			p := fakeProvider{complete: func(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
				calls++
				return assistant("summary"), "end_turn", llm.Usage{}, nil
			}}
			b := &contextBuilder{service: SideQuestionService{p}, window: window}
			_, err := b.summarize(t.Context(), "", strings.Repeat("a", 5000))
			if !errors.Is(err, ErrContextBudget) || calls != 0 {
				t.Fatalf("err=%v calls=%d", err, calls)
			}
		})
	}
}

func TestSideSummaryCallCapAndStaticBudget(t *testing.T) {
	calls := 0
	p := fakeProvider{complete: func(_ context.Context, r llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		calls++
		if !IsSummaryRequest(r) {
			t.Fatal("oversized request answered")
		}
		return assistant("bounded summary"), "end_turn", llm.Usage{OutputTokens: 1}, nil
	}}
	snap := Snapshot{Model: Model{WindowTokens: 32000}, Request: fixture()}
	snap.Request.Messages = []llm.Message{llm.UserText(strings.Repeat("x", 1200000))}
	out, _, err := (SideQuestionService{p}).Respond(t.Context(), snap, "q", Replay{}, ContextOptions{}, nil)
	if err == nil || calls != 12 || out.Usage.OutputTokens != 12 {
		t.Fatalf("summary cap calls=%d err=%v", calls, err)
	}
	calls = 0
	snap.Request.System = []string{strings.Repeat("x", 200000)}
	_, _, err = (SideQuestionService{p}).Respond(t.Context(), snap, "q", Replay{}, ContextOptions{}, nil)
	if !errors.Is(err, ErrContextBudget) || calls != 0 {
		t.Fatalf("static oversized budget: calls=%d err=%v", calls, err)
	}
}

func TestSideTwentyLongRepliesRespectSmallWindow(t *testing.T) {
	var history []Exchange
	for i := 1; i <= 20; i++ {
		history = append(history, Exchange{Ordinal: int64(i), Question: fmt.Sprintf("question-%d", i), Answer: strings.Repeat("evidence ", 3000), Status: "completed"})
	}
	calls := 0
	p := fakeProvider{complete: func(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		if EstimateInputTokens(req)+req.MaxTokens > 32000 {
			t.Fatal("request exceeds small model window")
		}
		if IsSummaryRequest(req) {
			calls++
			return assistant("historical objectives and evidence"), "end_turn", llm.Usage{}, nil
		}
		return assistant("answer"), "end_turn", llm.Usage{}, nil
	}}
	var memory Memory
	_, info, err := (SideQuestionService{p}).Respond(t.Context(), Snapshot{Request: fixture(), Model: Model{WindowTokens: 32000}}, "current status?", replayFixture(history, &memory), ContextOptions{}, nil)
	if err != nil || !info.HistorySummarized || calls > 12 || memory.Through != 20 {
		t.Fatalf("20 long replies: calls=%d info=%+v memory=%+v err=%v", calls, info, memory, err)
	}
}

func TestSideOverflowWithoutReductionDoesNotRepeatAnswer(t *testing.T) {
	answers, summaries := 0, 0
	p := fakeProvider{complete: func(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		if IsSummaryRequest(req) {
			summaries++
			return assistant(strings.Repeat("longer summary ", 100)), "end_turn", llm.Usage{InputTokens: 3}, nil
		}
		answers++
		return llm.Message{}, "", llm.Usage{InputTokens: 5}, errors.New("context_length_exceeded")
	}}
	snapshot := Snapshot{Request: llm.CompletionRequest{MaxTokens: 128, Messages: []llm.Message{llm.UserText("tiny")}}}
	out, _, err := (SideQuestionService{p}).Respond(t.Context(), snapshot, "question", Replay{}, ContextOptions{}, nil)
	if err == nil || !strings.Contains(err.Error(), "could not further reduce") || answers != 1 || summaries != 1 || out.Usage.InputTokens != 8 {
		t.Fatalf("no-progress recovery: %d %d %+v %v", answers, summaries, out, err)
	}
}

func TestSideSummaryOmitsDisabledThinkingAndRetriesBetweenTools(t *testing.T) {
	var seenThinking []string
	p := fakeProvider{complete: func(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		if IsSummaryRequest(req) {
			seenThinking = append(seenThinking, req.Thinking)
			if len(seenThinking) == 1 {
				return llm.Message{}, "", llm.Usage{InputTokens: 4}, errors.New("400 bad request: thinking mode must be between_tools for this model")
			}
			return assistant("recovered summary"), "end_turn", llm.Usage{InputTokens: 6}, nil
		}
		return assistant("final answer"), "end_turn", llm.Usage{InputTokens: 10}, nil
	}}
	var history []Exchange
	for i := 1; i <= 21; i++ {
		history = append(history, Exchange{Ordinal: int64(i), Question: fmt.Sprintf("q-%d", i), Answer: "a", Status: "completed"})
	}
	var memory Memory
	out, info, err := (SideQuestionService{p}).Respond(t.Context(), Snapshot{Request: fixture(), Model: Model{WindowTokens: 200000}}, "summary?", replayFixture(history, &memory), ContextOptions{}, nil)
	if err != nil {
		t.Fatalf("Respond failed after between_tools fallback: %v", err)
	}
	if !info.HistorySummarized {
		t.Fatalf("expected HistorySummarized=true, got %+v", info)
	}
	if len(seenThinking) != 2 || seenThinking[0] != "" || seenThinking[1] != "between_tools" {
		t.Fatalf("thinking attempts = %#v, want [\"\" \"between_tools\"]", seenThinking)
	}
	if out.Usage.InputTokens != 20 {
		t.Fatalf("usage input tokens = %d, want 20 (4+6+10)", out.Usage.InputTokens)
	}
}

func TestSideSummaryDoesNotRetryNonBetweenToolsErrors(t *testing.T) {
	cases := []struct {
		name string
		err  error
	}{
		{name: "unsupported negation", err: errors.New("400 bad request: thinking.type between_tools is not supported")},
		{name: "non-400 status", err: errors.New("status 503: thinking mode must be between_tools")},
		{name: "already retried", err: llmpolicy.MarkThinkingCompatibilityRetried(errors.New("400 bad request: thinking mode must be between_tools for this model"))},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			summaryCalls := 0
			p := fakeProvider{complete: func(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
				if IsSummaryRequest(req) {
					summaryCalls++
					return llm.Message{}, "", llm.Usage{InputTokens: 4}, tc.err
				}
				return assistant("final answer"), "end_turn", llm.Usage{InputTokens: 10}, nil
			}}
			var history []Exchange
			for i := 1; i <= 21; i++ {
				history = append(history, Exchange{Ordinal: int64(i), Question: fmt.Sprintf("q-%d", i), Answer: "a", Status: "completed"})
			}
			var memory Memory
			_, _, err := (SideQuestionService{p}).Respond(t.Context(), Snapshot{Request: fixture(), Model: Model{WindowTokens: 200000}}, "summary?", replayFixture(history, &memory), ContextOptions{}, nil)
			if err == nil {
				t.Fatalf("expected error, got nil")
			}
			if summaryCalls != 1 {
				t.Fatalf("summaryCalls = %d, want 1 (must not retry)", summaryCalls)
			}
		})
	}
}
