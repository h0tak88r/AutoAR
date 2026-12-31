package llmrec

import (
	"bytes"
	"context"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

// metricsForTokens builds a first-turn measurement whose byte partition
// estimates to about tokens under EstimatePromptTokens (bytes/3).
func metricsForTokens(tokens int) ContextMetrics {
	return ContextMetrics{
		ToolCount:         12,
		MessageCount:      1,
		SystemStaticBytes: int64(tokens * 3 / 2),
		ToolsBytes:        int64(tokens * 3 / 3),
		MessagesUserBytes: int64(tokens*3 - tokens*3/2 - tokens),
	}
}

func TestEstimatePromptTokensPartition(t *testing.T) {
	m := ContextMetrics{
		SystemStaticBytes:      300,
		SystemDynamicBytes:     30,
		ToolsBytes:             600,
		MessagesUserBytes:      90,
		MessagesAssistantBytes: 60,
		MessagesOtherBytes:     30,
		ToolResultBytes:        45, // subset of user bytes: must not double count
	}
	if got, want := EstimatePromptTokens(m), (1110+2)/3; got != want {
		t.Fatalf("EstimatePromptTokens = %d, want %d", got, want)
	}
	if got := EstimatePromptTokens(ContextMetrics{}); got != 0 {
		t.Fatalf("empty metrics estimate = %d, want 0", got)
	}
}

// The acceptance cases from #2078: the run-2 configuration (21.8K-token
// first-turn worker prompt on a 64K local window) warns, the same prompt on
// a hosted 200K window does not, and an unset window never warns.
func TestCheckPromptBudgetMeasuredCases(t *testing.T) {
	worker := metricsForTokens(21_800)
	if b := CheckPromptBudget(worker, 64); !b.Warn {
		t.Fatalf("21.8K prompt on 64K window: Warn=false, fraction=%.3f", b.Fraction)
	}
	if b := CheckPromptBudget(worker, 200); b.Warn {
		t.Fatalf("21.8K prompt on hosted 200K window: Warn=true, fraction=%.3f", b.Fraction)
	}
	if b := CheckPromptBudget(worker, 0); b.Warn || b.WindowTokens != 0 {
		t.Fatalf("unset window: %+v, want no warning and no window", b)
	}
	// The compacted planner prompt that blew its deadline: 10,380 on 32K.
	if b := CheckPromptBudget(metricsForTokens(10_380), 32); !b.Warn {
		t.Fatalf("10,380-token planner prompt on 32K window: Warn=false, fraction=%.3f", b.Fraction)
	}
	// The compact-profile target (worker <= 8K) on a 32K window stays quiet.
	if b := CheckPromptBudget(metricsForTokens(8_000), 32); b.Warn {
		t.Fatalf("8K prompt on 32K window: Warn=true, fraction=%.3f", b.Fraction)
	}
}

func TestPromptBudgetWarnEnv(t *testing.T) {
	for _, v := range []string{"0", "false", "off", "no", " OFF "} {
		t.Setenv(PromptBudgetWarnEnv, v)
		if promptBudgetWarnEnabled() {
			t.Fatalf("%s=%q: enabled, want disabled", PromptBudgetWarnEnv, v)
		}
	}
	for _, v := range []string{"", "1", "true", "on"} {
		t.Setenv(PromptBudgetWarnEnv, v)
		if !promptBudgetWarnEnabled() {
			t.Fatalf("%s=%q: disabled, want enabled", PromptBudgetWarnEnv, v)
		}
	}
}

// captureBudgetLog swaps the default slog logger for one writing to a buffer
// for the duration of the test. It also pins the warning and the context
// telemetry it rides on to enabled, so an inherited ARTEX_PROMPT_BUDGET_WARN=0
// or ARTEX_CONTEXT_TELEMETRY=0 cannot fail tests that assert a warning;
// tests for the disabled behavior override with their own t.Setenv.
func captureBudgetLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	t.Setenv(PromptBudgetWarnEnv, "1")
	t.Setenv(ContextTelemetryEnv, "1")
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &buf
}

func firstTurnCall(worker, session string, tokens int) *recordedCall {
	return &recordedCall{
		worker:     worker,
		session:    session,
		taskID:     "7",
		ctxMetrics: metricsForTokens(tokens),
	}
}

func TestMaybeWarnPromptBudget(t *testing.T) {
	buf := captureBudgetLog(t)
	r := (&Recorder{model: "local-9b", prof: "local"}).WithContextWindowK(64)

	// First worker turn over budget: warns once, with sizes and no content.
	r.maybeWarnPromptBudget(firstTurnCall("worker", "exp7-worker-i1", 21_800))
	if got := buf.String(); !strings.Contains(got, "[prompt-budget]") ||
		!strings.Contains(got, "role=worker") ||
		!strings.Contains(got, "estimated_tokens=") ||
		!strings.Contains(got, "context_window_tokens=64000") {
		t.Fatalf("expected prompt-budget warning, got %q", got)
	}
	// Same session again: deduped.
	buf.Reset()
	r.maybeWarnPromptBudget(firstTurnCall("worker", "exp7-worker-i1", 21_800))
	if buf.Len() != 0 {
		t.Fatalf("duplicate warning for same session: %q", buf.String())
	}
	// A later turn (assistant history present) is not a first turn.
	later := firstTurnCall("worker", "exp7-worker-i2", 21_800)
	later.ctxMetrics.MessagesAssistantBytes = 300
	later.ctxMetrics.MessageCount = 3
	r.maybeWarnPromptBudget(later)
	if buf.Len() != 0 {
		t.Fatalf("warning on non-first turn: %q", buf.String())
	}
	// Other lanes do not warn.
	r.maybeWarnPromptBudget(firstTurnCall("chat", "exp7-chat", 21_800))
	if buf.Len() != 0 {
		t.Fatalf("warning on chat lane: %q", buf.String())
	}
	// Under budget on this window: quiet.
	r.maybeWarnPromptBudget(firstTurnCall("planner", "exp7-planner", 8_000))
	if buf.Len() != 0 {
		t.Fatalf("warning under budget: %q", buf.String())
	}
	// Planner over budget warns.
	r.maybeWarnPromptBudget(firstTurnCall("planner", "exp7-planner", 21_800))
	if !strings.Contains(buf.String(), "role=planner") {
		t.Fatalf("expected planner warning, got %q", buf.String())
	}
}

func TestMaybeWarnPromptBudgetDisabledAndUnsetWindow(t *testing.T) {
	buf := captureBudgetLog(t)

	unset := &Recorder{}
	unset.maybeWarnPromptBudget(firstTurnCall("worker", "exp1-worker-i1", 21_800))
	if buf.Len() != 0 {
		t.Fatalf("warning with unset window: %q", buf.String())
	}

	t.Setenv(PromptBudgetWarnEnv, "0")
	off := (&Recorder{}).WithContextWindowK(64)
	off.maybeWarnPromptBudget(firstTurnCall("worker", "exp1-worker-i1", 21_800))
	if buf.Len() != 0 {
		t.Fatalf("warning while %s=0: %q", PromptBudgetWarnEnv, buf.String())
	}
}

func TestMarkBudgetWarnedBounded(t *testing.T) {
	r := &Recorder{}
	for i := 0; i < promptBudgetSeenCap+10; i++ {
		if !r.markBudgetWarned(string(rune(i))+"-session", false) {
			t.Fatalf("key %d reported as already seen", i)
		}
	}
	if len(r.budget.seen) > promptBudgetSeenCap || len(r.budget.workerOrder) > promptBudgetSeenCap {
		t.Fatalf("dedup set unbounded: seen=%d order=%d cap=%d",
			len(r.budget.seen), len(r.budget.workerOrder), promptBudgetSeenCap)
	}
	if r.markBudgetWarned(string(rune(promptBudgetSeenCap+9))+"-session", false) {
		t.Fatal("most recent key should still be deduped")
	}
}

// A planner session is reused for every round of its task and each round
// passes the first-turn test, so worker sessions accumulating past the cap
// must not evict the planner key and let it warn again.
func TestPlannerBudgetKeySurvivesWorkerEviction(t *testing.T) {
	r := &Recorder{}
	plannerKey := "exp7-planner|7|planner"
	if !r.markBudgetWarned(plannerKey, true) {
		t.Fatal("first planner key reported as already seen")
	}
	for i := 0; i < promptBudgetSeenCap+10; i++ {
		r.markBudgetWarned(string(rune(i))+"-worker-session", false)
	}
	if r.markBudgetWarned(plannerKey, true) {
		t.Fatal("planner key evicted by worker keys: it would warn again")
	}
	if len(r.budget.seen) > 2*promptBudgetSeenCap {
		t.Fatalf("dedup set unbounded: seen=%d cap per role=%d", len(r.budget.seen), promptBudgetSeenCap)
	}
}

// A profile edit rebuilds the provider and its Recorder; Recorders sharing
// one PromptBudgetDedup must not warn twice for the same session.
func TestPromptBudgetWarnOnceAcrossRecorderReplacement(t *testing.T) {
	buf := captureBudgetLog(t)
	shared := NewPromptBudgetDedup()
	before := (&Recorder{model: "local-9b", prof: "local"}).WithContextWindowK(64).WithPromptBudgetDedup(shared)
	before.maybeWarnPromptBudget(firstTurnCall("planner", "exp7-planner", 21_800))
	if !strings.Contains(buf.String(), "[prompt-budget]") {
		t.Fatalf("expected first warning, got %q", buf.String())
	}
	buf.Reset()
	after := (&Recorder{model: "local-9b", prof: "local"}).WithContextWindowK(64).WithPromptBudgetDedup(shared)
	after.maybeWarnPromptBudget(firstTurnCall("planner", "exp7-planner", 21_800))
	if buf.Len() != 0 {
		t.Fatalf("warning repeated after Recorder replacement: %q", buf.String())
	}
}

// End to end through beginCall: a first-turn worker request measured by
// context telemetry warns before it goes out, and the request is unchanged.
func TestBeginCallWarnsOnFirstTurnOverBudget(t *testing.T) {
	buf := captureBudgetLog(t)
	r := Wrap(syntheticTelemetryProvider{}, nil, "local-9b", "local", "", "", nil).
		WithContextWindowK(32)
	ctx := transcript.WithSessionID(context.Background(), "exp7-worker-i1")
	req := llm.CompletionRequest{
		System:   []string{strings.Repeat("system prompt ", 2000)},
		Messages: []llm.Message{llm.UserText("goal")},
	}
	// Deep-copy snapshot: beginCall takes req by value but its slices share
	// backing arrays with the caller, so lengths alone would miss an
	// in-place element rewrite.
	wantSystem := slices.Clone(req.System)
	wantMessages := cloneMessages(req.Messages)
	_, c := r.beginCall(ctx, req)
	if c.worker != "worker" {
		t.Fatalf("worker lane = %q, want worker", c.worker)
	}
	if !strings.Contains(buf.String(), "[prompt-budget]") {
		t.Fatalf("expected warning from beginCall, got %q", buf.String())
	}
	if !reflect.DeepEqual(req.System, wantSystem) || !reflect.DeepEqual(req.Messages, wantMessages) {
		t.Fatal("request mutated by the warning path")
	}
}

// cloneMessages deep-copies messages for before/after comparison: content
// blocks nest (tool results) and tool_use inputs are byte slices, so a
// shallow copy would share the parts a mutation could rewrite.
func cloneMessages(msgs []llm.Message) []llm.Message {
	if msgs == nil {
		return nil
	}
	out := make([]llm.Message, len(msgs))
	for i, m := range msgs {
		out[i] = llm.Message{Role: m.Role, Content: cloneContentBlocks(m.Content)}
	}
	return out
}

func cloneContentBlocks(blocks []llm.ContentBlock) []llm.ContentBlock {
	if blocks == nil {
		return nil
	}
	out := make([]llm.ContentBlock, len(blocks))
	for i, b := range blocks {
		out[i] = b
		out[i].Input = slices.Clone(b.Input)
		out[i].Content = cloneContentBlocks(b.Content)
	}
	return out
}
