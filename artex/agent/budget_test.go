package agent

import (
	"context"
	"errors"
	"iter"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// spend records n tokens as one task-level call; finishWorker records one
// finished worker run of n tokens (it feeds the per-worker estimate).
func spend(l *BudgetLedger, n int) { l.Record(llm.Usage{InputTokens: n}) }

func finishWorker(l *BudgetLedger, n int) {
	m := l.StartIntent()
	m.Record(llm.Usage{OutputTokens: n})
	m.Finish()
}

func TestEffectiveBudgetNeverExceedsParent(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ own, parent, want Budget }{
		{NewBudget(50, 5), NewBudget(100, 10), NewBudget(50, 5)},
		{NewBudget(200, 20), NewBudget(100, 10), NewBudget(100, 10)},
		{NewBudget(0, 0), NewBudget(100, 10), NewBudget(100, 10)}, // own unlimited
		{NewBudget(70, 7), NewBudget(0, 0), NewBudget(70, 7)},     // parent unlimited
		{NewBudget(0, 0), NewBudget(0, 0), NewBudget(0, 0)},
		{NewBudget(70, 7), Budget{}, Budget{}}, // parent exhausted
		{NewBudgetWithCost(0, 0, 250_000), NewBudgetWithCost(0, 0, 500_000), NewBudgetWithCost(0, 0, 250_000)},
		{NewBudgetWithCost(0, 0, 750_000), NewBudgetWithCost(0, 0, 500_000), NewBudgetWithCost(0, 0, 500_000)},
	} {
		if got := EffectiveBudget(c.own, c.parent); got != c.want || got.Tokens > c.parent.Tokens || got.Turns > c.parent.Turns || got.CostMicros > c.parent.CostMicros {
			t.Fatalf("EffectiveBudget(%+v, %+v) = %+v, want %+v", c.own, c.parent, got, c.want)
		}
	}
	// Through the meter: intent 100k is cut to the task's remaining above the
	// reserve (task 100k, reserve 20k, 70k spent -> 10k); intent turns clamp MaxTurns.
	l := NewBudgetLedger(NewBudget(100_000, 0), NewBudget(100_000, 5))
	spend(l, 70_000)
	m := l.StartIntent()
	if got := m.Remaining(); got != NewBudget(10_000, 5) {
		t.Fatalf("intent remaining = %+v, want {10000 5 Unlimited}", got)
	}
	if got := (&Worker{maxTurns: 40}).turnCap(WithIntentMeter(context.Background(), m)); got != 5 {
		t.Fatalf("worker MaxTurns = %d, want the intent's 5", got)
	}
	if m.Record(llm.Usage{InputTokens: 10_000}); !m.Exhausted() {
		t.Fatal("intent not exhausted once the task's remaining above the reserve is spent")
	}
}

func TestWrapupMarginTriggersOnceAndStopsDispatch(t *testing.T) {
	t.Parallel()
	if a, b := WrapupMargin(NewBudget(1_000_000, 100)), WrapupMargin(NewBudget(100_000, 10)); a != (Budget{Tokens: 50_000, Turns: 5}) || b != (Budget{Tokens: 20_000, Turns: 2}) {
		t.Fatalf("margins %+v %+v, want 5%% then the floors", a, b)
	}
	l := NewBudgetLedger(NewBudget(100_000, 0), NewBudget(0, 0))
	finishWorker(l, 10) // tiny estimate: only the reserve can stop dispatch here
	spend(l, 100_000-10-20_001)
	if st := l.State(); st.AtMargin || !st.Dispatch {
		t.Fatalf("one token above the reserve: %+v, want dispatch", st)
	}
	spend(l, 1) // remaining == reserve
	st := l.State()
	if !st.AtMargin || st.Dispatch {
		t.Fatalf("at the reserve: %+v, want AtMargin and no dispatch", st)
	}
	running, wrapups := l.StartIntent(), 0
	for range 3 { // several planner wake-ups at the reserve
		if l.BeginWrapup() {
			wrapups++
		}
	}
	if wrapups != 1 || l.State().Dispatch {
		t.Fatalf("wrap-up started %d times (want 1), dispatch=%v", wrapups, l.State().Dispatch)
	}
	if !running.Exhausted() || !BudgetWrapupBlocks("Bash") || BudgetWrapupBlocks("record_fact") {
		t.Fatal("after the wrap-up a running worker must be held to its write-back tools")
	}
	block := plannerBudgetBlock(WithBudgetRound(context.Background(), BudgetRound{Line: st.Line(), WrapUp: true}))
	if strings.Count(block, plannerBudgetWrapup) != 1 || !strings.Contains(block, "[Task budget] remaining: tokens 20000 of 100000") {
		t.Fatalf("wrap-up block:\n%s", block)
	}
}

func TestDispatchStopsUnderOneWorkerEstimate(t *testing.T) {
	t.Parallel()
	// No worker finished yet: the default estimate applies.
	l := NewBudgetLedger(NewBudget(200_000, 0), NewBudget(0, 0))
	spend(l, 200_000-DefaultWorkerEstimateTokens)
	if st := l.State(); !st.Dispatch {
		t.Fatalf("remaining == default estimate: %+v, want dispatch", st)
	}
	if spend(l, 1); l.State().Dispatch || l.State().AtMargin {
		t.Fatalf("below the default estimate, above the reserve: %+v, want no dispatch", l.State())
	}
	// Finished workers: their average spend is the estimate (90k, 30k → 60k).
	l = NewBudgetLedger(NewBudget(300_000, 0), NewBudget(0, 0))
	finishWorker(l, 90_000)
	finishWorker(l, 30_000)
	spend(l, 120_000) // remaining 60k
	if st := l.State(); st.Estimate.Tokens != 60_000 || !st.Dispatch {
		t.Fatalf("average estimate: %+v, want 60000 and dispatch", st)
	}
	if spend(l, 1); l.State().Dispatch || l.State().AtMargin {
		t.Fatalf("below the 60000 estimate, above the reserve: %+v, want no dispatch", l.State())
	}
}

func TestBudgetUnsetIsPassthrough(t *testing.T) {
	for _, v := range []string{"", "0", "abc"} {
		for _, k := range []string{
			"ARTEX_TASK_BUDGET_TOKENS", "ARTEX_TASK_BUDGET_TURNS",
			"ARTEX_INTENT_BUDGET_TOKENS", "ARTEX_INTENT_BUDGET_TURNS",
			"ARTEX_TASK_BUDGET_COST", "ARTEX_TASK_BUDGET_USD",
			"ARTEX_INTENT_BUDGET_COST", "ARTEX_INTENT_BUDGET_USD",
		} {
			t.Setenv(k, v)
		}
		if NewBudgetLedger(BudgetsFromEnv()) != nil {
			t.Fatalf("env %q: got a ledger, want nil (no budget)", v)
		}
	}
	// Without a budget on ctx the planner input and the worker turns are unchanged.
	ctx := context.Background()
	situational := plannerSituational(nil, triggerLookup{}, nil, newDataEnvelope())
	if plannerRoundInput("l", situational, "", "g", "") != plannerRoundInput("l", situational+plannerBudgetBlock(ctx), "", "g", "") {
		t.Fatal("planner input changed without a budget")
	}
	if got := (&Worker{maxTurns: 40}).turnCap(ctx); got != 40 {
		t.Fatalf("worker turns without budget = %d, want 40", got)
	}
}

func TestBudgetCountsMatchUsageFixture(t *testing.T) {
	t.Parallel()
	// One entry per llm_usage row; InputTokens already includes the cache buckets.
	planner := []llm.Usage{
		{InputTokens: 12_000, OutputTokens: 800, CacheReadTokens: 9_000},
		{InputTokens: 15_500, OutputTokens: 1_200, CacheReadTokens: 12_000, CacheWriteTokens: 3_000},
	}
	worker := []llm.Usage{{InputTokens: 4_000, OutputTokens: 300}, {InputTokens: 6_100, CacheWriteTokens: 6_000}, {}} // {} = an errored call's row
	l := NewBudgetLedger(NewBudget(1_000_000, 1_000), NewBudget(0, 0))
	for _, u := range planner {
		l.Record(u)
	}
	m := l.StartIntent()
	for _, u := range worker {
		m.Record(u)
	}
	m.Finish()
	const want = 12_000 + 800 + 15_500 + 1_200 + 4_000 + 300 + 6_100
	if st := l.State(); st.Spent != (Spend{Tokens: want, Turns: 5}) || st.Remaining != NewBudget(1_000_000-want, 995) || st.Estimate != (Spend{Tokens: 10_400, Turns: 3}) {
		t.Fatalf("spent %+v remaining %+v estimate %+v, want {%d 5}, remaining, {10400 3}", st.Spent, st.Remaining, st.Estimate, want)
	}
}

func TestRestoreSpendCountsTowardCap(t *testing.T) {
	t.Parallel()
	l := NewBudgetLedger(NewBudget(100, 10), NewBudget(0, 0))
	l.RestoreSpend(Spend{Tokens: 40, Turns: 4})
	st := l.State()
	if st.Spent != (Spend{Tokens: 40, Turns: 4}) || st.Remaining != NewBudget(60, 6) {
		t.Fatalf("spent=%+v remaining=%+v", st.Spent, st.Remaining)
	}
	var none *BudgetLedger
	none.RestoreSpend(Spend{Tokens: 1, Turns: 1})
}

func TestBudgetMeterFinishIsTerminalAndIdempotent(t *testing.T) {
	t.Parallel()
	l := NewBudgetLedger(NewBudget(145_000, 0), NewBudget(0, 0))
	l.StartIntent().Finish() // cancelled before any metered call
	if got := l.State().Estimate.Tokens; got != DefaultWorkerEstimateTokens {
		t.Errorf("empty run changed worker estimate to %d", got)
	}

	w := l.StartIntent()
	w.Record(llm.Usage{InputTokens: 10_000})
	p := l.StartPlannerRound(false)
	p.Record(llm.Usage{OutputTokens: 1_000})
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(w.Finish)
		wg.Go(p.Finish)
	}
	wg.Wait()
	if w.Remaining() != (Budget{}) || p.Remaining() != (Budget{}) {
		t.Errorf("finished meters have allowance: worker=%+v planner=%+v", w.Remaining(), p.Remaining())
	}

	// Late usage must still count toward the task, without reopening either
	// meter or adding another completed run to the estimates.
	w.Record(llm.Usage{InputTokens: 2_000})
	p.Record(llm.Usage{OutputTokens: 3_000})
	w.Finish()
	p.Finish()
	finishWorker(l, 90_000)
	st := l.State()
	if st.Spent != (Spend{Tokens: 106_000, Turns: 5}) || st.Estimate != (Spend{Tokens: 50_000, Turns: 1}) || st.PlannerEstimate != (Spend{Tokens: 1_000, Turns: 1}) {
		t.Errorf("unexpected totals or averages after duplicate Finish: %+v", st)
	}
	if st.Dispatch || st.Plan || !w.Exhausted() || !p.Exhausted() {
		t.Fatalf("finished meters or duplicate samples allowed new work: %+v", st)
	}
}

func TestBudgetEarlyWrapupConsumesReserveOnce(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		task Budget
		want Budget
	}{
		{"both", NewBudget(100_000, 30), NewBudget(8_000, 1)},
		{"tokens", NewBudget(100_000, 0), NewBudget(8_000, 0)},
		{"turns", NewBudget(0, 30), NewBudget(0, 1)},
		{"parent tighter", NewBudget(75_000, 0), NewBudget(3_000, 0)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			l := NewBudgetLedger(tt.task, NewBudget(0, 0))
			l.RestoreSpend(Spend{Tokens: 60_000, Turns: 21})
			if l.State().Plan || !l.BeginWrapup() {
				t.Fatal("expected a forced wrap-up")
			}
			m := l.StartPlannerRound(true)
			m.Record(llm.Usage{InputTokens: 12_000})
			if got := m.Remaining(); got != tt.want {
				t.Errorf("after first call remaining=%+v, want %+v", got, tt.want)
			}
			m.Record(llm.Usage{OutputTokens: 8_000})
			if !m.Exhausted() || m.HardExhausted() {
				t.Errorf("expected exhausted round below lifetime ceiling, remaining=%+v", m.Remaining())
			}
			h := wrapPlannerBudgetHooks(nil, BudgetRound{WrapUp: true, Meter: m})
			if blocked, _, _ := h.PreToolUse(t.Context(), "node_detail", nil); !blocked {
				t.Fatal("read allowed after the round spent its reserve")
			}
		})
	}
}

func TestPlannerRoundReservationAndMetering(t *testing.T) {
	t.Parallel()
	// Exact config from #705: task 250k / 150 turns, intent 30k / 10 turns.
	// Wrap-up reserve is max(5% = 12.5k, 20k) = 20k tokens, max(5% = 7, 2) = 7 turns.
	l := NewBudgetLedger(NewBudget(250_000, 150), NewBudget(30_000, 10))
	if st := l.State(); !st.Dispatch || !st.Plan || st.HardExhausted {
		t.Fatalf("fresh state = %+v, want Dispatch=true Plan=true HardExhausted=false", st)
	}

	// Finish one normal planner round costing 35k tokens / 3 turns.
	pm := l.StartPlannerRound(false)
	pm.Record(llm.Usage{InputTokens: 10_000, OutputTokens: 2_000})
	pm.Record(llm.Usage{InputTokens: 12_000, OutputTokens: 1_000})
	pm.Record(llm.Usage{InputTokens: 9_000, OutputTokens: 1_000})
	pm.Finish()
	pm.Finish() // idempotent

	st := l.State()
	if st.PlannerEstimate != (Spend{Tokens: 35_000, Turns: 3}) {
		t.Fatalf("PlannerEstimate = %+v, want {35000 3 0}", st.PlannerEstimate)
	}

	// Spend up to 195k total (55k remaining): still enough for one 30k worker
	// (Dispatch=true), but not enough for a 35k planner round + 30k worker (Plan=false).
	spend(l, 160_000)
	st = l.State()
	if !st.Dispatch || st.AtMargin || st.Plan {
		t.Fatalf("at 55k remaining: Dispatch=%v AtMargin=%v Plan=%v, want Dispatch=true AtMargin=false Plan=false",
			st.Dispatch, st.AtMargin, st.Plan)
	}

	// Normal planner round meter stops at the 20k wrap-up reserve (35k available above reserve).
	pm2 := l.StartPlannerRound(false)
	if got := pm2.Remaining(); got.Tokens != 35_000 || pm2.Exhausted() {
		t.Fatalf("normal planner remaining = %+v exhausted=%v, want 35000 tokens", got, pm2.Exhausted())
	}
	pm2.Record(llm.Usage{InputTokens: 35_000}) // total spent 230k (remaining == 20k reserve)
	if !pm2.Exhausted() || pm2.HardExhausted() {
		t.Fatalf("at reserve: exhausted=%v hard=%v, want exhausted=true hard=false", pm2.Exhausted(), pm2.HardExhausted())
	}

	// Concurrent BeginWrapup exhausts any in-flight normal planner meter immediately.
	l2 := NewBudgetLedger(NewBudget(250_000, 150), NewBudget(30_000, 10))
	inFlight := l2.StartPlannerRound(false)
	if inFlight.Exhausted() {
		t.Fatal("fresh in-flight planner meter must not be exhausted")
	}
	l2.BeginWrapup()
	if !inFlight.Exhausted() {
		t.Fatal("BeginWrapup must exhaust in-flight normal planner meter")
	}

	// Wrap-up round meter does not alter PlannerEstimate, and HardExhausted flips
	// once lifetime spend crosses task + wrap-up reserve (250k + 20k = 270k).
	wm := l.StartPlannerRound(true)
	if got := wm.Remaining(); got.Tokens != 20_000 || wm.Exhausted() {
		t.Fatalf("wrap-up remaining = %+v exhausted=%v, want 20000 tokens", got, wm.Exhausted())
	}
	wm.Record(llm.Usage{InputTokens: 20_000}) // total spent 250k (remaining == 0, not yet hard ceiling)
	if !wm.Exhausted() || wm.HardExhausted() {
		t.Fatalf("at 100%% cap: exhausted=%v hard=%v, want exhausted=true hard=false", wm.Exhausted(), wm.HardExhausted())
	}
	wm.Record(llm.Usage{InputTokens: 20_000}) // total spent 270k == task + margin
	if !wm.HardExhausted() || !l.State().HardExhausted {
		t.Fatalf("at 270k (task+margin): HardExhausted=false, want true")
	}
	wm.Finish()
	if got := l.State().PlannerEstimate; got != (Spend{Tokens: 35_000, Turns: 3}) {
		t.Fatalf("wrap-up Finish modified PlannerEstimate to %+v, want {35000 3 0}", got)
	}
}

func TestPlannerBudgetHooksAndTurnCap(t *testing.T) {
	t.Parallel()
	// Without a budget on ctx, turnCap and hooks are passthrough.
	p := &Planner{maxTurns: 25}
	if got := p.turnCap(context.Background()); got != 25 {
		t.Fatalf("turnCap without budget = %d, want 25", got)
	}
	if got := wrapPlannerBudgetHooks(nil, BudgetRound{}); got != nil {
		t.Fatalf("wrapPlannerBudgetHooks without budget = %#v, want nil", got)
	}

	// Normal round with turn budget clamps even unlimited planner maxTurns (0).
	l := NewBudgetLedger(NewBudget(250_000, 10), NewBudget(30_000, 5)) // margin = 2 turns, 8 normal turns
	pm := l.StartPlannerRound(false)
	normalCtx := WithBudgetRound(context.Background(), BudgetRound{Meter: pm})
	if got := (&Planner{maxTurns: 0}).turnCap(normalCtx); got != 8 {
		t.Fatalf("normal turnCap with unlimited maxTurns = %d, want 8", got)
	}

	// Wrap-up round clamps unlimited turns to BudgetWrapupMaxTurns, and to
	// BudgetMarginMinTurns when token budget is already at zero.
	lTokOnly := NewBudgetLedger(NewBudget(100_000, 0), NewBudget(0, 0))
	spend(lTokOnly, 80_000) // 20k reserve left
	wm := lTokOnly.StartPlannerRound(true)
	wrapCtx := WithBudgetRound(context.Background(), BudgetRound{WrapUp: true, Meter: wm})
	if got := (&Planner{maxTurns: 0}).turnCap(wrapCtx); got != BudgetWrapupMaxTurns {
		t.Fatalf("wrap-up turnCap with reserve remaining = %d, want %d", got, BudgetWrapupMaxTurns)
	}
	wm.Record(llm.Usage{InputTokens: 20_000}) // tokens now 0
	if got := (&Planner{maxTurns: 0}).turnCap(wrapCtx); got != BudgetMarginMinTurns {
		t.Fatalf("wrap-up turnCap at 0 tokens = %d, want %d", got, BudgetMarginMinTurns)
	}

	// Wrap-up hook blocks add_intent/set_goals/Bash even while reserve remains,
	// allows read/judgment tools, and once exhausted allows only final judgment tools.
	lWrap := NewBudgetLedger(NewBudget(100_000, 0), NewBudget(0, 0))
	spend(lWrap, 80_000)
	wm2 := lWrap.StartPlannerRound(true)
	h := wrapPlannerBudgetHooks(nil, BudgetRound{WrapUp: true, Meter: wm2})
	for _, blocked := range []string{"add_intent", "set_goals", "Bash", "py_exec", "WebFetch"} {
		if ok, msg, _ := h.PreToolUse(context.Background(), blocked, nil); !ok || msg != PlannerBudgetWrapup {
			t.Fatalf("wrap-up PreToolUse(%q) = (%v, %q), want blocked with PlannerBudgetWrapup", blocked, ok, msg)
		}
	}
	for _, allowed := range []string{"node_detail", "prove_goal", "report_finding"} {
		if ok, _, _ := h.PreToolUse(context.Background(), allowed, nil); ok {
			t.Fatalf("wrap-up PreToolUse(%q) blocked while reserve remains", allowed)
		}
	}
	wm2.Record(llm.Usage{InputTokens: 20_000}) // reserve exhausted
	if ok, msg, _ := h.PreToolUse(context.Background(), "node_detail", nil); !ok || msg != PlannerBudgetWrapup {
		t.Fatalf("exhausted wrap-up PreToolUse(node_detail) = (%v, %q), want blocked", ok, msg)
	}
	for _, allowed := range []string{"prove_goal", "goal_met", "report_finding", "update_finding_report"} {
		if ok, _, _ := h.PreToolUse(context.Background(), allowed, nil); ok {
			t.Fatalf("exhausted PreToolUse(%q) blocked final judgment tool", allowed)
		}
	}
}

type budgetCountingProvider struct{ calls int }

func (p *budgetCountingProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls++
	return llm.Message{Role: llm.RoleAssistant}, "end_turn", llm.Usage{}, nil
}

func (p *budgetCountingProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		p.calls++
		yield(llm.StreamEvent{Type: llm.SEMessageStop, StopReason: "end_turn"}, nil)
	}
}

func TestPlanningProviderHardExhaustedRefusesBeforeTransport(t *testing.T) {
	t.Parallel()
	l := NewBudgetLedger(NewBudget(100_000, 0), NewBudget(0, 0))
	pm := l.StartPlannerRound(false)
	inner := &budgetCountingProvider{}
	prov := &planningProvider{Provider: inner, budget: pm}

	// Below hard ceiling (100k + 20k = 120k): request reaches inner provider.
	if _, _, _, err := prov.Complete(context.Background(), llm.CompletionRequest{}); err != nil {
		t.Fatalf("below ceiling Complete err = %v", err)
	}
	if inner.calls != 1 {
		t.Fatalf("below ceiling calls = %d, want 1", inner.calls)
	}

	// Exceed hard ceiling: both Complete and Stream fail closed with 0 transport calls.
	pm.Record(llm.Usage{InputTokens: 120_000})
	if _, _, _, err := prov.Complete(context.Background(), llm.CompletionRequest{}); !errors.Is(err, ErrTaskBudgetExhausted) {
		t.Fatalf("hard-exhausted Complete err = %v, want ErrTaskBudgetExhausted", err)
	}
	var streamErr error
	for _, err := range prov.Stream(context.Background(), llm.CompletionRequest{}) {
		streamErr = err
	}
	if !errors.Is(streamErr, ErrTaskBudgetExhausted) {
		t.Fatalf("hard-exhausted Stream err = %v, want ErrTaskBudgetExhausted", streamErr)
	}
	if inner.calls != 1 {
		t.Fatalf("hard-exhausted provider still invoked inner transport: calls=%d, want 1", inner.calls)
	}
}

func TestParseCostMicros(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in   string
		want int64
	}{
		{"5", 5_000_000},
		{"0.05", 50_000},
		{"2.5", 2_500_000},
		{"2.50", 2_500_000},
		{"1.123456", 1_123_456},
		{"10.123456", 10_123_456},
		{" 2.50 ", 2_500_000},
		{".5", 500_000},
		{"5.", 5_000_000},
		{"1.5000000", 1_500_000},
		{"00000000000000000005.25", 5_250_000},
		{"9223372036854.775806", Unlimited - 1},
		{"9223372036854.775807", 0}, // collides with Unlimited
		{"999999999999999", 0},      // overflow
		{"", 0},
		{"0", 0},
		{"0.00", 0},
		{"-1", 0},
		{"-0.05", 0},
		{"+1", 0},
		{"NaN", 0},
		{"Inf", 0},
		{"+Inf", 0},
		{"-Inf", 0},
		{"abc", 0},
		{"1e5", 0},
		{"1.2.3", 0},
		{".", 0},
		{"1.1234567", 0},
	}
	for _, tc := range cases {
		if got := parseCostMicros(tc.in); got != tc.want {
			t.Errorf("parseCostMicros(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestBudgetsFromEnvCostAndAliases(t *testing.T) {
	clearAll := func(t *testing.T) {
		t.Helper()
		for _, k := range []string{
			"ARTEX_TASK_BUDGET_TOKENS", "ARTEX_TASK_BUDGET_TURNS",
			"ARTEX_INTENT_BUDGET_TOKENS", "ARTEX_INTENT_BUDGET_TURNS",
			"ARTEX_TASK_BUDGET_COST", "ARTEX_TASK_BUDGET_USD",
			"ARTEX_INTENT_BUDGET_COST", "ARTEX_INTENT_BUDGET_USD",
		} {
			t.Setenv(k, "")
		}
	}

	t.Run("primary cost vars", func(t *testing.T) {
		clearAll(t)
		t.Setenv("ARTEX_TASK_BUDGET_COST", "5.00")
		t.Setenv("ARTEX_INTENT_BUDGET_COST", "0.75")
		task, intent := BudgetsFromEnv()
		if task != NewBudgetWithCost(0, 0, 5_000_000) || intent != NewBudgetWithCost(0, 0, 750_000) {
			t.Fatalf("got task=%+v intent=%+v", task, intent)
		}
		if l := NewBudgetLedger(task, intent); l == nil || !l.HasCostBudget() {
			t.Fatalf("expected active cost ledger, got %v", l)
		}
	})

	t.Run("usd fallback aliases", func(t *testing.T) {
		clearAll(t)
		t.Setenv("ARTEX_TASK_BUDGET_USD", "2.5")
		t.Setenv("ARTEX_INTENT_BUDGET_USD", "0.25")
		task, intent := BudgetsFromEnv()
		if task != NewBudgetWithCost(0, 0, 2_500_000) || intent != NewBudgetWithCost(0, 0, 250_000) {
			t.Fatalf("got task=%+v intent=%+v", task, intent)
		}
	})

	t.Run("cost overrides usd alias", func(t *testing.T) {
		clearAll(t)
		t.Setenv("ARTEX_TASK_BUDGET_COST", "1.50")
		t.Setenv("ARTEX_TASK_BUDGET_USD", "9.99")
		t.Setenv("ARTEX_INTENT_BUDGET_COST", "0")
		t.Setenv("ARTEX_INTENT_BUDGET_USD", "0.50")
		task, intent := BudgetsFromEnv()
		if task.CostMicros != 1_500_000 || intent.CostMicros != Unlimited {
			t.Fatalf("got task=%+v intent=%+v, want task=1500000 intent=Unlimited", task, intent)
		}
	})
}

func TestCostBudgetHierarchyMarginWrapupAndLine(t *testing.T) {
	t.Parallel()
	// WrapupMargin: 5% above floor, floor 0.02, clamped to half for tiny budgets.
	if got := WrapupMargin(NewBudgetWithCost(0, 0, 5_000_000)).CostMicros; got != 250_000 {
		t.Fatalf("margin(5.00) = %d, want 250000", got)
	}
	if got := WrapupMargin(NewBudgetWithCost(0, 0, 100_000)).CostMicros; got != 20_000 {
		t.Fatalf("margin(0.10) = %d, want 20000", got)
	}
	if got := WrapupMargin(NewBudgetWithCost(0, 0, 30_000)).CostMicros; got != 15_000 {
		t.Fatalf("margin(0.03) = %d, want 15000 (clamped to half)", got)
	}
	if got := WrapupMargin(NewBudgetWithCost(0, 0, 10_000)).CostMicros; got != 5_000 {
		t.Fatalf("margin(0.01) = %d, want 5000 (clamped to half)", got)
	}
	if got := WrapupMargin(NewBudget(100_000, 10)).CostMicros; got != 0 {
		t.Fatalf("margin(unlimited cost) = %d, want 0", got)
	}

	// Small cap (0.10, margin 0.02): dispatches cleanly until spent >= 0.08.
	small := NewBudgetLedger(NewBudgetWithCost(0, 0, 100_000), NewBudget(0, 0))
	if st := small.State(); !st.Dispatch || !st.Plan || st.AtMargin {
		t.Fatalf("fresh small cap 0.10 must dispatch: %+v", st)
	}
	small.RecordWithCost(llm.Usage{InputTokens: 1_000}, 79_999)
	if st := small.State(); !st.Dispatch || st.AtMargin {
		t.Fatalf("one micro above reserve must still dispatch: %+v", st)
	}
	small.RecordWithCost(llm.Usage{InputTokens: 100}, 1)
	if st := small.State(); !st.AtMargin || st.Dispatch || st.Plan {
		t.Fatalf("at reserve must stop dispatch/plan: %+v", st)
	}

	// Tiny cap (0.03, clamped margin 0.015): still allows starting a run.
	tiny := NewBudgetLedger(NewBudgetWithCost(0, 0, 30_000), NewBudget(0, 0))
	if st := tiny.State(); !st.Dispatch || !st.Plan || st.AtMargin {
		t.Fatalf("fresh tiny cap 0.03 must dispatch: %+v", st)
	}

	// Hierarchical intent cap + worker moving average + BeginWrapup + HardExhausted.
	l := NewBudgetLedger(NewBudgetWithCost(0, 0, 5_000_000), NewBudgetWithCost(0, 0, 1_000_000))
	// Worker 1 spends 0.60, Worker 2 spends 0.80 -> average 0.70 (total spent 1.40).
	w1 := l.StartIntent()
	w1.RecordWithCost(llm.Usage{InputTokens: 10_000}, 600_000)
	if got := w1.Remaining().CostMicros; got != 400_000 {
		t.Fatalf("w1 remaining cost = %d, want 400000", got)
	}
	w1.Finish()
	w2 := l.StartIntent()
	w2.RecordWithCost(llm.Usage{InputTokens: 10_000}, 800_000)
	w2.Finish()

	// Planner round spends 0.02 -> total spent 1.42 / 5.00.
	pm := l.StartPlannerRound(false)
	pm.RecordWithCost(llm.Usage{InputTokens: 1_000}, 20_000)
	pm.Finish()

	st := l.State()
	if st.Estimate.CostMicros != 700_000 || st.PlannerEstimate.CostMicros != 20_000 {
		t.Fatalf("estimates = worker:%d planner:%d, want 700000 / 20000", st.Estimate.CostMicros, st.PlannerEstimate.CostMicros)
	}
	line := st.Line()
	if !strings.Contains(line, "cost 1.42/5.00") || !strings.Contains(line, "remaining 3.58") {
		t.Fatalf("cost-only Line() = %q, want cost 1.42/5.00 and remaining 3.58", line)
	}

	// Combined cost + tokens line includes both dimensions.
	both := NewBudgetLedger(NewBudgetWithCost(100_000, 10, 5_000_000), NewBudget(0, 0))
	both.RecordWithCost(llm.Usage{InputTokens: 10_000}, 1_420_000)
	bothLine := both.State().Line()
	if !strings.Contains(bothLine, "tokens 90000 of 100000") || !strings.Contains(bothLine, "cost 1.42/5.00") {
		t.Fatalf("combined Line() = %q", bothLine)
	}

	// Token-only line stays completely unchanged (no "cost").
	tokOnly := NewBudgetLedger(NewBudget(100_000, 0), NewBudget(0, 0))
	tokOnly.Record(llm.Usage{InputTokens: 80_000})
	tokLine := tokOnly.State().Line()
	wantTokLine := "[Task budget] remaining: tokens 20000 of 100000, turns unlimited (wrap-up reserve: 20000 tokens, 0 turns)"
	if tokLine != wantTokLine {
		t.Fatalf("token-only Line() = %q, want %q", tokLine, wantTokLine)
	}

	// Intent meter capped by parent remaining above reserve (5.00 - 0.25 = 4.75).
	l.RecordWithCost(llm.Usage{InputTokens: 1_000}, 3_030_000) // total spent 4.45 -> remaining above reserve 0.30
	w3 := l.StartIntent()
	if got := w3.Remaining().CostMicros; got != 300_000 {
		t.Fatalf("w3 remaining above reserve = %d, want 300000", got)
	}
	w3.RecordWithCost(llm.Usage{InputTokens: 1_000}, 300_000) // total spent 4.75 -> at reserve
	if !w3.Exhausted() {
		t.Fatal("w3 must be exhausted once parent remaining above reserve reaches 0")
	}
	w3.Finish()

	if !l.BeginWrapup() || l.BeginWrapup() {
		t.Fatal("BeginWrapup must return true exactly once")
	}
	wm := l.StartPlannerRound(true)
	if got := wm.Remaining().CostMicros; got != 250_000 {
		t.Fatalf("wrap-up remaining cost = %d, want 250000", got)
	}
	wm.RecordWithCost(llm.Usage{InputTokens: 1_000}, 250_000) // total spent 5.00
	if !wm.Exhausted() || wm.HardExhausted() {
		t.Fatalf("at 5.00: exhausted=%v hard=%v, want true/false", wm.Exhausted(), wm.HardExhausted())
	}
	// Wrap-up turn cap clamps when cost is 0.
	wrapCtx := WithBudgetRound(context.Background(), BudgetRound{WrapUp: true, Meter: wm})
	if got := (&Planner{maxTurns: 0}).turnCap(wrapCtx); got != BudgetMarginMinTurns {
		t.Fatalf("wrap-up turnCap at 0 cost = %d, want %d", got, BudgetMarginMinTurns)
	}
	wm.RecordWithCost(llm.Usage{InputTokens: 1_000}, 250_000) // total spent 5.25 == task + reserve
	if !wm.HardExhausted() || !l.State().HardExhausted {
		t.Fatal("expected HardExhausted at task + reserve (5.25)")
	}
}

func TestMeterAddCostMicrosReconcilesBeforeAndAfterFinish(t *testing.T) {
	t.Parallel()
	l := NewBudgetLedger(NewBudgetWithCost(0, 0, 1_000_000), NewBudgetWithCost(0, 0, 500_000))

	im := l.StartIntent()
	im.RecordWithCost(llm.Usage{InputTokens: 100}, 0)
	im.AddCostMicros(200_000)
	if got := l.State().Spent; got.CostMicros != 200_000 || got.Turns != 1 || got.Tokens != 100 {
		t.Fatalf("intent reconcile before finish = %+v, want cost=200000 turns=1 tokens=100", got)
	}
	im.Finish()
	// Reconciling additional deferred cost after Finish keeps worker average synced.
	im.AddCostMicros(100_000)
	if st := l.State(); st.Spent.CostMicros != 300_000 || st.Estimate.CostMicros != 300_000 {
		t.Fatalf("intent reconcile after finish: spent=%d estimate=%d, want 300000/300000",
			st.Spent.CostMicros, st.Estimate.CostMicros)
	}

	pm := l.StartPlannerRound(false)
	pm.RecordWithCost(llm.Usage{InputTokens: 50}, 0)
	pm.Finish()
	pm.AddCostMicros(75_000)
	if st := l.State(); st.Spent.CostMicros != 375_000 || st.PlannerEstimate.CostMicros != 75_000 {
		t.Fatalf("planner reconcile after finish: spent=%d plannerEstimate=%d, want 375000/75000",
			st.Spent.CostMicros, st.PlannerEstimate.CostMicros)
	}
}

func TestBudgetCacheFactorFromEnv(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want float64
	}{
		{"", 1.0},
		{"1", 1.0},
		{"1.0", 1.0},
		{"0.1", 0.1},
		{" 0.25 ", 0.25},
		{"0", 0.0},
		{"0.0", 0.0},
		{"-0.1", 1.0},
		{"1.5", 1.0},
		{"NaN", 1.0},
		{"Inf", 1.0},
		{"-Inf", 1.0},
		{"abc", 1.0},
	} {
		t.Run("raw="+tc.raw, func(t *testing.T) {
			t.Setenv("ARTEX_BUDGET_CACHE_FACTOR", tc.raw)
			if got := BudgetCacheFactorFromEnv(); got != tc.want {
				t.Fatalf("BudgetCacheFactorFromEnv(%q) = %v, want %v", tc.raw, got, tc.want)
			}
		})
	}
}

func TestBudgetLedgerCacheFactorAccounting(t *testing.T) {
	t.Parallel()
	// Default (1.0) preserves 1:1 full-price accounting.
	def := NewBudgetLedger(NewBudget(100_000, 0), NewBudget(0, 0))
	if def.CacheFactor() != 1.0 {
		t.Fatalf("default CacheFactor = %v, want 1.0", def.CacheFactor())
	}
	def.Record(llm.Usage{InputTokens: 20_000, OutputTokens: 500, CacheReadTokens: 16_000})
	if st := def.State(); st.Spent.Tokens != 20_500 || st.Remaining.Tokens != 79_500 {
		t.Fatalf("default factor: spent=%d remaining=%d, want 20500/79500", st.Spent.Tokens, st.Remaining.Tokens)
	}

	// Discounted factor (0.1) charges fresh + 0.1*cache_read + output.
	disc := NewBudgetLedgerWithCacheFactor(NewBudget(100_000, 0), NewBudget(0, 0), 0.1)
	disc.Record(llm.Usage{InputTokens: 20_000, OutputTokens: 500, CacheReadTokens: 16_000})
	if st := disc.State(); st.Spent.Tokens != 6_100 || st.Remaining.Tokens != 93_900 {
		t.Fatalf("0.1 factor: spent=%d remaining=%d, want 6100/93900", st.Spent.Tokens, st.Remaining.Tokens)
	}

	// Cold cache (cache_read = 0) still charges full input price.
	cold := NewBudgetLedgerWithCacheFactor(NewBudget(100_000, 0), NewBudget(0, 0), 0.1)
	cold.Record(llm.Usage{InputTokens: 20_000, OutputTokens: 500, CacheReadTokens: 0})
	if st := cold.State(); st.Spent.Tokens != 20_500 {
		t.Fatalf("cold cache: spent=%d, want 20500", st.Spent.Tokens)
	}

	// Zero factor excludes cache_read tokens completely.
	zero := NewBudgetLedgerWithCacheFactor(NewBudget(100_000, 0), NewBudget(0, 0), 0.0)
	zero.Record(llm.Usage{InputTokens: 20_000, OutputTokens: 500, CacheReadTokens: 16_000})
	if st := zero.State(); st.Spent.Tokens != 4_500 {
		t.Fatalf("0.0 factor: spent=%d, want 4500", st.Spent.Tokens)
	}

	// IntentMeter and PlannerMeter both apply the ledger's cache factor.
	meters := NewBudgetLedgerWithCacheFactor(NewBudget(100_000, 0), NewBudget(10_000, 0), 0.1)
	im := meters.StartIntent()
	im.Record(llm.Usage{InputTokens: 20_000, OutputTokens: 500, CacheReadTokens: 16_000}) // 6100
	if im.Exhausted() || im.Remaining().Tokens != 3_900 {
		t.Fatalf("intent meter: exhausted=%v remaining=%d, want false/3900", im.Exhausted(), im.Remaining().Tokens)
	}
	im.Finish()
	pm := meters.StartPlannerRound(false)
	pm.Record(llm.Usage{InputTokens: 10_000, OutputTokens: 200, CacheReadTokens: 8_000}) // 3000
	pm.Finish()
	if st := meters.State(); st.Spent.Tokens != 9_100 {
		t.Fatalf("meters total spent=%d, want 9100", st.Spent.Tokens)
	}

	// Inconsistent gateway reporting cache_read > input_tokens is clamped safely.
	clamped := NewBudgetLedgerWithCacheFactor(NewBudget(100_000, 0), NewBudget(0, 0), 0.1)
	clamped.Record(llm.Usage{InputTokens: 10_000, OutputTokens: 500, CacheReadTokens: 15_000})
	if st := clamped.State(); st.Spent.Tokens != 1_500 {
		t.Fatalf("clamped cache_read: spent=%d, want 1500", st.Spent.Tokens)
	}

	// Per-call rounding uses exact decimal half-away-from-zero matching PostgreSQL numeric.
	rounded := NewBudgetLedgerWithCacheFactor(NewBudget(100_000, 0), NewBudget(0, 0), 0.1)
	rounded.Record(llm.Usage{InputTokens: 1_003, CacheReadTokens: 1_003}) // round(100.3) = 100
	rounded.Record(llm.Usage{InputTokens: 1_005, CacheReadTokens: 1_005}) // round(100.5) = 101
	if st := rounded.State(); st.Spent.Tokens != 201 {
		t.Fatalf("rounded spent=%d, want 201", st.Spent.Tokens)
	}
	// Binary float64 100*0.145 is 14.499999999999998, but exact decimal is 14.5 -> 15.
	exactHalf := NewBudgetLedgerWithCacheFactor(NewBudget(100_000, 0), NewBudget(0, 0), 0.145)
	exactHalf.Record(llm.Usage{InputTokens: 100, CacheReadTokens: 100})
	if st := exactHalf.State(); st.Spent.Tokens != 15 {
		t.Fatalf("0.145 exact-half spent=%d, want 15", st.Spent.Tokens)
	}

	// Nil ledger returns default 1.0 factor.
	var nilLedger *BudgetLedger
	if nilLedger.CacheFactor() != 1.0 {
		t.Fatalf("nil ledger CacheFactor = %v, want 1.0", nilLedger.CacheFactor())
	}
	// No budget returns nil even with custom cache factor.
	if NewBudgetLedgerWithCacheFactor(NewBudget(0, 0), NewBudget(0, 0), 0.1) != nil {
		t.Fatal("expected nil ledger when no budget is configured")
	}
}
