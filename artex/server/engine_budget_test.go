package server

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"iter"
	"log"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Autumn-27/artex/agent"
	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/llm"
)

func clearBudgetEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		"ARTEX_TASK_BUDGET_TOKENS", "ARTEX_TASK_BUDGET_TURNS",
		"ARTEX_INTENT_BUDGET_TOKENS", "ARTEX_INTENT_BUDGET_TURNS",
		"ARTEX_TASK_BUDGET_COST", "ARTEX_TASK_BUDGET_USD",
		"ARTEX_INTENT_BUDGET_COST", "ARTEX_INTENT_BUDGET_USD",
		"ARTEX_BUDGET_CACHE_FACTOR",
	} {
		t.Setenv(k, "")
	}
}

func testBudgetLedger(t *testing.T, e *Engine, id string) *agent.BudgetLedger {
	t.Helper()
	ledger, err := e.budgetFor(id)
	if err != nil {
		t.Fatal(err)
	}
	return ledger
}

// With the budget env vars unset the engine decides exactly as before (no round
// stopped, no claim blocked, contexts untouched, every tool call let through);
// a task budget flips the same decisions once the task cannot afford a worker.
func TestEngineBudgetPassthroughAndGate(t *testing.T) {
	clearBudgetEnv(t)
	ctx, task := context.Background(), &Task{ID: "7"}
	noSteer := func() (string, bool) { return "", false }
	e := NewEngine(nil)
	ledger, stop := e.budgetStop(ctx, task)
	wctx, meter := budgetIntent(ctx, ledger)
	if stop || e.budgetBlocksClaim(task.ID) || budgetRoundCtx(ctx, ledger, false) != ctx || wctx != ctx || meter != nil {
		t.Fatal("no budget: a decision or a context changed")
	}
	if block, _, _ := (steerHooks{drain: noSteer}).PreToolUse(ctx, "Bash", nil); block {
		t.Fatal("no budget: a tool call was refused")
	}

	t.Setenv("ARTEX_TASK_BUDGET_TOKENS", "100000")
	e = NewEngine(nil)
	_, meter = budgetIntent(ctx, testBudgetLedger(t, e, task.ID))
	meter.Record(llm.Usage{InputTokens: 60_000}) // remaining 40k < default worker estimate 50k
	h := steerHooks{drain: noSteer, budget: meter}
	if block, _, _ := h.PreToolUse(ctx, "Bash", nil); !e.budgetBlocksClaim(task.ID) || block {
		t.Fatal("budget: claim must be blocked, the running worker (above the reserve) not")
	}
	meter.Record(llm.Usage{OutputTokens: 20_000}) // reaches the 20k reserve
	if block, msg, _ := h.PreToolUse(ctx, "Bash", nil); !block || msg != agent.WorkerBudgetWrapup {
		t.Fatalf("budget: exhausted run not sent to wrap-up (block=%v msg=%q)", block, msg)
	}
	if block, _, _ := h.PreToolUse(ctx, "record_fact", nil); block {
		t.Fatal("budget: write-back tool refused during the wrap-up")
	}
}

func TestEngineBudgetCacheFactorFromEnv(t *testing.T) {
	clearBudgetEnv(t)
	t.Setenv("ARTEX_TASK_BUDGET_TOKENS", "100000")
	t.Setenv("ARTEX_BUDGET_CACHE_FACTOR", "0.1")

	e := NewEngine(nil)
	ledger := testBudgetLedger(t, e, "cache-task")
	if ledger.CacheFactor() != 0.1 {
		t.Fatalf("ledger.CacheFactor() = %v, want 0.1", ledger.CacheFactor())
	}

	// 60k input with 50k cache_read: fresh 10k + 0.1*50k (5k) = 15k spent (remaining 85k >= 50k estimate).
	// Without the discount, 60k spent would leave 40k < 50k and block claims.
	_, meter := budgetIntent(context.Background(), ledger)
	meter.Record(llm.Usage{InputTokens: 60_000, CacheReadTokens: 50_000})
	if got := ledger.State().Spent.Tokens; got != 15_000 {
		t.Fatalf("spent tokens = %d, want 15000", got)
	}
	if e.budgetBlocksClaim("cache-task") {
		t.Fatal("discounted cache hit should leave enough budget to keep dispatching")
	}
}

func TestEngineBudgetCacheFactorRoundingMatchesRestore(t *testing.T) {
	clearBudgetEnv(t)
	t.Setenv("ARTEX_TASK_BUDGET_TOKENS", "100000")
	t.Setenv("ARTEX_BUDGET_CACHE_FACTOR", "0.145")

	// Live ledger with factor 0.145 on 100 input / 100 cache-read must round
	// exact decimal 14.5 -> 15 (matching PostgreSQL numeric restore).
	liveEngine := NewEngine(nil)
	liveLedger := testBudgetLedger(t, liveEngine, "rounding-live")
	liveLedger.Record(llm.Usage{InputTokens: 100, CacheReadTokens: 100})
	liveTokens := liveLedger.State().Spent.Tokens
	if liveTokens != 15 {
		t.Fatalf("live spent tokens (factor=0.145, 100/100) = %d, want 15", liveTokens)
	}

	pg := openToolsPG(t)
	id := strconv.FormatInt(time.Now().UnixNano(), 10)
	t.Cleanup(func() { _, _ = pg.Exec("DELETE FROM llm_usage WHERE task_id=$1", id) })
	if err := pg.InsertLLMUsage(&pgdb.LLMUsage{
		TaskID: id, Worker: "worker", Model: "m", Status: "ok",
		InputTokens: 100, CacheRead: 100,
	}); err != nil {
		t.Fatal(err)
	}
	m := &Manager{pg: pg, tasks: map[string]*Task{id: {ID: id}}}
	restoredEngine := NewEngine(m)
	restoredLedger := testBudgetLedger(t, restoredEngine, id)
	if got := restoredLedger.State().Spent.Tokens; got != liveTokens {
		t.Fatalf("restored spent tokens = %d, want live %d", got, liveTokens)
	}
}

func TestBudgetRestoreFailureBlocksWithoutCaching(t *testing.T) {
	clearBudgetEnv(t)
	t.Setenv("ARTEX_TASK_BUDGET_TOKENS", "100000")
	closed, err := sql.Open("pgx", "")
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()
	id := strconv.FormatInt(time.Now().UnixNano(), 10)
	task := &Task{ID: id, Status: "done"}
	m := &Manager{pg: &pgdb.DB{DB: closed}, tasks: map[string]*Task{id: task}}
	e := NewEngine(m)
	s := &Server{m: m, engine: e}
	if _, err := s.admitTask(task, "resume"); err == nil || !strings.Contains(err.Error(), "cannot restore spend") {
		t.Errorf("terminal admission should report the failed budget read: %v", err)
	}
	if ledger, stop := e.budgetStop(t.Context(), task); ledger != nil || !stop || !e.budgetBlocksClaim(id) {
		t.Fatal("configured budget admitted work while the usage query failed")
	}
	if _, ok := e.budgets.Load(id); ok || e.isSettling(id) {
		t.Fatal("unknown spend was cached or treated as a terminal budget")
	}
	pg := openToolsPG(t)
	if err := pg.InsertLLMUsage(&pgdb.LLMUsage{TaskID: id, Worker: "planner", InputTokens: 71000, Status: "ok"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec("DELETE FROM llm_usage WHERE task_id=$1", id) })
	e.m.pg = pg
	start := make(chan struct{})
	ledgers := make(chan *agent.BudgetLedger, 2)
	for range 2 {
		go func() {
			<-start
			ledger, err := e.budgetFor(id)
			if err != nil {
				t.Errorf("restore budget: %v", err)
			}
			ledgers <- ledger
		}()
	}
	close(start)
	a, b := <-ledgers, <-ledgers
	if a == nil || a != b || a.State().Spent != (agent.Spend{Tokens: 71000, Turns: 1}) {
		t.Fatal("recovered readers did not share the exact restored balance")
	}
}

// A finished run that settled with the budget wrap-up must not gate its revive:
// after resetSettledRun the task plans and claims again, with a fresh ledger.
func TestResetSettledRunRestartsBudget(t *testing.T) {
	clearBudgetEnv(t)
	t.Setenv("ARTEX_TASK_BUDGET_TOKENS", "100000")
	ctx, task := context.Background(), &Task{ID: "9"}
	e := NewEngine(nil)
	e.settling.Store(task.ID, true)
	l := testBudgetLedger(t, e, task.ID)
	l.Record(llm.Usage{InputTokens: 90_000})
	l.BeginWrapup()
	if _, stop := e.budgetStop(ctx, task); !e.isSettling(task.ID) || !stop || !e.budgetBlocksClaim(task.ID) {
		t.Fatal("settled run: wrap-up must gate the planner and the workers before the revive")
	}
	e.resetSettledRun(task.ID)
	if _, stop := e.budgetStop(ctx, task); e.isSettling(task.ID) || stop || e.budgetBlocksClaim(task.ID) {
		t.Fatal("revived run: planner or workers still gated by the previous run")
	}
	if got := testBudgetLedger(t, e, task.ID).State().Spent.Tokens; got != 0 {
		t.Fatalf("revived run: ledger not fresh, spent %d tokens", got)
	}
}

// With Postgres, resetSettledRun drops the ledger and the next one is seeded
// again from llm_usage. In-memory spend that was never written does not come
// back. A restore that lands on the wrap-up reserve leaves only that reserve,
// and the worker estimate starts from the defaults.
func TestResetSettledRunReseedsBudgetFromUsage(t *testing.T) {
	clearBudgetEnv(t)
	t.Setenv("ARTEX_TASK_BUDGET_TOKENS", "100000")
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		pgdb.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })

	taskID := strconv.FormatInt(time.Now().UnixNano(), 10)
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, taskID)
	})
	// 100000 - wrap-up reserve (max(5%, 20000)) = 80000. One planner row.
	if err := m.pg.InsertLLMUsage(&pgdb.LLMUsage{
		TaskID: taskID, Worker: "planner", InputTokens: 80_000, Status: "ok",
	}); err != nil {
		t.Fatal(err)
	}
	e := NewEngine(m)
	task := &Task{ID: taskID}
	l := testBudgetLedger(t, e, task.ID)
	st := l.State()
	if st.Spent.Tokens != 80_000 || st.Spent.Turns != 1 {
		t.Fatalf("seed spent=%+v, want 80000 tokens and 1 turn", st.Spent)
	}
	if st.Remaining.Tokens != st.Margin.Tokens || !st.AtMargin || st.Dispatch {
		t.Fatalf("restored task near the cap: remaining=%d margin=%d at=%v dispatch=%v",
			st.Remaining.Tokens, st.Margin.Tokens, st.AtMargin, st.Dispatch)
	}
	if st.Estimate.Tokens != agent.DefaultWorkerEstimateTokens || st.Estimate.Turns != agent.DefaultWorkerEstimateTurns {
		t.Fatalf("estimate=%+v, want the defaults (worker history is not restored)", st.Estimate)
	}

	l.Record(llm.Usage{InputTokens: 1000})
	l.BeginWrapup()
	e.settling.Store(task.ID, true)
	e.resetSettledRun(task.ID)
	if e.isSettling(task.ID) {
		t.Fatal("revived run is still marked settling")
	}
	again := testBudgetLedger(t, e, task.ID)
	if again == l {
		t.Fatal("revive reused the deleted ledger")
	}
	got := again.State()
	if got.Spent.Tokens != 80_000 || got.Spent.Turns != 1 {
		t.Fatalf("reseed spent=%+v, want the usage row and not the in-memory extra", got.Spent)
	}
	if got.Remaining.Tokens != got.Margin.Tokens || got.Dispatch {
		t.Fatalf("reseed still past the wrap-up margin: remaining=%d margin=%d dispatch=%v",
			got.Remaining.Tokens, got.Margin.Tokens, got.Dispatch)
	}
}

// Repro for #705: a task whose lifetime spend has already exceeded its budget
// plus wrap-up reserve must cancel any in-flight exec and skip the final
// planner round during settleTask (0 additional LLM calls).
func TestHardExhaustedBudgetSkipsFinalPlannerRound(t *testing.T) {
	clearBudgetEnv(t)
	t.Setenv("ARTEX_TASK_BUDGET_TOKENS", "250000")
	e := NewEngine(nil)
	plannerCalls := 0
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) {
		plannerCalls++
		return nil, nil
	})
	task := &Task{ID: "705"}
	execCtx := e.execContextFor(context.Background(), task.ID)
	l := testBudgetLedger(t, e, task.ID)
	// Exact scale from #705: 347,003 tokens spent against a 250,000 token cap.
	l.RestoreSpend(agent.Spend{Tokens: 347_003, Turns: 12})
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, stop := e.budgetStop(ctx, task); !stop {
		t.Fatal("budgetStop did not stop a hard-exhausted task")
	}
	if plannerCalls != 0 {
		t.Fatalf("hard-exhausted budgetStop attempted final planner round (resolver called %d times)", plannerCalls)
	}
	if !errors.Is(context.Cause(execCtx), agent.AbortSettleDrainTimeout) {
		t.Fatalf("hard-exhausted settle did not cancel in-flight exec context: cause=%v", context.Cause(execCtx))
	}
}

func TestDeadlineSettleHonorsHardBudget(t *testing.T) {
	t.Parallel()
	const hardCap = 270_000 // 250k configured + 20k wrap-up reserve
	for _, tc := range []struct {
		name        string
		spent       int64
		duringDrain int
		wantResolve int
		wantCause   error
	}{
		{name: "below cap", spent: hardCap - 1, wantResolve: 1},
		{name: "at cap on entry", spent: hardCap, wantCause: agent.AbortSettleDrainTimeout},
		{name: "last token during drain", spent: hardCap - 1, duringDrain: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e := NewEngine(nil)
				task := &Task{ID: "705"}
				ledger := agent.NewBudgetLedger(agent.NewBudget(250_000, 0), agent.NewBudget(0, 0))
				ledger.RestoreSpend(agent.Spend{Tokens: tc.spent})
				e.budgets.Store(task.ID, ledger)
				execCtx := e.execContextFor(t.Context(), task.ID)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				resolved := 0
				e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) {
					resolved++
					cancel() // stop at the resolver without calling a model
					return nil, nil
				})

				if tc.duringDrain == 0 {
					e.settleTask(ctx, task, false)
				} else {
					if !e.beginTaskOperation(task.ID) {
						t.Fatal("could not register the in-flight operation")
					}
					done := make(chan struct{})
					go func() {
						e.settleTask(ctx, task, false)
						close(done)
					}()
					synctest.Wait() // settlement is waiting for this operation
					ledger.Record(llm.Usage{InputTokens: tc.duringDrain})
					e.decInflight(task.ID)
					<-done
				}
				if resolved != tc.wantResolve {
					t.Errorf("planner resolutions = %d, want %d", resolved, tc.wantResolve)
				}
				if got := context.Cause(execCtx); !errors.Is(got, tc.wantCause) {
					t.Errorf("exec cancellation cause = %v, want %v", got, tc.wantCause)
				}
			})
		})
	}
}

// budgetStop must account for the planner round's own estimated cost, not just
// the next worker's estimate, so it stops before starting a planner round whose
// cost would leave too little budget to dispatch any worker.
func TestBudgetStopReservesPlannerRoundCost(t *testing.T) {
	clearBudgetEnv(t)
	t.Setenv("ARTEX_TASK_BUDGET_TOKENS", "250000")
	t.Setenv("ARTEX_TASK_BUDGET_TURNS", "150")
	t.Setenv("ARTEX_INTENT_BUDGET_TOKENS", "30000")
	t.Setenv("ARTEX_INTENT_BUDGET_TURNS", "10")

	e := NewEngine(nil)
	task := &Task{ID: "706"}
	// Run one metered planner round via budgetRoundCtx + llmrec.Wrap (40k tokens).
	rctx := budgetRoundCtx(context.Background(), testBudgetLedger(t, e, task.ID), false)
	rec := llmrec.Wrap(stopReasonProvider{stop: "end_turn"}, nil, "model", "profile", "", "", func() bool { return false })
	for _, err := range rec.Stream(rctx, llm.CompletionRequest{}) {
		if err != nil {
			t.Fatal(err)
		}
	}
	// Simulate a 40k-token planner round and finish its meter.
	l := testBudgetLedger(t, e, task.ID)
	pm := l.StartPlannerRound(false)
	pm.Record(llm.Usage{InputTokens: 39_959}) // +41 from stream = 40,000 total
	pm.Finish()

	// Add 155k worker/other spend -> 195k spent, 55k remaining:
	// Worker estimate (30k) still fits (budgetBlocksClaim == false),
	// but planner (40k) + worker (30k) = 70k > 55k.
	l.Record(llm.Usage{InputTokens: 155_000})
	if e.budgetBlocksClaim(task.ID) {
		t.Fatal("worker claim should still fit at 55k remaining vs 30k intent cap")
	}
	if err := e.checkPlanBudget(task.ID); err == nil {
		t.Fatal("new planner round allowed when planner+worker estimate exceeds remaining")
	}
	// budgetStop must reach the same decision from Plan alone, without a pre-marked
	// wrap-up. The bounded context only shortens the settle sequence's final-round
	// wait; it does not affect the gate under test.
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, stop := e.budgetStop(ctx, task); !stop {
		t.Fatal("budgetStop did not stop a planner round that cannot afford planner+worker")
	}
}

// Repro for #705: agent-triggered revival (set_goals / add_intent via
// reviveTaskFromAgent) must not revive timed-out, settling, or budget-exhausted
// tasks, and admitTask must refuse reviving any terminal task whose configured
// run budget is already exhausted.
func TestReviveGuardsPreventTimeoutSettlingAndBudgetLoops(t *testing.T) {
	newTestServer := func(task *Task) *Server {
		e := NewEngine(nil)
		m := &Manager{tasks: map[string]*Task{task.ID: task}}
		return &Server{m: m, engine: e, ctx: context.Background()}
	}

	t.Run("agent revival refuses timed-out task even without token budget", func(t *testing.T) {
		clearBudgetEnv(t)
		task := &Task{ID: "101", Status: "timeout"}
		s := newTestServer(task)
		if _, err := s.admitTaskWhen(task, "resume", false, true, false); err == nil || !strings.Contains(err.Error(), "timed out") {
			t.Fatalf("agent revival of timed-out task = %v, want timed-out refusal", err)
		}
		s.reviveTaskFromAgent(task)
		if got := task.lifecycleSnapshot().Status; got != "timeout" {
			t.Fatalf("status after reviveTaskFromAgent = %q, want timeout", got)
		}
	})

	t.Run("admission refuses while in-flight settlement is active", func(t *testing.T) {
		clearBudgetEnv(t)
		task := &Task{ID: "102", Status: "running"}
		s := newTestServer(task)
		s.engine.settling.Store(task.ID, true)
		if _, err := s.admitTask(task, "resume"); err == nil || !strings.Contains(err.Error(), "settling") {
			t.Fatalf("admitTask during in-flight settle = %v, want settling refusal", err)
		}
		if _, err := s.admitTaskWhen(task, "resume", false, true, false); err == nil || !strings.Contains(err.Error(), "settling") {
			t.Fatalf("agent revival during in-flight settle = %v, want settling refusal", err)
		}
		if !s.engine.isSettling(task.ID) {
			t.Fatal("refused revival cleared settling barrier")
		}
	})

	t.Run("terminal task with exhausted budget cannot be revived", func(t *testing.T) {
		clearBudgetEnv(t)
		t.Setenv("ARTEX_TASK_BUDGET_TOKENS", "250000")
		t.Setenv("ARTEX_INTENT_BUDGET_TOKENS", "30000")
		for _, status := range []string{"timeout", "done"} {
			task := &Task{ID: "103", Status: status}
			s := newTestServer(task)
			l := testBudgetLedger(t, s.engine, task.ID)
			l.RestoreSpend(agent.Spend{Tokens: 250_000, Turns: 20})
			if _, err := s.admitTask(task, "resume"); err == nil || !strings.Contains(err.Error(), "budget is exhausted") {
				t.Fatalf("admitTask on budget-exhausted %s task = %v, want budget exhaustion refusal", status, err)
			}
			if _, err := s.admitTaskWhen(task, "resume", false, true, false); err == nil {
				t.Fatalf("agent revival on budget-exhausted %s task succeeded, want refusal", status)
			}
			if got := testBudgetLedger(t, s.engine, task.ID); got != l {
				t.Fatal("refused revival dropped or replaced the budget ledger")
			}
		}
	})
}

type usageEchoProvider struct {
	usage llm.Usage
}

func (p usageEchoProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("ok")}}, "end_turn", p.usage, nil
}

func (p usageEchoProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: p.usage}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop, StopReason: "end_turn"}, nil)
	}
}

func TestEngineCostBudgetLiveMeteringAndWrapup(t *testing.T) {
	clearBudgetEnv(t)
	// Task cap 0.50 (margin 0.025 -> 0.475 available above reserve), intent cap 0.30.
	t.Setenv("ARTEX_TASK_BUDGET_COST", "0.50")
	t.Setenv("ARTEX_INTENT_BUDGET_COST", "0.30")

	e := NewEngine(nil)
	e.priceCacheMu.Lock()
	e.priceCacheAt = time.Now()
	e.priceCacheByName = map[string]*pgdb.LLMProfile{
		"priced": {
			Name:                "priced",
			PriceInputPerM:      2.0,
			PriceOutputPerM:     4.0,
			PriceCacheReadPerM:  0.2,
			PriceCacheWritePerM: 2.5,
		},
	}
	e.priceCacheMu.Unlock()

	task := &Task{ID: "cost-live-1"}
	l := testBudgetLedger(t, e, task.ID)

	// One call: 100k input (20k cache read, 80k fresh -> 0.16 + 0.004) + 10k output (0.04) = 0.204 = 204,000 micros.
	callUsage := llm.Usage{InputTokens: 100_000, CacheReadTokens: 20_000, OutputTokens: 10_000}
	rec := llmrec.Wrap(usageEchoProvider{usage: callUsage}, nil, "m", "priced", "", "", func() bool { return false })

	// Planner round live cost metering via e.budgetRoundCtx + llmrec.Wrap (Stream).
	// 10k fresh input (0.02) + 5k output (0.02) = 0.04 = 40,000 micros.
	planRec := llmrec.Wrap(usageEchoProvider{usage: llm.Usage{InputTokens: 10_000, OutputTokens: 5_000}}, nil, "m", "priced", "", "", func() bool { return false })
	pctx := e.budgetRoundCtx(context.Background(), task.ID, l, false)
	for _, err := range planRec.Stream(pctx, llm.CompletionRequest{}) {
		if err != nil {
			t.Fatal(err)
		}
	}
	if l.State().Spent.CostMicros != 40_000 {
		t.Fatalf("after planner call: spent=%d, want 40000", l.State().Spent.CostMicros)
	}

	// Worker run 1: 1 call (0.204) -> total 0.244, within 0.30 intent cap and 0.475 task available.
	wctx, meter := e.budgetIntent(context.Background(), task.ID, l)
	if _, _, _, err := rec.Complete(wctx, llm.CompletionRequest{}); err != nil {
		t.Fatal(err)
	}
	if meter.Exhausted() || l.State().Spent.CostMicros != 244_000 {
		t.Fatalf("after 1st worker call: spent=%d exhausted=%v, want 244000 / false", l.State().Spent.CostMicros, meter.Exhausted())
	}

	// Second call in same intent (+0.204 -> intent spent 0.408 > 0.30 intent cap, total 0.448): exhausts worker.
	if _, _, _, err := rec.Complete(wctx, llm.CompletionRequest{}); err != nil {
		t.Fatal(err)
	}
	if !meter.Exhausted() || l.State().Spent.CostMicros != 448_000 {
		t.Fatalf("after 2nd worker call: spent=%d exhausted=%v, want 448000 / true", l.State().Spent.CostMicros, meter.Exhausted())
	}
	noSteer := func() (string, bool) { return "", false }
	h := steerHooks{drain: noSteer, budget: meter}
	if block, msg, _ := h.PreToolUse(context.Background(), "Bash", nil); !block || msg != agent.WorkerBudgetWrapup {
		t.Fatalf("exhausted cost intent must block Bash with WorkerBudgetWrapup: block=%v msg=%q", block, msg)
	}
	if block, _, _ := h.PreToolUse(context.Background(), "record_fact", nil); block {
		t.Fatal("exhausted cost intent must still allow record_fact")
	}
	meter.Finish()

	// Remaining is 0.092 (< observed worker estimate capped at intent 0.30):
	// worker claims are blocked and budgetStop triggers forced wrap-up.
	if !e.budgetBlocksClaim(task.ID) {
		t.Fatal("expected worker claim blocked once remaining cost < worker estimate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, stop := e.budgetStop(ctx, task); !stop {
		t.Fatal("expected budgetStop to force wrap-up when cost budget cannot afford another worker")
	}
}

func TestEngineCostBudgetUnpricedProfileWarnsOnceNonBlocking(t *testing.T) {
	clearBudgetEnv(t)
	t.Setenv("ARTEX_TASK_BUDGET_COST", "0.10")

	e := NewEngine(nil)
	e.priceCacheMu.Lock()
	e.priceCacheAt = time.Now()
	e.priceCacheByName = map[string]*pgdb.LLMProfile{
		"unpriced": {Name: "unpriced"},
	}
	e.priceCacheMu.Unlock()

	var logBuf bytes.Buffer
	origOut := log.Writer()
	log.SetOutput(&logBuf)
	t.Cleanup(func() { log.SetOutput(origOut) })

	task := &Task{ID: "cost-unpriced-1"}
	l := testBudgetLedger(t, e, task.ID)
	wctx, meter := e.budgetIntent(context.Background(), task.ID, l)
	rec := llmrec.Wrap(usageEchoProvider{usage: llm.Usage{InputTokens: 500_000, OutputTokens: 100_000}}, nil, "m", "unpriced", "", "", func() bool { return false })

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if _, _, _, err := rec.Complete(wctx, llm.CompletionRequest{}); err != nil {
				t.Errorf("Complete error: %v", err)
			}
		})
	}
	wg.Wait()

	if meter.Exhausted() || l.State().Spent.CostMicros != 0 || !l.State().Dispatch {
		t.Fatalf("unpriced profile must count 0 cost and not block: spent=%+v exhausted=%v dispatch=%v",
			l.State().Spent, meter.Exhausted(), l.State().Dispatch)
	}
	const wantMsg = `cost budget active but LLM profile "unpriced" has no prices configured`
	if got := strings.Count(logBuf.String(), wantMsg); got != 1 {
		t.Fatalf("unpriced warning logged %d times, want 1; log:\n%s", got, logBuf.String())
	}
}

func TestEngineCostBudgetRestoresSpendFromUsage(t *testing.T) {
	clearBudgetEnv(t)
	// Task cap 1.00 (margin 0.05 -> 0.95 above reserve).
	t.Setenv("ARTEX_TASK_BUDGET_USD", "1.00")

	// Closed DB must fail closed when restoring cost spend.
	closed, err := sql.Open("pgx", "")
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()
	failEng := NewEngine(&Manager{pg: &pgdb.DB{DB: closed}})
	if _, err := failEng.budgetFor("closed-cost-task"); err == nil {
		t.Fatal("expected closed DB to fail cost budget restore")
	}

	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		pgdb.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })

	profName := "budget-cost-prof-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	pid, err := m.pg.SaveProfile(&pgdb.LLMProfile{
		Name:                profName,
		Format:              "anthropic",
		Model:               "m",
		APIKey:              "k",
		PriceInputPerM:      2.0,
		PriceOutputPerM:     4.0,
		PriceCacheReadPerM:  0.2,
		PriceCacheWritePerM: 2.5,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, pid) })

	taskID := strconv.FormatInt(time.Now().UnixNano(), 10)
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, taskID) })

	// 400k fresh input (0.80) + 37.5k output (0.15) = 0.95 = 950,000 micros (lands exactly at 0.05 reserve).
	// Chat row (2.00) must be excluded.
	for _, row := range []*pgdb.LLMUsage{
		{TaskID: taskID, Worker: "planner", ProfileName: profName, InputTokens: 400_000, OutputTokens: 37_500, Status: "ok"},
		{TaskID: taskID, Worker: "chat", ProfileName: profName, InputTokens: 1_000_000, Status: "ok"},
	} {
		if err := m.pg.InsertLLMUsage(row); err != nil {
			t.Fatal(err)
		}
	}

	e := NewEngine(m)
	l := testBudgetLedger(t, e, taskID)
	st := l.State()
	if st.Spent.CostMicros != 950_000 || st.Remaining.CostMicros != 50_000 || !st.AtMargin || st.Dispatch || st.Plan {
		t.Fatalf("restored cost state = %+v, want spent=950000 remaining=50000 AtMargin=true Dispatch=false Plan=false", st)
	}
	if !e.budgetBlocksClaim(taskID) {
		t.Fatal("restored task at cost reserve must block worker claims")
	}
}

func TestEngineCostBudgetPricingFailureReconcilesWithoutFalseUnpricedWarning(t *testing.T) {
	clearBudgetEnv(t)
	// Task cap 0.30 (reserve 0.02 -> 0.28 above reserve), intent cap 0.25.
	t.Setenv("ARTEX_TASK_BUDGET_COST", "0.30")
	t.Setenv("ARTEX_INTENT_BUDGET_COST", "0.25")

	var mu sync.Mutex
	failLookup := true
	e := NewEngine(nil)
	e.priceListFn = func() ([]*pgdb.LLMProfile, error) {
		mu.Lock()
		defer mu.Unlock()
		if failLookup {
			return nil, errors.New("db temporarily unavailable")
		}
		return []*pgdb.LLMProfile{{
			Name:            "priced",
			PriceInputPerM:  2.0,
			PriceOutputPerM: 4.0,
		}}, nil
	}

	var logBuf bytes.Buffer
	origOut := log.Writer()
	log.SetOutput(&logBuf)
	t.Cleanup(func() { log.SetOutput(origOut) })

	task := &Task{ID: "cost-lookup-fail-1"}
	l := testBudgetLedger(t, e, task.ID)
	wctx, meter := e.budgetIntent(context.Background(), task.ID, l)
	// 100k input (0.20) + 25k output (0.10) = 0.30 = 300,000 micros.
	rec := llmrec.Wrap(usageEchoProvider{usage: llm.Usage{InputTokens: 100_000, OutputTokens: 25_000}}, nil, "m", "priced", "", "", func() bool { return false })

	if _, _, _, err := rec.Complete(wctx, llm.CompletionRequest{}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(logBuf.String(), "has no prices configured") {
		t.Fatalf("pricing lookup failure falsely logged unpriced warning:\n%s", logBuf.String())
	}
	if !strings.Contains(logBuf.String(), "failed to load LLM profiles for cost metering") {
		t.Fatalf("pricing lookup failure was not logged:\n%s", logBuf.String())
	}
	// While DB lookup continues to fail, budgetFor must fail closed instead of
	// treating unresolved spend as 0.
	if _, err := e.budgetFor(task.ID); err == nil {
		t.Fatal("budgetFor succeeded while unresolved cost spend could not be reconciled")
	}
	if !e.budgetBlocksClaim(task.ID) {
		t.Fatal("budgetBlocksClaim must fail closed while unresolved cost spend cannot be reconciled")
	}

	// Recover pricing lookup; budgetFor reconciles the deferred spend into both
	// the task ledger and the intent meter without adding duplicate tokens/turns.
	mu.Lock()
	failLookup = false
	mu.Unlock()

	gotLedger, err := e.budgetFor(task.ID)
	if err != nil {
		t.Fatalf("budgetFor after pricing recovery failed: %v", err)
	}
	if gotLedger != l {
		t.Fatal("budgetFor replaced existing ledger during reconciliation")
	}
	st := l.State()
	if st.Spent.CostMicros != 300_000 || st.Spent.Tokens != 125_000 || st.Spent.Turns != 1 {
		t.Fatalf("reconciled spend = %+v, want cost=300000 tokens=125000 turns=1", st.Spent)
	}
	if !meter.Exhausted() || !e.budgetBlocksClaim(task.ID) {
		t.Fatalf("reconciled spend did not enforce cost cap: exhausted=%v blocksClaim=%v",
			meter.Exhausted(), e.budgetBlocksClaim(task.ID))
	}
}

func TestEngineProfilePricingRejectsStaleSnapshotAfterInvalidation(t *testing.T) {
	t.Parallel()
	e := NewEngine(nil)
	inFirstFetch := make(chan struct{})
	releaseFirstFetch := make(chan struct{})
	var mu sync.Mutex
	calls := 0
	e.priceListFn = func() ([]*pgdb.LLMProfile, error) {
		mu.Lock()
		calls++
		callNum := calls
		mu.Unlock()
		if callNum == 1 {
			close(inFirstFetch)
			<-releaseFirstFetch
			return []*pgdb.LLMProfile{{Name: "p", PriceInputPerM: 1.0}}, nil
		}
		return []*pgdb.LLMProfile{{Name: "p", PriceInputPerM: 10.0}}, nil
	}

	done := make(chan *pgdb.LLMProfile, 1)
	go func() {
		p, err := e.profileForPricing("p")
		if err != nil {
			t.Errorf("profileForPricing: %v", err)
		}
		done <- p
	}()

	<-inFirstFetch
	e.invalidateProfilePricing()
	close(releaseFirstFetch)

	first := <-done
	if first == nil || first.PriceInputPerM != 10.0 {
		t.Fatalf("concurrent reader returned stale profile after invalidation: %+v, want PriceInputPerM=10.0", first)
	}
	second, err := e.profileForPricing("p")
	if err != nil {
		t.Fatal(err)
	}
	if second == nil || second.PriceInputPerM != 10.0 {
		t.Fatalf("cached profile after invalidation = %+v, want PriceInputPerM=10.0", second)
	}
}

type deadlineBudgetProbeProvider struct {
	mu          sync.Mutex
	calls       int
	prompts     []string
	firstUsage  llm.Usage
	secondUsage llm.Usage
}

func (p *deadlineBudgetProbeProvider) recordReq(req llm.CompletionRequest) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	for _, m := range req.Messages {
		for _, b := range m.Content {
			if b.Text != "" {
				p.prompts = append(p.prompts, b.Text)
			}
		}
	}
	return p.calls
}

func (p *deadlineBudgetProbeProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return accumulateStreamForTest(ctx, p.Stream, req)
}

func (p *deadlineBudgetProbeProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	n := p.recordReq(req)
	events := []llm.StreamEvent{
		{Type: llm.SEMessageStart, Usage: p.secondUsage},
		{Type: llm.SETextDelta, Text: "done"},
		{Type: llm.SEMessageDelta, StopReason: "end_turn"},
		{Type: llm.SEMessageStop, StopReason: "end_turn"},
	}
	if n == 1 {
		events = []llm.StreamEvent{
			{Type: llm.SEMessageStart, Usage: p.firstUsage},
			{Type: llm.SEToolUseStart, ToolID: "call_1", ToolName: "graph_overview"},
			{Type: llm.SEToolInputJSON, Text: `{}`},
			{Type: llm.SEMessageDelta, StopReason: "tool_use"},
			{Type: llm.SEMessageStop, StopReason: "tool_use"},
		}
	}
	return func(yield func(llm.StreamEvent, error) bool) {
		for _, ev := range events {
			if !yield(ev, nil) {
				return
			}
		}
	}
}

func TestDeadlineFinalPlannerRoundMetersCostAndEnforcesHardCeiling(t *testing.T) {
	clearBudgetEnv(t)
	// Task cap 0.10 (reserve 0.02 -> hard ceiling at 0.12 = 120,000 micros).
	t.Setenv("ARTEX_TASK_BUDGET_COST", "0.10")

	f := newTargetScopeFixture(t)
	task := f.newTask(t)
	f.e.priceListFn = func() ([]*pgdb.LLMProfile, error) {
		return []*pgdb.LLMProfile{{
			Name:            "priced",
			PriceInputPerM:  2.0,
			PriceOutputPerM: 4.0,
		}}, nil
	}

	// First LLM response spends 70k fresh input (0.14 = 140,000 micros), which
	// breaches the 0.12 hard ceiling and requests a tool call so the planner
	// harness would normally issue a second LLM request.
	probe := &deadlineBudgetProbeProvider{
		firstUsage:  llm.Usage{InputTokens: 70_000},
		secondUsage: llm.Usage{InputTokens: 10_000},
	}
	wrapped := llmrec.Wrap(probe, nil, "test-model", "priced", "", "", func() bool { return false })
	f.usePlanner(wrapped)

	ledger := testBudgetLedger(t, f.e, task.ID)
	f.e.runFinalPlannerRound(context.Background(), task, false, ledger)

	st := ledger.State()
	if st.Spent.CostMicros != 140_000 || st.Spent.Turns != 1 || !st.HardExhausted {
		t.Fatalf("deadline final round did not meter cost into ledger: spent=%+v hardExhausted=%v", st.Spent, st.HardExhausted)
	}
	probe.mu.Lock()
	gotCalls := probe.calls
	joinedPrompts := strings.Join(probe.prompts, "\n")
	probe.mu.Unlock()
	if gotCalls != 1 {
		t.Fatalf("deadline final round sent %d LLM requests after breaching hard ceiling, want 1", gotCalls)
	}
	if !strings.Contains(joinedPrompts, "Task endgame wrap-up") {
		t.Fatalf("deadline final round missing timeout endgame instruction")
	}
	if strings.Contains(joinedPrompts, "Task budget wrap-up") {
		t.Fatalf("deadline final round should not inject budget wrap-up instruction")
	}
}

func TestDeadlineFinalPlannerRoundCtxMetersWithoutBudgetWrapup(t *testing.T) {
	clearBudgetEnv(t)
	// Task cap 0.10 (reserve 0.02 -> hard ceiling at 0.12 = 120,000 micros).
	t.Setenv("ARTEX_TASK_BUDGET_COST", "0.10")

	e := NewEngine(nil)
	e.priceListFn = func() ([]*pgdb.LLMProfile, error) {
		return []*pgdb.LLMProfile{{
			Name:           "priced",
			PriceInputPerM: 2.0,
		}}, nil
	}
	task := &Task{ID: "deadline-ctx-1"}
	ledger := testBudgetLedger(t, e, task.ID)

	// Deadline-triggered final round (budget=false) with active ledger must attach
	// the priced usage sink and meter without switching to budget wrap-up mode.
	fctx := e.finalPlannerRoundCtx(context.Background(), task, false, ledger)
	rec := llmrec.Wrap(usageEchoProvider{usage: llm.Usage{InputTokens: 70_000}}, nil, "m", "priced", "", "", func() bool { return false })
	if _, _, _, err := rec.Complete(fctx, llm.CompletionRequest{}); err != nil {
		t.Fatal(err)
	}
	st := ledger.State()
	if st.Spent.CostMicros != 140_000 || st.Spent.Turns != 1 || !st.HardExhausted {
		t.Fatalf("deadline final round ctx did not meter cost: spent=%+v hardExhausted=%v", st.Spent, st.HardExhausted)
	}
}
