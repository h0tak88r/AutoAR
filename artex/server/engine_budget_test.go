package server

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Autumn-27/artex/agent"
	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/llm"
)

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
	for _, k := range []string{"ARTEX_TASK_BUDGET_TOKENS", "ARTEX_TASK_BUDGET_TURNS", "ARTEX_INTENT_BUDGET_TOKENS", "ARTEX_INTENT_BUDGET_TURNS"} {
		t.Setenv(k, "")
	}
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

func TestBudgetRestoreFailureBlocksWithoutCaching(t *testing.T) {
	t.Setenv("ARTEX_TASK_BUDGET_TOKENS", "100000")
	t.Setenv("ARTEX_TASK_BUDGET_TURNS", "")
	t.Setenv("ARTEX_INTENT_BUDGET_TOKENS", "")
	t.Setenv("ARTEX_INTENT_BUDGET_TURNS", "")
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
	t.Setenv("ARTEX_TASK_BUDGET_TOKENS", "100000")
	t.Setenv("ARTEX_TASK_BUDGET_TURNS", "")
	t.Setenv("ARTEX_INTENT_BUDGET_TOKENS", "")
	t.Setenv("ARTEX_INTENT_BUDGET_TURNS", "")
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
	for _, k := range []string{"ARTEX_TASK_BUDGET_TURNS", "ARTEX_INTENT_BUDGET_TOKENS", "ARTEX_INTENT_BUDGET_TURNS"} {
		t.Setenv(k, "")
	}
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
	for _, k := range []string{"ARTEX_TASK_BUDGET_TURNS", "ARTEX_INTENT_BUDGET_TOKENS", "ARTEX_INTENT_BUDGET_TURNS"} {
		t.Setenv(k, "")
	}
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
		for _, k := range []string{"ARTEX_TASK_BUDGET_TOKENS", "ARTEX_TASK_BUDGET_TURNS", "ARTEX_INTENT_BUDGET_TOKENS", "ARTEX_INTENT_BUDGET_TURNS"} {
			t.Setenv(k, "")
		}
		task := &Task{ID: "101", Status: "timeout"}
		s := newTestServer(task)
		if _, err := s.admitTaskWhen(task, "resume", false, true); err == nil || !strings.Contains(err.Error(), "timed out") {
			t.Fatalf("agent revival of timed-out task = %v, want timed-out refusal", err)
		}
		s.reviveTaskFromAgent(task)
		if got := task.lifecycleSnapshot().Status; got != "timeout" {
			t.Fatalf("status after reviveTaskFromAgent = %q, want timeout", got)
		}
	})

	t.Run("admission refuses while in-flight settlement is active", func(t *testing.T) {
		for _, k := range []string{"ARTEX_TASK_BUDGET_TOKENS", "ARTEX_TASK_BUDGET_TURNS", "ARTEX_INTENT_BUDGET_TOKENS", "ARTEX_INTENT_BUDGET_TURNS"} {
			t.Setenv(k, "")
		}
		task := &Task{ID: "102", Status: "running"}
		s := newTestServer(task)
		s.engine.settling.Store(task.ID, true)
		if _, err := s.admitTask(task, "resume"); err == nil || !strings.Contains(err.Error(), "settling") {
			t.Fatalf("admitTask during in-flight settle = %v, want settling refusal", err)
		}
		if _, err := s.admitTaskWhen(task, "resume", false, true); err == nil || !strings.Contains(err.Error(), "settling") {
			t.Fatalf("agent revival during in-flight settle = %v, want settling refusal", err)
		}
		if !s.engine.isSettling(task.ID) {
			t.Fatal("refused revival cleared settling barrier")
		}
	})

	t.Run("terminal task with exhausted budget cannot be revived", func(t *testing.T) {
		t.Setenv("ARTEX_TASK_BUDGET_TOKENS", "250000")
		t.Setenv("ARTEX_TASK_BUDGET_TURNS", "")
		t.Setenv("ARTEX_INTENT_BUDGET_TOKENS", "30000")
		t.Setenv("ARTEX_INTENT_BUDGET_TURNS", "")
		for _, status := range []string{"timeout", "done"} {
			task := &Task{ID: "103", Status: status}
			s := newTestServer(task)
			l := testBudgetLedger(t, s.engine, task.ID)
			l.RestoreSpend(agent.Spend{Tokens: 250_000, Turns: 20})
			if _, err := s.admitTask(task, "resume"); err == nil || !strings.Contains(err.Error(), "budget is exhausted") {
				t.Fatalf("admitTask on budget-exhausted %s task = %v, want budget exhaustion refusal", status, err)
			}
			if _, err := s.admitTaskWhen(task, "resume", false, true); err == nil {
				t.Fatalf("agent revival on budget-exhausted %s task succeeded, want refusal", status)
			}
			if got := testBudgetLedger(t, s.engine, task.ID); got != l {
				t.Fatal("refused revival dropped or replaced the budget ledger")
			}
		}
	})
}
