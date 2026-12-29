package db

import (
	"fmt"
	"math"
	"testing"
	"time"
)

// Judge calls share the planner or worker sink and count toward the task cap.
// Chat rows for the same task do not, or a restart would tighten the cap.
func TestTaskLLMSpendCountsJudgeNotChat(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	taskID := fmt.Sprintf("spend-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, taskID)
	})
	insert := func(worker string, in, out int) {
		t.Helper()
		if err := d.InsertLLMUsage(&LLMUsage{
			TaskID: taskID, Worker: worker, InputTokens: in, OutputTokens: out, Status: "ok",
		}); err != nil {
			t.Fatal(err)
		}
	}
	insert("judge", 30, 10)
	insert("chat", 1000, 1000)

	tokens, turns, err := d.TaskLLMSpend(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if tokens != 40 || turns != 1 {
		t.Fatalf("tokens=%d turns=%d, want the judge row only (40 tokens, 1 turn)", tokens, turns)
	}
}

func TestUsageCostMicrosMatchesPricingFormula(t *testing.T) {
	t.Parallel()
	priced := &LLMProfile{
		Name:                "priced",
		PriceInputPerM:      2.0,
		PriceOutputPerM:     4.0,
		PriceCacheReadPerM:  0.2,
		PriceCacheWritePerM: 2.5,
	}
	unpriced := &LLMProfile{Name: "unpriced"}

	if got, ok := UsageCostMicros(100_000, 50_000, 0, 0, nil); got != 0 || ok {
		t.Fatalf("nil profile = (%d, %v), want (0, false)", got, ok)
	}
	if got, ok := UsageCostMicros(100_000, 50_000, 0, 0, unpriced); got != 0 || ok {
		t.Fatalf("unpriced profile = (%d, %v), want (0, false)", got, ok)
	}
	if got, ok := UsageCostMicros(100_000, 50_000, 0, 0, &LLMProfile{
		PriceInputPerM: math.NaN(), PriceOutputPerM: math.Inf(1), PriceCacheReadPerM: -1,
	}); got != 0 || ok {
		t.Fatalf("invalid prices = (%d, %v), want (0, false)", got, ok)
	}
	// Zero-token call on a priced profile is still considered priced (no false warning).
	if got, ok := UsageCostMicros(0, 0, 0, 0, priced); got != 0 || !ok {
		t.Fatalf("zero tokens on priced profile = (%d, %v), want (0, true)", got, ok)
	}

	// Matches TestCostSeparatesFreshReadAndWriteBuckets (every case adds 100k output = 400,000 micros).
	for _, tc := range []struct {
		name            string
		in, read, write int64
		want            int64
	}{
		{"fresh", 1_000_000, 0, 0, 2_400_000},
		{"read_only", 1_000_000, 1_000_000, 0, 600_000},
		{"write_only", 1_000_000, 0, 1_000_000, 2_900_000},
		{"mixed", 1_000_000, 200_000, 300_000, 2_190_000},
		{"inconsistent_gateway", 100_000, 200_000, 300_000, 1_190_000}, // fresh clamped to 0
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := UsageCostMicros(tc.in, 100_000, tc.read, tc.write, priced)
			if !ok || got != tc.want {
				t.Fatalf("UsageCostMicros = (%d, %v), want (%d, true)", got, ok, tc.want)
			}
		})
	}
}

func TestTaskLLMSpendCostMicros(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	pricedName, unpricedName := costProfiles(t, d)
	taskID := fmt.Sprintf("spend-cost-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, taskID)
	})

	pricedProfile := &LLMProfile{
		Name:                pricedName,
		PriceInputPerM:      2,
		PriceOutputPerM:     4,
		PriceCacheReadPerM:  0.2,
		PriceCacheWritePerM: 2.5,
	}

	rows := []LLMUsage{
		// fresh 400k*2.0 + 200k*0.2 + 40k*4.0 = 1,000,000 micros (1.00)
		{Worker: "planner", ProfileName: pricedName, InputTokens: 600_000, CacheRead: 200_000, OutputTokens: 40_000},
		// fresh 100k*2.0 + 300k*2.5 + 60k*4.0 = 1,190,000 micros (1.19)
		{Worker: "worker", ProfileName: pricedName, InputTokens: 400_000, CacheWrite: 300_000, OutputTokens: 60_000},
		// fresh clamped to 0 + 200k*0.2 + 300k*2.5 = 790,000 micros (0.79)
		{Worker: "judge", ProfileName: pricedName, InputTokens: 100_000, CacheRead: 200_000, CacheWrite: 300_000},
		// compactor counts too: 50k*2.0 = 100,000 micros (0.10)
		{Worker: "compactor", ProfileName: pricedName, InputTokens: 50_000},
		// Fractional-micro per-call rounding: 1,003 cached input tokens at 0.2 = 200.6 -> 201 micros each.
		// Two calls sum to 402 micros when rounded per call (matching live UsageCostMicros), vs 401 if rounded after summing.
		{Worker: "worker", ProfileName: pricedName, InputTokens: 1_003, CacheRead: 1_003},
		{Worker: "worker", ProfileName: pricedName, InputTokens: 1_003, CacheRead: 1_003},
		// unpriced and missing profiles contribute 0
		{Worker: "worker", ProfileName: unpricedName, InputTokens: 500_000, OutputTokens: 100_000},
		{Worker: "worker", ProfileName: "missing-profile", InputTokens: 500_000, OutputTokens: 100_000},
		// chat is excluded from task run budget
		{Worker: "chat", ProfileName: pricedName, InputTokens: 1_000_000, OutputTokens: 500_000},
	}

	var wantTokens, wantTurns, wantCost int64
	for _, r := range rows {
		r.TaskID, r.Model, r.Status = taskID, "m", "ok"
		if err := d.InsertLLMUsage(&r); err != nil {
			t.Fatal(err)
		}
		if r.Worker != "chat" {
			wantTokens += int64(r.InputTokens + r.OutputTokens)
			wantTurns++
			if r.ProfileName == pricedName {
				m, _ := UsageCostMicros(int64(r.InputTokens), int64(r.OutputTokens), int64(r.CacheRead), int64(r.CacheWrite), pricedProfile)
				wantCost += m
			}
		}
	}

	got, err := d.TaskLLMSpendCostMicros(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if got != wantCost || wantCost != 3_080_402 {
		t.Fatalf("TaskLLMSpendCostMicros = %d, want %d", got, wantCost)
	}

	gotTokens, gotTurns, gotCost, err := d.TaskLLMSpendWithCost(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if gotTokens != wantTokens || gotTurns != wantTurns || gotCost != wantCost {
		t.Fatalf("TaskLLMSpendWithCost = (%d, %d, %d), want (%d, %d, %d)",
			gotTokens, gotTurns, gotCost, wantTokens, wantTurns, wantCost)
	}
}

func TestTaskLLMSpendWithCacheFactor(t *testing.T) {
	// Verify nil DB and empty taskID are safe no-ops without Postgres.
	var nilDB *DB
	if tok, turns, err := nilDB.TaskLLMSpendWithCacheFactor("t1", 0.1); err != nil || tok != 0 || turns != 0 {
		t.Fatalf("nil DB TaskLLMSpendWithCacheFactor = (%d, %d, %v), want (0, 0, nil)", tok, turns, err)
	}
	if tok, turns, cost, err := nilDB.TaskLLMSpendWithCostAndCacheFactor("t1", 0.1); err != nil || tok != 0 || turns != 0 || cost != 0 {
		t.Fatalf("nil DB TaskLLMSpendWithCostAndCacheFactor = (%d, %d, %d, %v), want (0, 0, 0, nil)", tok, turns, cost, err)
	}

	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	taskID := fmt.Sprintf("spend-cache-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, taskID)
	})
	rows := []LLMUsage{
		// fresh 4000 + 0.1*16000 (1600) + 500 = 6100
		{Worker: "worker", InputTokens: 20_000, CacheRead: 16_000, OutputTokens: 500},
		// cold cache: 10000 + 0 + 200 = 10200
		{Worker: "planner", InputTokens: 10_000, CacheRead: 0, OutputTokens: 200},
		// inconsistent gateway (cache_read > input): clamped -> 0 + 0.1*10000 (1000) + 500 = 1500
		{Worker: "judge", InputTokens: 10_000, CacheRead: 15_000, OutputTokens: 500},
		// per-call rounding: 0.1*1005 = 100.5 -> 101
		{Worker: "compactor", InputTokens: 1_005, CacheRead: 1_005, OutputTokens: 0},
		// chat excluded
		{Worker: "chat", InputTokens: 50_000, CacheRead: 0, OutputTokens: 1_000},
	}
	for _, r := range rows {
		r.TaskID, r.Model, r.Status = taskID, "m", "ok"
		if err := d.InsertLLMUsage(&r); err != nil {
			t.Fatal(err)
		}
	}

	tok, turns, err := d.TaskLLMSpendWithCacheFactor(taskID, 0.1)
	if err != nil {
		t.Fatal(err)
	}
	if tok != 17_901 || turns != 4 {
		t.Fatalf("TaskLLMSpendWithCacheFactor(0.1) = (%d, %d), want (17901, 4)", tok, turns)
	}
	tokCost, turnsCost, _, err := d.TaskLLMSpendWithCostAndCacheFactor(taskID, 0.1)
	if err != nil {
		t.Fatal(err)
	}
	if tokCost != 17_901 || turnsCost != 4 {
		t.Fatalf("TaskLLMSpendWithCostAndCacheFactor(0.1) = (%d, %d), want (17901, 4)", tokCost, turnsCost)
	}

	// Factor 0.145 with 100 input and 100 cache_read -> exact decimal 14.5 -> 15.
	halfTaskID := fmt.Sprintf("spend-cache-half-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, halfTaskID)
	})
	if err := d.InsertLLMUsage(&LLMUsage{
		TaskID: halfTaskID, Worker: "worker", Model: "m", Status: "ok",
		InputTokens: 100, CacheRead: 100,
	}); err != nil {
		t.Fatal(err)
	}
	if tok, turns, err := d.TaskLLMSpendWithCacheFactor(halfTaskID, 0.145); err != nil || tok != 15 || turns != 1 {
		t.Fatalf("TaskLLMSpendWithCacheFactor(0.145) = (%d, %d, %v), want (15, 1, nil)", tok, turns, err)
	}
	if tok, turns, _, err := d.TaskLLMSpendWithCostAndCacheFactor(halfTaskID, 0.145); err != nil || tok != 15 || turns != 1 {
		t.Fatalf("TaskLLMSpendWithCostAndCacheFactor(0.145) = (%d, %d, %v), want (15, 1, nil)", tok, turns, err)
	}

	// Default 1.0 factor clamps negative input/output separately before summing.
	clampTaskID := fmt.Sprintf("spend-clamp-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, clampTaskID)
	})
	if err := d.InsertLLMUsage(&LLMUsage{
		TaskID: clampTaskID, Worker: "worker", Model: "m", Status: "ok",
		InputTokens: -50, OutputTokens: 20,
	}); err != nil {
		t.Fatal(err)
	}
	if tok, turns, err := d.TaskLLMSpend(clampTaskID); err != nil || tok != 20 || turns != 1 {
		t.Fatalf("TaskLLMSpend clamped = (%d, %d, %v), want (20, 1, nil)", tok, turns, err)
	}
	if tok, turns, _, err := d.TaskLLMSpendWithCost(clampTaskID); err != nil || tok != 20 || turns != 1 {
		t.Fatalf("TaskLLMSpendWithCost clamped = (%d, %d, %v), want (20, 1, nil)", tok, turns, err)
	}
}
