package db

import (
	"math"
	"strconv"
	"testing"
	"time"
)

func TestHuntCosts(t *testing.T) {
	d, _, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })
	hunt := func(name string) string {
		task, err := d.CreateTask(name, "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })
		return strconv.FormatInt(task.ID, 10)
	}
	call := func(task, model string, at time.Time, input, cached, output int) {
		t.Helper()
		if _, err := d.Exec(`INSERT INTO llm_usage(ts, task_id, model, input_tokens, cache_read, output_tokens, status) VALUES ($1,$2,$3,$4,$5,$6,'ok')`,
			at, task, model, input, cached, output); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, task) })
	}
	peak := time.Date(2026, 10, 16, 9, 59, 0, 0, time.UTC)    // Friday
	evening := time.Date(2026, 10, 16, 10, 0, 0, 0, time.UTC) // the same day, after the peak
	saturday := time.Date(2026, 10, 17, 7, 0, 0, 0, time.UTC) // an hour of the peak on a weekday
	scale, scalePlan := hunt("scale"), hunt("scalePlan")
	paid, plan, sold, none, vercel, moat := hunt("paid"), hunt("plan"), hunt("sold"), hunt("none"), hunt("vercel"), hunt("moat")
	call(paid, "deepseek/deepseek-v4.1-flash", peak, 1_000_000, 400_000, 500_000)     // 0.7824
	call(paid, "deepseek-v4.1-flash", evening, 1_000_000, 400_000, 500_000)           // 0.3912
	call(paid, "deepseek/DeepSeek-V4.1-Flash", saturday, 1_000_000, 400_000, 500_000) // 0.3912
	call(paid, "deepseek-flash", saturday, 100, 2_000_000, 0)                         // more cached than there was
	call(paid, "vendor/some-model:free", peak, 1_000_000, 0, 1_000_000)
	call(paid, "vendor/some-model", peak, 1_000_000, 0, 1_000_000)
	call(paid, "claude-sonnet-5-6", peak, 1_000_000, 0, 1_000_000)
	call(plan, "claude-opus-5-6", peak, 10, 0, 10)
	call(sold, "openrouter/claude-opus-5-6", peak, 10, 0, 10)
	call(sold, "vercel/anthropic/claude-opus-5.6", peak, 10, 0, 10)
	call(none, "vendor/some-model", peak, 0, 0, 0) // it failed
	call(vercel, "vercel/deepseek/deepseek-v4.1-flash", peak, 1_000_000, 400_000, 500_000)
	call(vercel, "vercel/deepseek/deepseek-v4.1-flash", evening, 1_000_000, 400_000, 500_000)
	call(moat, "moat/deepseek/deepseek-v4.1-flash", peak, 1_000_000, 400_000, 500_000)       // 0.31296
	call(moat, "moat/deepseek/deepseek-v4.1-flash", evening, 1_000_000, 400_000, 500_000)    // 0.15648
	call(scale, "openscale/deepseek/deepseek-v4.1-flash", peak, 1_000_000, 400_000, 500_000) // 0.1572
	call(scale, "openscale/deepseek/deepseek-v4.1-flash", saturday, 1_000_000, 400_000, 500_000)
	call(scale, "openscale/vendor/some-model", peak, 1_000_000, 0, 0)
	call(scalePlan, "openscale-plan/deepseek/deepseek-v4.1-flash", peak, 1_000_000, 400_000, 500_000)

	costs, err := d.HuntCosts(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if c := costs[paid]; math.Abs(c.USD-1.5648) > 1e-6 || c.Plan != 1 || c.Unpriced != 1 {
		t.Errorf("paid: %+v", c)
	}
	if c := costs[vercel]; math.Abs(c.USD-0.7824) > 1e-6 {
		t.Errorf("Vercel has no peak hours: %+v", c)
	}
	if c := costs[moat]; math.Abs(c.USD-0.46944) > 1e-6 {
		t.Errorf("MOAT costs 40%%: %+v", c)
	}
	if c := costs[scale]; math.Abs(c.USD-0.3144) > 1e-6 || c.Unpriced != 1 {
		t.Errorf("OpenScale has its own price at all hours: %+v", c)
	}
	if c := costs[scalePlan]; c != (HuntCost{}) {
		t.Errorf("OpenScale's plan bills no call: %+v", c)
	}
	if c := costs[plan]; c != (HuntCost{Plan: 1}) {
		t.Errorf("plan: %+v", c)
	}
	if c := costs[sold]; c != (HuntCost{Unpriced: 2}) {
		t.Errorf("Claude sold by the call is not on the plan: %+v", c)
	}
	if c, ok := costs[none]; ok {
		t.Errorf("none: %+v", c)
	}
}
