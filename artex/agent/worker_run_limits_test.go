package agent

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestWorkerRunLimitsLine(t *testing.T) {
	t.Parallel()
	if got := workerRunLimitsLine(context.Background(), 0, 0); got != "" {
		t.Fatalf("expected empty limits line when unbounded, got %q", got)
	}

	meter := NewBudgetLedger(NewBudget(0, 0), NewBudget(50000, 20)).StartIntent()
	ctx := WithIntentMeter(context.Background(), meter)
	got := workerRunLimitsLine(ctx, 180*time.Second, 30)
	for _, want := range []string{"[Run limits]:", "wall_clock=180s", "max_turns=30", "remaining_tokens=50000", "remaining_turns=20"} {
		if !strings.Contains(got, want) {
			t.Fatalf("workerRunLimitsLine = %q, missing %q", got, want)
		}
	}
}
