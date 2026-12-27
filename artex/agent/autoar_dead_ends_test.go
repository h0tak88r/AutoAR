package agent

import (
	"fmt"
	"slices"
	"testing"
)

// What a person made possible is no dead end any more: the planner is told to go on with it.
// What they closed as not needed stays one.
func TestDeadEndsWithoutWhatAPersonAnswered(t *testing.T) {
	f := newCheckpointFixture(t)
	blocked := func(summary string) (intent, fact int64) {
		intent = f.named("exhausted", summary)
		return intent, f.fact(intent, map[string]any{"summary": "needs a second account", "outcome": "blocked"})
	}
	orders, first := blocked("orders")
	invoices, second := blocked("invoices")
	closed, third := blocked("carts")
	row := func(intent int64, summary string) string {
		return fmt.Sprintf("#%d %s -> needs a second account", intent, summary)
	}
	check := func(when string, want ...string) {
		t.Helper()
		got := f.deadEnds()
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", when, got, want)
		}
	}
	check("nobody answered", row(orders, "orders"), row(invoices, "invoices"), row(closed, "carts"))
	if err := f.s.AnswerBlocker(t.Context(), "", third, "", "", "not worth it", "not_needed"); err != nil {
		t.Fatal(err)
	}
	if err := f.s.AnswerBlocker(t.Context(), "", first, "", "", "the account is saved", "", second); err != nil {
		t.Fatal(err)
	}
	check("one answer for two", row(closed, "carts"))
}
