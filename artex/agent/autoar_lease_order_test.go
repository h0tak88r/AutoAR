package agent

import (
	"testing"

	"github.com/Autumn-27/artex/intercept"
)

// An engine that hands out the checks by the line takes every order for a reserved host.
func TestOrderForAReservedHost(t *testing.T) {
	t.Setenv(intercept.StatefulGuardEnv, "on")
	g := intercept.NewStatefulTargetGuard()
	g.AcquireMutationLease("120", "app.example.com", 7)
	ts := &ToolSet{taskID: 120, statefulGuard: g}
	order := intentItem{Summary: "POST a new item to https://app.example.com/items"}
	if ts.checkActiveLeaseForNewIntent(order) == nil {
		t.Fatal("ARTEX refuses it")
	}
	g.UseLine()
	if err := ts.checkActiveLeaseForNewIntent(order); err != nil {
		t.Fatal(err)
	}
}
