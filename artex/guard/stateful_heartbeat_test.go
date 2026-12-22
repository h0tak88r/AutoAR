package guard

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/hook"
)

func TestGuardPrePostHooksRefreshStatefulLeaseHeartbeat(t *testing.T) {
	t.Setenv(intercept.StatefulLeaseTTLEnv, "300")
	now := time.Date(2026, 11, 27, 22, 0, 0, 0, time.UTC)
	sg := intercept.NewStatefulTargetGuard()
	sg.SetClock(func() time.Time { return now })
	sg.RecordBaseline("task-g", "api.lab.local")
	if ok, _ := sg.AcquireMutationLease("task-g", "api.lab.local", 10); !ok {
		t.Fatal("initial lease acquire failed")
	}

	g := New()
	ctx := intercept.WithStatefulActor(intercept.WithStatefulGuard(context.Background(), sg), "task-g", 10)

	// After 250s (<300s), preToolUse refreshes lastBeat even for a read-only call.
	now = now.Add(250 * time.Second)
	res := g.preToolUse(ctx, hook.Event{ToolName: "WebFetch", Input: json.RawMessage(`{"url":"https://api.lab.local/health"}`)})
	if res.Decision == "block" {
		t.Fatalf("unexpected block on read-only call: %v", res)
	}
	sts := sg.LeaseStatuses("task-g", "api.lab.local")
	if len(sts) != 1 || sts[0].LastHeartbeatAgeSeconds != 0 || sts[0].AgeSeconds != 250 {
		t.Fatalf("expected preToolUse heartbeat reset (beat=0, age=250), got %+v", sts)
	}

	// After 200s more (total held 450s > 300s), even an errored postToolUse resets lastBeat.
	now = now.Add(200 * time.Second)
	g.postToolUse(ctx, hook.Event{ToolName: "Bash", IsError: true, Input: json.RawMessage(`{"command":"sleep 1"}`)})
	sts = sg.LeaseStatuses("task-g", "api.lab.local")
	if len(sts) != 1 || sts[0].LastHeartbeatAgeSeconds != 0 || sts[0].AgeSeconds != 450 || sts[0].Stale {
		t.Fatalf("expected postToolUse(err) heartbeat reset (beat=0, age=450, stale=false), got %+v", sts)
	}
}

func TestGuardPreToolUseEnforcesStatefulCheckWithoutInterceptor(t *testing.T) {
	sg := intercept.NewStatefulTargetGuard()
	// Intent 10 holds the mutation lease for api.lab.local; intent 20 must be blocked.
	sg.RecordBaseline("task-g", "api.lab.local")
	if ok, _ := sg.AcquireMutationLease("task-g", "api.lab.local", 10); !ok {
		t.Fatal("initial lease acquire failed")
	}

	evLease := hook.Event{
		ToolName: "WebFetch",
		Input:    json.RawMessage(`{"url":"https://api.lab.local/mutate","method":"POST"}`),
	}
	evNoBaseline := hook.Event{
		ToolName: "WebFetch",
		Input:    json.RawMessage(`{"url":"https://fresh.lab.local/mutate","method":"POST"}`),
	}
	evReadOnly := hook.Event{
		ToolName: "WebFetch",
		Input:    json.RawMessage(`{"url":"https://api.lab.local/status","method":"GET"}`),
	}
	ctx := intercept.WithStatefulActor(intercept.WithStatefulGuard(context.Background(), sg), "task-g", 20)

	for _, tc := range []struct {
		name string
		g    *Guard
	}{
		{"nil interceptor (New)", New()},
		{"target-only nil interceptor", NewTargetOnly(nil)},
		{"target-only inactive gate", NewTargetOnly(intercept.New(nil))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if res := tc.g.preToolUse(ctx, evLease); res.Decision != "block" {
				t.Fatalf("expected stateful mutation lease block, got %+v", res)
			}
			if res := tc.g.preToolUse(ctx, evNoBaseline); res.Decision != "block" {
				t.Fatalf("expected stateful missing-baseline block, got %+v", res)
			}
			if res := tc.g.preToolUse(ctx, evReadOnly); res.Decision == "block" {
				t.Fatalf("read-only GET should not be blocked, got %+v", res)
			}
		})
	}
}

// A failed call gives the turn back at once, as far as it ran on after its last change.
func TestGuardEndsTheTurnOfAFailedCall(t *testing.T) {
	intercept.SetHuntLeases(true)
	t.Cleanup(func() { intercept.SetHuntLeases(false) })
	now := time.Date(2026, 11, 27, 22, 0, 0, 0, time.UTC)
	sg := intercept.NewStatefulTargetGuard()
	sg.SetClock(func() time.Time { return now })
	sg.RecordBaseline("task-g", "api.lab.local")
	g := New()
	ctx := intercept.WithStatefulActor(intercept.WithStatefulGuard(t.Context(), sg), "task-g", 10)
	ev := hook.Event{ToolName: "Bash", Input: json.RawMessage(`{"command":"curl -X POST https://api.lab.local/x -d a=1"}`)}
	if res := g.preToolUse(ctx, ev); res.Decision == "block" {
		t.Fatal(res.Message)
	}
	now = now.Add(time.Minute)
	if ok, _ := sg.AcquireMutationLease("task-g", "api.lab.local", 20); ok {
		t.Fatal("a running call lost its turn")
	}
	ev.IsError = true
	g.postToolUse(ctx, ev)
	if ok, by := sg.AcquireMutationLease("task-g", "api.lab.local", 20); !ok {
		t.Errorf("a failed call keeps the turn of #%d", by)
	}
}
