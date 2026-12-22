package agent

import (
	"context"
	"errors"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

func TestExecInSandboxRefreshesPathGrants(t *testing.T) {
	prev := CurrentSandboxExecutor()
	t.Cleanup(func() { SetSandboxExecutor(prev) })
	released := 0
	runner := &fakeShellRunner{}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{
		TaskID:  "7",
		TaskDir: "/app/data/tasks/7",
		PinPathGrants: func(context.Context) ([]sandbox.PathGrant, func(), error) {
			return []sandbox.PathGrant{{Path: "/srv/fresh", Access: "write"}}, func() { released++ }, nil
		},
	})
	if _, err := ExecInSandbox(ctx, []string{"id"}, "", 1000, nil); err != nil {
		t.Fatal(err)
	}
	if released != 1 {
		t.Fatalf("released grant %d times, want 1", released)
	}
	calls := runner.recorded()
	if len(calls) != 1 || len(calls[0].PathGrants) != 1 || calls[0].PathGrants[0].Path != "/srv/fresh" || calls[0].PathGrants[0].Access != "write" {
		t.Fatalf("exec grants = %+v, want only the refreshed grant", calls)
	}
}

func TestExecInSandboxPathGrantsRefreshFailureFailsClosed(t *testing.T) {
	prev := CurrentSandboxExecutor()
	t.Cleanup(func() { SetSandboxExecutor(prev) })
	runner := &fakeShellRunner{}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{
		TaskID:  "7",
		TaskDir: "/app/data/tasks/7",
		PinPathGrants: func(context.Context) ([]sandbox.PathGrant, func(), error) {
			return nil, nil, errors.New("policy read failed")
		},
	})
	if _, err := ExecInSandbox(ctx, []string{"id"}, "", 1000, nil); err == nil {
		t.Fatal("ExecInSandbox succeeded after path-grant refresh failed")
	}
	if len(runner.recorded()) != 0 {
		t.Fatalf("runner called with stale grants: %+v", runner.recorded())
	}
}
