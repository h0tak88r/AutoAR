//go:build linux

package server

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

// Without the container sandbox a finished task has to stop what its agents left
// running, and only that.
func TestFinishedTaskStopsItsLocalProcesses(t *testing.T) {
	enableLocalKillSubreaper()
	data := t.TempDir()
	start := func(task string) *exec.Cmd {
		dir := filepath.Join(data, "tasks", task, "i1")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", "-c", "setsid sleep 300 & exit 0")
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "ARTEX_EXEC_TASK="+task)
		if err := cmd.Run(); err != nil {
			t.Fatal(err)
		}
		return cmd
	}
	start("1")
	start("2")
	m := &Manager{tasks: map[string]*Task{"1": newTestTaskHandle("1", "done"), "2": newTestTaskHandle("2", "running")}}
	s := &Server{ctx: context.Background(), m: m, engine: NewEngine(m), autoar: testAutoARMode(""), sandboxMode: sandbox.ModeOff,
		chatBusy: map[string]bool{}, chatCancel: map[string]context.CancelCauseFunc{}}
	s.engine.SetSandbox(nil, sandbox.ModeOff, data)
	s.engine.SetKillSwitchConfig(data, ExecPrivilege{})
	count := func(task string) int {
		return len(findLocalTaskPIDs(filepath.Join(data, "tasks", task), ExecPrivilege{}))
	}
	t.Cleanup(func() { _ = KillLocalTaskProcesses(filepath.Join(data, "tasks", "2"), ExecPrivilege{}) })
	if count("1") != 1 || count("2") != 1 {
		t.Fatalf("setup: %d and %d processes, want 1 and 1", count("1"), count("2"))
	}
	m.SetTerminalHook(s.releaseFinishedTaskSandbox)
	m.notifyTerminal("1")
	for end := time.Now().Add(5 * time.Second); count("1") > 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d process(es) of the finished task still run", count("1"))
		}
	}
	if count("2") != 1 {
		t.Fatal("the process of the running task is gone")
	}
}

// Orphans of agent commands end up as children of the server. Each one that
// ended has to be collected, or the container runs out of process ids.
func TestOrphansOfAgentCommandsAreReaped(t *testing.T) {
	enableLocalKillSubreaper()
	old := orphanReapInterval
	orphanReapInterval = 100 * time.Millisecond
	t.Cleanup(func() { orphanReapInterval = old })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); reapOrphans(ctx) }()
	t.Cleanup(func() { cancel(); <-done })

	for range 5 {
		if err := exec.Command("sh", "-c", "setsid sleep 0.05 & sleep 0.05 & exit 0").Run(); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(150 * time.Millisecond)
	for end := time.Now().Add(5 * time.Second); len(deadChildren()) > 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d dead processes were never collected", len(deadChildren()))
		}
	}
	// Commands the server waits for itself keep their exit status.
	for range 30 {
		if err := exec.Command("sh", "-c", "sleep 0.02; exit 7").Run(); err == nil || err.Error() != "exit status 7" {
			t.Fatalf("exit status of a command: %v, want 7", err)
		}
	}
}
