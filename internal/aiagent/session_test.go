package aiagent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/brain"
	"github.com/h0tak88r/AutoAR/internal/db/dbtest"
)

func agentTestDB(t *testing.T) {
	t.Helper()
	dbtest.Open(t)
	orig, origFn := chatReply, toolFn
	t.Cleanup(func() { chatReply, toolFn = orig, origFn })
}

// newWorkspace makes a workspace straight under the temp dir, as production
// does: t.TempDir() nests it in a root-only directory nobody cannot enter.
func newWorkspace(t *testing.T) string {
	t.Helper()
	ws, err := os.MkdirTemp("", "agent-ws-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(ws) })
	return ws
}

// Chats and RunTask share the session store (run with -race).
func TestSessionsFromManyGoroutines(t *testing.T) {
	agentTestDB(t)
	var inTurn, overlaps atomic.Int32
	chatReply = func(context.Context, string, []brain.Message, brain.Options) (brain.Reply, error) {
		return brain.Reply{Text: `{"final":"done"}`}, nil
	}
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			id := fmt.Sprintf("race-%d", i%5)
			if _, _, err := ChatAs(context.Background(), id, "hi", Admin); err != nil {
				t.Error(err)
			}
			_ = Get(id).workspace()
			if i%7 == 0 {
				Cleanup(id)
			}
		}()
	}
	wg.Wait()

	// One session runs one turn at a time.
	chatReply = func(context.Context, string, []brain.Message, brain.Options) (brain.Reply, error) {
		if inTurn.Add(1) > 1 {
			overlaps.Add(1)
		}
		time.Sleep(5 * time.Millisecond)
		inTurn.Add(-1)
		return brain.Reply{Text: `{"final":"done"}`}, nil
	}
	for range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, _ = ChatAs(context.Background(), "one-session", "hi", Admin)
		}()
	}
	wg.Wait()
	if overlaps.Load() != 0 {
		t.Error("two turns of one session ran at once")
	}
	CleanupAll()
}

// Waiting for a busy session ends with the caller's context.
func TestSessionWaitIsCancellable(t *testing.T) {
	agentTestDB(t)
	end, err := Get("busy").begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer end()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, _, err := ChatAs(ctx, "busy", "hi", Admin); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
}

// Stop ends the command that is running, and what it started, and no further
// model call is made.
func TestCancelEndsTheRunningCommand(t *testing.T) {
	agentTestDB(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	chatReply = func(context.Context, string, []brain.Message, brain.Options) (brain.Reply, error) {
		calls++
		time.AfterFunc(300*time.Millisecond, cancel)
		// The child keeps the output pipe open, so killing only sh would hang.
		return brain.Reply{Text: `{"tool":"bash","args":{"command":"sleep 60 & echo $!; sleep 60"}}`}, nil
	}
	start := time.Now()
	_, log, err := RunTask(ctx, "cancel-test", "sys", "go", 5, "test", Admin)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want cancelled", err)
	}
	if d := time.Since(start); d > 4*time.Second {
		t.Fatalf("the command outlived the stop by %s", d)
	}
	if calls != 1 {
		t.Errorf("model calls = %d, want 1", calls)
	}
	if len(log) != 1 {
		t.Fatalf("log = %+v", log)
	}
	pid := strings.Fields(log[0].Output)[0]
	if out := runBash(context.Background(), newWorkspace(t), "sleep 0.2; kill -0 "+pid+" 2>/dev/null && echo alive || echo gone"); !strings.Contains(out, "gone") {
		t.Errorf("a child of the command is still running: %s", out)
	}
	Cleanup("cancel-test")
}

// Output of jobs left in the background is still collected, and Stop ends them
// even when the shell itself is long gone.
func TestBashBackgroundJobs(t *testing.T) {
	out := runBash(context.Background(), newWorkspace(t), "(sleep 1; echo late) & echo early")
	if !strings.Contains(out, "early") || !strings.Contains(out, "late") {
		t.Errorf("output = %q", out)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second) // a busy machine starts bash slowly
	defer cancel()
	start := time.Now()
	out = runBash(ctx, newWorkspace(t), "sleep 60 & echo started")
	if d := time.Since(start); d > 6*time.Second || !strings.Contains(out, "started") || !strings.Contains(out, "[exit:") {
		t.Errorf("after %s: %q", d, out)
	}
	if out := runBash(context.Background(), newWorkspace(t), "echo no; exit 3"); !strings.Contains(out, "no") || !strings.Contains(out, "exit status 3") {
		t.Errorf("failed command = %q", out)
	}
}

// A command that prints without end (yes, cat /dev/zero) runs until its time
// limit; only what the model gets to read is kept.
func TestBashOutputIsBounded(t *testing.T) {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	out := runBash(context.Background(), newWorkspace(t), "echo first; yes | head -c 50000000; echo end >&2")
	runtime.ReadMemStats(&after)
	if !strings.HasPrefix(out, "first\ny\ny") || len(out) > outputCap+100 || !strings.Contains(out, "truncated") {
		t.Errorf("%d bytes: %.40q", len(out), out)
	}
	if mb := (after.TotalAlloc - before.TotalAlloc) >> 20; mb > 10 {
		t.Errorf("50 MB of output took %d MB of memory", mb)
	}
}
