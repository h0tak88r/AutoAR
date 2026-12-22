package db

import (
	"database/sql"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestClearTaskTimeoutAndExtendTaskTimeoutGuards(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	tk, err := d.CreateTaskWithOptions("timeout-guard-test", "verify timeout sql guards", TaskCreateOptions{
		TimeoutSeconds: 600,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(tk.ID) })

	if _, err := d.StampFirstRun(tk.ID, 600); err != nil {
		t.Fatal(err)
	}

	// Extending a bounded active task succeeds.
	newTimeout, dl, err := d.ExtendTaskTimeout(tk.ID, 300)
	if err != nil {
		t.Fatalf("ExtendTaskTimeout bounded: %v", err)
	}
	if newTimeout != 900 || dl == nil {
		t.Fatalf("ExtendTaskTimeout got (%d, %v), want (900, non-nil)", newTimeout, dl)
	}

	// First clear transitions bounded -> unlimited and reports changed=true.
	changed, err := d.ClearTaskTimeout(tk.ID)
	if err != nil || !changed {
		t.Fatalf("first ClearTaskTimeout = (%v, %v), want (true, nil)", changed, err)
	}

	got, err := d.GetTask(tk.ID)
	if err != nil || got == nil {
		t.Fatalf("GetTask: %v %v", got, err)
	}
	if got.TimeoutSeconds != 0 || got.DeadlineAt != nil || got.FirstRunAt == nil {
		t.Fatalf("after clear: timeout=%d deadline=%v first_run=%v, want 0/nil/non-nil", got.TimeoutSeconds, got.DeadlineAt, got.FirstRunAt)
	}

	// Second clear is a no-op returning changed=false, nil.
	changed, err = d.ClearTaskTimeout(tk.ID)
	if err != nil || changed {
		t.Fatalf("second ClearTaskTimeout = (%v, %v), want (false, nil)", changed, err)
	}

	// Extending an unbounded task with first_run_at set must fail with
	// ErrTaskTimeoutUnbounded and must not resurrect timeout_seconds or deadline_at.
	if _, _, err := d.ExtendTaskTimeout(tk.ID, 300); !errors.Is(err, ErrTaskTimeoutUnbounded) {
		t.Fatalf("ExtendTaskTimeout unbounded err = %v, want %v", err, ErrTaskTimeoutUnbounded)
	}
	got, err = d.GetTask(tk.ID)
	if err != nil || got == nil {
		t.Fatalf("GetTask after rejected extend: %v %v", got, err)
	}
	if got.TimeoutSeconds != 0 || got.DeadlineAt != nil {
		t.Fatalf("rejected extend mutated task: timeout=%d deadline=%v", got.TimeoutSeconds, got.DeadlineAt)
	}

	// Missing task returns ErrTaskNotFound for both operations.
	if _, err := d.ClearTaskTimeout(1 << 60); !errors.Is(err, ErrTaskNotFound) {
		t.Fatalf("ClearTaskTimeout missing err = %v, want %v", err, ErrTaskNotFound)
	}
	if _, _, err := d.ExtendTaskTimeout(1<<60, 60); !errors.Is(err, ErrTaskNotFound) {
		t.Fatalf("ExtendTaskTimeout missing err = %v, want %v", err, ErrTaskNotFound)
	}

	// Terminal task refuses both clear and extend without touching timeout history.
	termTask, err := d.CreateTaskWithOptions("timeout-terminal-test", "verify terminal timeout history", TaskCreateOptions{
		TimeoutSeconds: 600,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(termTask.ID) })
	origDL, err := d.StampFirstRun(termTask.ID, 600)
	if err != nil || origDL == nil {
		t.Fatalf("StampFirstRun terminal task: dl=%v err=%v", origDL, err)
	}
	if err := d.SetStatus(termTask.ID, "done"); err != nil {
		t.Fatal(err)
	}
	if changed, err := d.ClearTaskTimeout(termTask.ID); !errors.Is(err, ErrTaskTerminal) || changed {
		t.Fatalf("ClearTaskTimeout terminal = (%v, %v), want (false, %v)", changed, err, ErrTaskTerminal)
	}
	if _, _, err := d.ExtendTaskTimeout(termTask.ID, 300); !errors.Is(err, ErrTaskTerminal) {
		t.Fatalf("ExtendTaskTimeout terminal err = %v, want %v", err, ErrTaskTerminal)
	}
	gotTerm, err := d.GetTask(termTask.ID)
	if err != nil || gotTerm == nil {
		t.Fatalf("GetTask terminal: %v %v", gotTerm, err)
	}
	if gotTerm.TimeoutSeconds != 600 || gotTerm.DeadlineAt == nil || !gotTerm.DeadlineAt.Equal(*origDL) {
		t.Fatalf("terminal task timeout history altered: timeout=%d deadline=%v want 600/%v", gotTerm.TimeoutSeconds, gotTerm.DeadlineAt, origDL)
	}
}

func TestClearTaskTimeoutConcurrentRowLock(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	tk, err := d.CreateTaskWithOptions("timeout-concurrent-db", "verify row lock semantics", TaskCreateOptions{
		TimeoutSeconds: 600,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(tk.ID) })
	if _, err := d.StampFirstRun(tk.ID, 600); err != nil {
		t.Fatal(err)
	}

	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	var lockedID int64
	if err := tx.QueryRow(`SELECT id FROM tasks WHERE id = $1 FOR UPDATE`, tk.ID).Scan(&lockedID); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}

	type res struct {
		changed bool
		err     error
	}
	results := make(chan res, 2)
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := d.ClearTaskTimeout(tk.ID)
			results <- res{changed: c, err: err}
		}()
	}

	// Wait briefly so both UPDATE statements queue on the row lock, then release.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		var waiting int
		err := d.QueryRow(`
SELECT COUNT(*)
  FROM pg_stat_activity
 WHERE wait_event_type = 'Lock'
   AND query LIKE '%SET timeout_seconds = 0%'`).Scan(&waiting)
		if err == nil && waiting >= 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
		t.Fatal(err)
	}
	wg.Wait()
	close(results)

	changedCount := 0
	for r := range results {
		if r.err != nil {
			t.Fatalf("concurrent ClearTaskTimeout error: %v", r.err)
		}
		if r.changed {
			changedCount++
		}
	}
	if changedCount != 1 {
		t.Fatalf("changedCount = %d, want 1", changedCount)
	}
}
