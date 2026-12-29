package db

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestActivityOutboxKeepsDetail(t *testing.T) {
	t.Parallel()
	in := Activity{Worker: "worker", Kind: "tool_result", Summary: "done", Detail: "full body", IsError: true}
	raw, err := marshalActivity(in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := unmarshalActivity(raw)
	if err != nil {
		t.Fatal(err)
	}
	if out.Detail != in.Detail || out.Summary != in.Summary || out.Worker != in.Worker || out.Kind != in.Kind || !out.IsError {
		t.Fatalf("round trip = %+v", out)
	}
}

func TestFlushActivityOutboxReplaysOnce(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	expID, err := d.CreateExploration("outbox", "replay")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM activity_outbox WHERE exploration_id=$1`, expID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	})
	es := d.Exploration(expID)
	if err := es.EnqueueActivity(Activity{Worker: "worker", Kind: "text", Summary: "kept", Detail: "body"}, "insert failed"); err != nil {
		t.Fatal(err)
	}
	n, err := es.FlushActivityOutbox()
	if err != nil || n != 1 {
		t.Fatalf("flush n=%d err=%v", n, err)
	}
	var activities, queued int
	if err := d.QueryRow(`SELECT count(*) FROM activity WHERE exploration_id=$1 AND summary='kept'`, expID).Scan(&activities); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM activity_outbox WHERE exploration_id=$1`, expID).Scan(&queued); err != nil {
		t.Fatal(err)
	}
	if activities != 1 || queued != 0 {
		t.Fatalf("activities=%d outbox=%d, want 1 and 0", activities, queued)
	}
	if n, err = es.FlushActivityOutbox(); err != nil || n != 0 {
		t.Fatalf("second flush n=%d err=%v", n, err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM activity WHERE exploration_id=$1 AND summary='kept'`, expID).Scan(&activities); err != nil {
		t.Fatal(err)
	}
	if activities != 1 {
		t.Fatalf("activities=%d after a second flush, want 1", activities)
	}
}

func TestFlushActivityOutboxDropsStuckRow(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	const missing = int64(9_000_000_000_001)
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM activity_outbox WHERE exploration_id=$1`, missing) })
	es := d.Exploration(missing)
	if err := es.EnqueueActivity(Activity{Worker: "worker", Kind: "text", Summary: "stuck"}, "no parent"); err != nil {
		t.Fatal(err)
	}
	for attempt := 1; attempt < activityOutboxMaxAttempts; attempt++ {
		n, err := es.FlushActivityOutbox()
		if err != nil || n != 0 {
			t.Fatalf("attempt %d: n=%d err=%v", attempt, n, err)
		}
		var queued int
		if err := d.QueryRow(`SELECT count(*) FROM activity_outbox WHERE exploration_id=$1`, missing).Scan(&queued); err != nil {
			t.Fatal(err)
		}
		if queued != 1 {
			t.Fatalf("attempt %d: outbox rows=%d, want the stuck row kept", attempt, queued)
		}
	}
	n, err := es.FlushActivityOutbox()
	if err != nil || n != 0 {
		t.Fatalf("final flush n=%d err=%v", n, err)
	}
	var queued int
	if err := d.QueryRow(`SELECT count(*) FROM activity_outbox WHERE exploration_id=$1`, missing).Scan(&queued); err != nil {
		t.Fatal(err)
	}
	if queued != 0 {
		t.Fatalf("outbox rows=%d, want the stuck row dropped", queued)
	}
}

func TestFlushActivityOutboxConcurrentReplay(t *testing.T) {
	t.Run("stores one copy", func(t *testing.T) { testConcurrentOutboxReplay(t, false) })
	t.Run("counts both failed attempts", func(t *testing.T) { testConcurrentOutboxReplay(t, true) })
}

func testConcurrentOutboxReplay(t *testing.T, unavailableNode bool) {
	t.Helper()
	dsn := testDSN(t)
	d, err := Open(dsn)
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	expID, err := d.CreateExploration("outbox", "concurrent replay")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM activity_outbox WHERE exploration_id=$1`, expID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	})
	a := Activity{Kind: "text", Summary: "one event", Detail: "original detail"}
	if unavailableNode {
		missing := int64(-1)
		a.NodeID = &missing
	}
	if err := d.Exploration(expID).EnqueueActivity(a, "write failed"); err != nil {
		t.Fatal(err)
	}

	// Hold the destination table just long enough for both flushes to reach
	// their first disputed write. This makes the race independent of timing.
	gate, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Rollback()
	if _, err := gate.Exec(`LOCK TABLE activity IN SHARE MODE`); err != nil {
		t.Fatal(err)
	}

	type result struct {
		n   int
		err error
	}
	start := func(name string) <-chan result {
		t.Helper()
		// Parse the DSN with pgx rather than net/url: a keyword-format DSN
		// ("host=... user=...") is a relative path to url.Parse, and rebuilding
		// it as a URL escaped its spaces and appended query text, so the worker
		// never received the original connection settings.
		cfg, err := pgx.ParseConfig(dsn)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.RuntimeParams == nil {
			cfg.RuntimeParams = map[string]string{}
		}
		cfg.RuntimeParams["application_name"] = name
		cfg.RuntimeParams["statement_timeout"] = "15000"
		conn := stdlib.OpenDB(*cfg)
		t.Cleanup(func() { _ = conn.Close() })
		done := make(chan result, 1)
		go func() {
			n, err := (&DB{DB: conn}).Exploration(expID).FlushActivityOutbox()
			done <- result{n, err}
		}()
		return done
	}
	waitBlocked := func(name string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			var blocked bool
			err := d.QueryRow(`SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                 WHERE datname = current_database() AND application_name = $1 AND wait_event_type = 'Lock')`, name).Scan(&blocked)
			if err != nil {
				t.Fatal(err)
			}
			if blocked {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("%s did not reach a blocked database statement", name)
	}
	first := start("outbox-test-first")
	waitBlocked("outbox-test-first")
	second := start("outbox-test-second")
	waitBlocked("outbox-test-second")
	if err := gate.Commit(); err != nil {
		t.Fatal(err)
	}

	total := 0
	for _, done := range []<-chan result{first, second} {
		select {
		case r := <-done:
			if r.err != nil {
				t.Fatal(r.err)
			}
			total += r.n
		case <-time.After(5 * time.Second):
			t.Fatal("flush did not finish after releasing activity table")
		}
	}
	var activities, queued, attempts int
	if err := d.QueryRow(`SELECT count(*) FROM activity WHERE exploration_id=$1 AND detail='original detail'`, expID).Scan(&activities); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*), coalesce(sum(attempts), 0) FROM activity_outbox WHERE exploration_id=$1`, expID).Scan(&queued, &attempts); err != nil {
		t.Fatal(err)
	}
	wantTotal, wantQueued, wantAttempts := 1, 0, 0
	if unavailableNode {
		wantTotal, wantQueued, wantAttempts = 0, 1, 2
	}
	if total != wantTotal || activities != wantTotal || queued != wantQueued || attempts != wantAttempts {
		t.Fatalf("flushes reported %d, stored %d copies, left %d queued with %d attempts; want %d, %d, %d, %d", total, activities, queued, attempts, wantTotal, wantTotal, wantQueued, wantAttempts)
	}
}

func TestFlushActivityOutboxDeadlineLeavesContendedRowQueued(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	expID, err := d.CreateExploration("outbox", "contended replay")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	defer d.Exec(`DELETE FROM activity_outbox WHERE exploration_id=$1`, expID)
	es := d.Exploration(expID)
	if err := es.EnqueueActivity(Activity{Kind: "text", Summary: "pending activity"}, "write failed"); err != nil {
		t.Fatal(err)
	}
	gate, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Rollback()
	var id int64
	if err := gate.QueryRow(`SELECT id FROM activity_outbox WHERE exploration_id=$1 FOR UPDATE`, expID).Scan(&id); err != nil {
		t.Fatal(err)
	}

	// Give the replay its own connection so pg_stat_activity can name it. The
	// deadline only proves cancellation during a row-lock wait if the worker is
	// already waiting when it fires, so wait for that wait_event below.
	const replayName = "outbox-test-deadline"
	const replayDeadline = 3 * time.Second
	cfg, err := pgx.ParseConfig(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RuntimeParams == nil {
		cfg.RuntimeParams = map[string]string{}
	}
	cfg.RuntimeParams["application_name"] = replayName
	cfg.RuntimeParams["statement_timeout"] = "15000"
	conn := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { _ = conn.Close() })

	ctx, cancel := context.WithTimeout(t.Context(), replayDeadline)
	defer cancel()
	type result struct {
		count int
		err   error
	}
	done := make(chan result, 1)
	started := time.Now()
	go func() {
		n, err := (&DB{DB: conn}).Exploration(expID).FlushActivityOutboxContext(ctx)
		done <- result{n, err}
	}()
	// Half the deadline leaves room for the wait itself; reaching it later would
	// mean the deadline could expire before the worker ever blocked.
	waitForLockWait(t, d, replayName, replayDeadline/2)
	if elapsed := time.Since(started); elapsed >= replayDeadline {
		t.Fatalf("replay reached the lock wait after %v, at or past its %v deadline", elapsed, replayDeadline)
	}
	select {
	case r := <-done:
		if r.count != 0 || !errors.Is(r.err, context.DeadlineExceeded) {
			t.Fatalf("replay returned %d, %v; want no insert and deadline exceeded", r.count, r.err)
		}
	case <-time.After(replayDeadline + 2*time.Second):
		// Unblock the goroutine before cleaning up even on an old head.
		_ = gate.Rollback()
		<-done
		t.Fatal("replay stayed blocked after its deadline")
	}
	if err := gate.Rollback(); err != nil {
		t.Fatal(err)
	}
	var attempts int
	if err := d.QueryRow(`SELECT attempts FROM activity_outbox WHERE id=$1`, id).Scan(&attempts); err != nil || attempts != 0 {
		t.Fatalf("queued attempts = %d, err=%v; want unchanged row", attempts, err)
	}
	if n, err := es.FlushActivityOutboxContext(t.Context()); err != nil || n != 1 {
		t.Fatalf("replay after contention returned %d, %v; want 1, nil", n, err)
	}
}

// waitForLockWait polls pg_stat_activity until the named connection is waiting on
// a lock, so a test that relies on blocking cannot pass before it blocks.
func waitForLockWait(t *testing.T, d *DB, applicationName string, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		var blocked bool
		err := d.QueryRow(`SELECT EXISTS (SELECT 1 FROM pg_stat_activity
WHERE datname = current_database() AND application_name = $1 AND wait_event_type = 'Lock')`, applicationName).Scan(&blocked)
		if err != nil {
			t.Fatal(err)
		}
		if blocked {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s did not reach a blocked database statement within %v", applicationName, within)
}
