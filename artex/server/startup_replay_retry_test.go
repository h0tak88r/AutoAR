package server

import (
	"context"
	"testing"
	"time"

	pgdb "github.com/Autumn-27/artex/db"
)

// A startup replay that timed out because a row was contended must still store
// its activities once the contention clears, without waiting for a restart.
func TestStartupReplayRetryStoresAContendedOutbox(t *testing.T) {
	s, task, gate, expID := newStartupReplayFixture(t)
	defer func() { _ = gate.Rollback() }()
	go func() {
		time.Sleep(120 * time.Millisecond)
		_ = gate.Rollback()
	}()
	s.scheduleActivityReplayRetryWith([]*Task{task}, 5, 40*time.Millisecond, 2*time.Second)
	s.startupWG.Wait()
	if n := outboxRows(t, s, expID); n != 0 {
		t.Fatalf("%d activities still queued after the background retry stored them", n)
	}
}

// The retry is bounded: with the row still contended it gives up after its
// attempts instead of spinning, and leaves the rows queued for the next start.
func TestStartupReplayRetryIsBounded(t *testing.T) {
	s, task, gate, expID := newStartupReplayFixture(t)
	defer func() { _ = gate.Rollback() }()
	done := make(chan struct{})
	go func() {
		s.scheduleActivityReplayRetryWith([]*Task{task}, 2, 20*time.Millisecond, 200*time.Millisecond)
		s.startupWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("background replay retry did not stop after its bounded attempts")
	}
	if n := outboxRows(t, s, expID); n != 1 {
		t.Fatalf("queued activities = %d, want the row left for the next start", n)
	}
}

// newStartupReplayFixture builds a server with one paused task whose outbox has a
// single pending activity, and holds that row's lock until the caller rolls the
// gate transaction back.
func newStartupReplayFixture(t *testing.T) (*Server, *Task, interface{ Rollback() error }, int64) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		pgdb.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	t.Cleanup(func() { stopTestServer(t, s, cancel) })
	task, err := m.CreateTask("startup replay retry", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM activity_outbox WHERE exploration_id=$1`, task.ExpID)
		_, _ = m.pg.Exec(`DELETE FROM activities WHERE exploration_id=$1`, task.ExpID)
	})
	if err := task.Store.EnqueueActivity(pgdb.Activity{Kind: "text", Summary: "pending activity"}, "write failed"); err != nil {
		t.Fatal(err)
	}
	gate, err := m.pg.Begin()
	if err != nil {
		t.Fatal(err)
	}
	var id int64
	if err := gate.QueryRow(`SELECT id FROM activity_outbox WHERE exploration_id=$1 FOR UPDATE`, task.ExpID).Scan(&id); err != nil {
		_ = gate.Rollback()
		t.Fatal(err)
	}
	return s, task, gate, task.ExpID
}

func outboxRows(t *testing.T, s *Server, expID int64) int {
	t.Helper()
	var n int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM activity_outbox WHERE exploration_id=$1`, expID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
