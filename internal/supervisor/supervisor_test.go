package supervisor

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestNormalWorker(t *testing.T) {
	s := New()
	var ran atomic.Int32
	s.Register("test", func(ctx context.Context) {
		ran.Add(1)
		<-ctx.Done()
	})
	ctx, cancel := context.WithCancel(context.Background())
	s.Start(ctx)
	time.Sleep(50 * time.Millisecond)

	h := s.Health()
	if !h["test"].Running {
		t.Fatal("worker should be running")
	}
	if ran.Load() != 1 {
		t.Fatalf("expected 1 run, got %d", ran.Load())
	}
	cancel()
	time.Sleep(50 * time.Millisecond)
}

func TestPanicRestart(t *testing.T) {
	s := New()
	var runs atomic.Int32
	s.Register("panicker", func(ctx context.Context) {
		n := runs.Add(1)
		if n <= 2 {
			panic("boom")
		}
		<-ctx.Done()
	}, WithRestart(5))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.Start(ctx)
	// Wait for 3 runs: 2 panics (backoff ~2s + ~4s) + 1 stable
	time.Sleep(8 * time.Second)

	h := s.Health()
	if h["panicker"].Restarts < 2 {
		t.Fatalf("expected at least 2 restarts, got %d", h["panicker"].Restarts)
	}
	if !h["panicker"].Running {
		t.Fatal("worker should have restarted and be running")
	}
}

func TestMaxRestarts(t *testing.T) {
	s := New()
	s.Register("always-panic", func(ctx context.Context) {
		panic("always")
	}, WithRestart(2))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.Start(ctx)
	time.Sleep(500 * time.Millisecond)

	h := s.Health()
	if h["always-panic"].Running {
		t.Fatal("worker should have given up after max restarts")
	}
}

func TestHeartbeat(t *testing.T) {
	s := New()
	s.Register("heartbeater", func(ctx context.Context) {
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(20 * time.Millisecond):
				s.Heartbeat("heartbeater")
			}
		}
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.Start(ctx)
	time.Sleep(100 * time.Millisecond)

	h := s.Health()
	if time.Since(h["heartbeater"].LastHeartbeat) > 50*time.Millisecond {
		t.Fatal("heartbeat should be recent")
	}
}
