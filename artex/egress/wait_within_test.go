package egress

import (
	"context"
	"testing"
	"time"
)

func TestWaitWithinNeverSendsEarly(t *testing.T) {
	g := New(Profile{Name: "t", RPS: 1, Burst: 1, MaxPerHost: 1})
	if err := g.WaitWithin(context.Background(), "a.test", time.Second); err != nil {
		t.Fatal(err)
	}
	// The next turns are 1 s and 2 s away.
	if err := g.WaitWithin(context.Background(), "a.test", 100*time.Millisecond); err == nil {
		t.Fatal("a request was let through before its turn")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := g.WaitWithin(ctx, "a.test", 5*time.Second); err == nil {
		t.Fatal("the client had left")
	}
	// Neither used up a turn.
	start := time.Now()
	if err := g.WaitWithin(context.Background(), "a.test", 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d < 500*time.Millisecond || d > 1500*time.Millisecond {
		t.Errorf("waited %v for a turn 1 s after the first", d)
	}
}
