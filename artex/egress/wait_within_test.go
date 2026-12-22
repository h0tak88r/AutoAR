package egress

import (
	"context"
	"sync"
	"testing"
	"testing/synctest"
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

// The requests of a race test get their turns at the same moment, then the rate holds.
func TestWaitWithinPassesABurstAtOnce(t *testing.T) {
	g := New(Profiles["balanced"])
	start := time.Now()
	for range g.p.Burst {
		if err := g.WaitWithin(context.Background(), "a.test", time.Second); err != nil {
			t.Fatal(err)
		}
	}
	if d := time.Since(start); d > 50*time.Millisecond {
		t.Errorf("a burst was spread over %v", d)
	}
	if err := g.WaitWithin(context.Background(), "a.test", time.Second); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d < 150*time.Millisecond {
		t.Errorf("the next request went out after %v", d)
	}
}

// Clients that leave before their turn cost no rate, and nobody gets a turn that a
// request still waiting has.
func TestWaitWithinHandsAFreedTurnOn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := New(Profile{Name: "t", RPS: 5, Burst: 1, MaxPerHost: 1})
		start := time.Now()
		var mu sync.Mutex
		var clients sync.WaitGroup
		sent := map[int]int{} // by second
		for range 600 {       // ten a second, twice what goes out
			clients.Go(func() {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				if g.WaitWithin(ctx, "a.test", 30*time.Second) == nil {
					mu.Lock()
					sent[int(time.Since(start)/time.Second)]++
					mu.Unlock()
				}
			})
			time.Sleep(100 * time.Millisecond)
		}
		clients.Wait()
		total := 0
		for second, n := range sent {
			total += n
			if n > 6 {
				t.Errorf("%d requests in second %d, five are allowed", n, second)
			}
		}
		if total < 270 {
			t.Errorf("%d requests went out in a minute, want about 300", total)
		}
	})
}

// A tool that is stopped takes its whole queue along.
func TestWaitWithinAfterAStoppedTool(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := New(Profile{Name: "t", RPS: 5, Burst: 5, MaxPerHost: 1})
		ctx, stop := context.WithCancel(context.Background())
		var clients sync.WaitGroup
		for range 60 {
			clients.Go(func() { _ = g.WaitWithin(ctx, "a.test", 30*time.Second) })
		}
		time.Sleep(time.Second)
		stop()
		clients.Wait()
		time.Sleep(time.Second)
		start := time.Now()
		for range 5 {
			if err := g.WaitWithin(context.Background(), "a.test", time.Second); err != nil {
				t.Fatal(err)
			}
		}
		if d := time.Since(start); d > 0 {
			t.Errorf("the next burst waited %v", d)
		}
	})
}

// A 429 that another request got holds back those that wait already.
func TestWaitWithinHoldsForAPause(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := New(Profile{Name: "t", RPS: 1, Burst: 1, MaxPerHost: 1})
		start := time.Now()
		if err := g.WaitWithin(context.Background(), "a.test", time.Second); err != nil {
			t.Fatal(err)
		}
		time.AfterFunc(500*time.Millisecond, func() { g.pause(g.host("a.test"), 10*time.Second) })
		if err := g.WaitWithin(context.Background(), "a.test", 30*time.Second); err != nil {
			t.Fatal(err)
		}
		if d := time.Since(start); d < 10*time.Second {
			t.Errorf("a waiting request went out after %v, into the pause", d)
		}
		time.AfterFunc(500*time.Millisecond, func() { g.pause(g.host("a.test"), 10*time.Second) })
		if err := g.WaitWithin(context.Background(), "a.test", 5*time.Second); err == nil {
			t.Error("the pause is longer than the request may wait")
		}
	})
}
