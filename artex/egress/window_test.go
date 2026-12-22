package egress

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

// The rate of a program holds for the whole hunt: three at once are fine for "3 a
// second", a fourth waits, and no second ever has more than three, also when one
// connection takes 200 ms longer than another.
func TestWindowKeepsTheRateOfAHunt(t *testing.T) {
	w := NewWindow(3)
	var mu sync.Mutex
	var sent []time.Time
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if err := w.Wait(context.Background(), 10*time.Second); err != nil {
				t.Error(err)
			}
			mu.Lock()
			sent = append(sent, time.Now())
			mu.Unlock()
		})
	}
	wg.Wait()
	for i := range len(sent) - 3 {
		if d := sent[i+3].Sub(sent[i]); d < 1200*time.Millisecond {
			t.Errorf("requests %d to %d went out within %v", i+1, i+4, d)
		}
	}
	if d := sent[2].Sub(sent[0]); d > 100*time.Millisecond {
		t.Errorf("three allowed at once took %v", d)
	}
}

func TestWindowGivesUp(t *testing.T) {
	w := NewWindow(0.5) // one in two seconds
	ctx := context.Background()
	if err := w.Wait(ctx, 0); err != nil {
		t.Fatal(err)
	}
	gone, cancel := context.WithTimeout(ctx, 30*time.Millisecond)
	defer cancel()
	if err := w.Wait(gone, time.Minute); err == nil {
		t.Fatal("the client had left")
	}
	// The one that left holds no turn.
	start := time.Now()
	if err := w.Wait(ctx, time.Minute); err != nil || time.Since(start) > 2350*time.Millisecond {
		t.Fatalf("waited %v, %v", time.Since(start), err)
	}
	busy, stop := context.WithCancel(ctx)
	defer stop()
	for range 3 {
		go w.Wait(busy, time.Minute)
	}
	time.Sleep(50 * time.Millisecond)
	if err := w.Wait(ctx, 5*time.Second); err == nil || !strings.Contains(err.Error(), "0.5 a second for the whole hunt") {
		t.Errorf("the queue is 6 s long: %v", err)
	}
}
