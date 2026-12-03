package api

import (
	"sync"
	"testing"
	"time"
)

// resetH1RateBucket returns the limiter to a pristine state and restores the
// real budget resolver when the test finishes.
func resetH1RateBucket(t *testing.T, max int, window time.Duration) {
	t.Helper()
	h1RateMu.Lock()
	h1RateWindow, h1RateUsed = time.Time{}, 0
	h1RateMu.Unlock()
	orig := h1CredRateConfig
	h1CredRateConfig = func() (int, time.Duration) { return max, window }
	t.Cleanup(func() {
		h1CredRateConfig = orig
		h1RateMu.Lock()
		h1RateWindow, h1RateUsed = time.Time{}, 0
		h1RateMu.Unlock()
	})
}

// Within one window only `max` gates pass instantly; the next blocks until the
// window rolls over.
func TestH1CredRateGateEnforcesWindow(t *testing.T) {
	const window = 250 * time.Millisecond
	resetH1RateBucket(t, 2, window)

	start := time.Now()
	h1CredRateGate() // token 1
	h1CredRateGate() // token 2
	if elapsed := time.Since(start); elapsed > window {
		t.Fatalf("first two gates should be instant, took %v", elapsed)
	}
	h1CredRateGate() // token 3 → must wait for the window to roll
	if waited := time.Since(start); waited < window {
		t.Fatalf("third gate should wait >= window, returned after %v", waited)
	}
}

// max<=0 disables the limiter entirely.
func TestH1CredRateGateUnlimitedWhenDisabled(t *testing.T) {
	resetH1RateBucket(t, 0, time.Minute)
	start := time.Now()
	for range 100 {
		h1CredRateGate()
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("disabled limiter should not block, took %v", elapsed)
	}
}

// Concurrent gates never hand out more than max per window.
func TestH1CredRateGateConcurrentBudget(t *testing.T) {
	const window = 300 * time.Millisecond
	resetH1RateBucket(t, 3, window)

	var mu sync.Mutex
	instant := 0
	start := time.Now()
	done := make(chan struct{})
	for range 6 {
		go func() {
			defer func() { done <- struct{}{} }()
			h1CredRateGate()
			mu.Lock()
			if time.Since(start) < window {
				instant++
			}
			mu.Unlock()
		}()
	}
	for range 6 {
		<-done
	}
	if instant > 3 {
		t.Fatalf("budget overshot: %d gates passed within the first window (max 3)", instant)
	}
}
