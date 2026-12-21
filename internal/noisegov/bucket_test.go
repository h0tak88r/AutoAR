package noisegov

import (
	"testing"
	"time"
)

func TestTokenBucketBurstThenRate(t *testing.T) {
	start := time.Unix(0, 0)
	b := newTokenBucket(5, 5, start) // 5 rps, burst 5

	// The whole burst is available immediately: 5 reservations, no wait.
	for i := 0; i < 5; i++ {
		if d := b.reserve(start); d != 0 {
			t.Fatalf("burst request %d: want 0 wait, got %v", i, d)
		}
	}

	// Bucket is now empty: the next reservation must wait ~1/rps = 200ms, and
	// each subsequent one (no clock movement) stacks another 200ms.
	if d := b.reserve(start); d != 200*time.Millisecond {
		t.Fatalf("request 6: want 200ms, got %v", d)
	}
	if d := b.reserve(start); d != 400*time.Millisecond {
		t.Fatalf("request 7: want 400ms, got %v", d)
	}
}

func TestTokenBucketRefillsOverTime(t *testing.T) {
	start := time.Unix(0, 0)
	b := newTokenBucket(10, 1, start) // 10 rps, burst 1

	if d := b.reserve(start); d != 0 {
		t.Fatalf("first request: want 0, got %v", d)
	}
	// Empty now; after 100ms (= 1 token at 10rps) a token is available again.
	if d := b.reserve(start.Add(100 * time.Millisecond)); d != 0 {
		t.Fatalf("after refill: want 0, got %v", d)
	}
}

func TestTokenBucketDisabledWhenRPSZero(t *testing.T) {
	start := time.Unix(0, 0)
	b := newTokenBucket(0, 1, start)
	for i := 0; i < 100; i++ {
		if d := b.reserve(start); d != 0 {
			t.Fatalf("rps=0 should never throttle, got %v", d)
		}
	}
}
