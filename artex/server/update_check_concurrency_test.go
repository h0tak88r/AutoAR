package server

import (
	"context"
	"testing"
	"time"
)

// A fetch in flight must not block other callers behind the mutex, and it
// must not inherit the first caller's cancellation.
func TestUpdateCheckDoesNotBlockOrInheritCancellation(t *testing.T) {
	release := make(chan struct{})
	fetchCtxErr := make(chan error, 1)
	u := &updateCheck{enabled: true, fetch: func(ctx context.Context) (string, error) {
		fetchCtxErr <- ctx.Err()
		<-release
		return "v9.9.9", nil
	}}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // the first caller has already gone away
	first := make(chan string, 1)
	go func() { first <- u.newerVersion(ctx, now, "2.2.0") }()

	if err := <-fetchCtxErr; err != nil {
		t.Fatalf("fetch inherited the caller cancellation: %v", err)
	}
	second := make(chan string, 1)
	go func() { second <- u.newerVersion(context.Background(), now, "2.2.0") }()
	select {
	case <-second:
	case <-time.After(5 * time.Second):
		t.Fatal("second caller blocked behind the in-flight fetch")
	}
	close(release)
	if got := <-first; got != "v9.9.9" {
		t.Fatalf("first caller got %q, want v9.9.9", got)
	}
}
