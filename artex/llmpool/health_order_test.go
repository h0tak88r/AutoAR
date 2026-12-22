package llmpool

import (
	"slices"
	"testing"
)

// Both callbacks must run in the same critical section as the state change.
// Probe the mutex directly inside each callback, before another operation
// can take it. A scheduling delay cannot make an unlocked callback look safe.
func TestHealthCallbacksStayInStateOrder(t *testing.T) {
	var reg *Registry
	var events []string
	record := func(event string) {
		if reg.mu.TryLock() {
			reg.mu.Unlock()
			t.Errorf("%s callback ran outside the registry lock", event)
		}
		events = append(events, event)
	}
	reg = NewRegistry(
		func(int64, State) { record("persist") },
		func(int64) { record("forget") },
	)
	reg.Trip(1, "down", true)
	reg.Pass(1)
	if want := []string{"persist", "forget"}; !slices.Equal(events, want) {
		t.Fatalf("callbacks = %v, want %v", events, want)
	}
}
