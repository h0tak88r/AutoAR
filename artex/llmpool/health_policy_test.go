package llmpool

import (
	"testing"
	"testing/synctest"
	"time"
)

// Inside synctest the clock moves only when all goroutines block. Exercise
// both sides of the exact expiry without waiting for a real cooldown.
func checkCooldown(t *testing.T, reg *Registry, want time.Duration) {
	t.Helper()
	if got := time.Until(reg.Get(1).OpenUntil); got != want {
		t.Fatalf("cooldown = %v, want %v", got, want)
	}
	time.Sleep(want - time.Nanosecond)
	if !reg.IsOpen(1) {
		t.Fatalf("breaker closed before %v elapsed", want)
	}
	time.Sleep(time.Nanosecond)
	if reg.IsOpen(1) {
		t.Fatalf("breaker still open at %v", want)
	}
}

// A configured soft-trip threshold replaces the default: two transient failures
// are enough, and the fixed cooldown replaces the 1/5/30min ladder.
func TestSetPolicyOverridesThresholdAndCooldown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		reg := NewRegistry(nil, nil)
		reg.SetPolicy(2, 90*time.Second)
		if reg.Trip(1, "429", false) {
			t.Fatal("tripped on the first transient failure, want the second")
		}
		if !reg.Trip(1, "429", false) {
			t.Fatal("should trip on transient failure #2")
		}
		checkCooldown(t, reg, 90*time.Second)
		// Every later trip keeps the same fixed window.
		reg.Trip(1, "429", true)
		checkCooldown(t, reg, 90*time.Second)
	})
}

// A negative threshold turns off soft tripping entirely: transient failures never
// open the breaker, deterministic ones still do immediately.
func TestSetPolicyDisablesSoftTrip(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		reg := NewRegistry(nil, nil)
		reg.SetPolicy(-1, 0)
		for i := range 10 {
			if reg.Trip(1, "429", false) {
				t.Fatalf("transient failure #%d tripped the breaker, want never", i+1)
			}
		}
		if reg.IsOpen(1) {
			t.Fatal("breaker should stay closed for transient failures")
		}
		if !reg.Trip(1, "no credit", true) {
			t.Fatal("a hard failure must still trip immediately")
		}
		checkCooldown(t, reg, time.Minute)
	})
}

// The zero policy is the historical behaviour: 3 transient failures, ladder cooldown.
func TestZeroPolicyKeepsDefaults(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		reg := NewRegistry(nil, nil)
		reg.SetPolicy(0, 0)
		for i := 1; i < softTripAfter; i++ {
			if reg.Trip(1, "429", false) {
				t.Fatalf("tripped after %d transient failures, want %d", i, softTripAfter)
			}
		}
		if !reg.Trip(1, "429", false) {
			t.Fatalf("should trip on failure #%d", softTripAfter)
		}
		checkCooldown(t, reg, time.Minute)
	})
}

// Calls that were already running when the breaker opened fail too. They report
// the same outage, so they must not move the profile up the cooldown ladder: only
// a failure after the cooldown ended says that the profile is still broken.
func TestFailuresWhileOpenKeepTheCooldown(t *testing.T) {
	for _, hard := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			var saved State
			reg := NewRegistry(func(_ int64, st State) { saved = st }, nil)
			if !reg.Trip(1, "first", true) {
				t.Fatal("a hard failure did not open the breaker")
			}
			time.Sleep(10 * time.Second)
			for range 2 * softTripAfter {
				if reg.Trip(1, "late", hard) {
					t.Fatalf("hard=%v: a failure while open reported a new trip", hard)
				}
			}
			st := reg.Get(1)
			if st.Trips != 1 || st.Fails != 0 {
				t.Fatalf("hard=%v: state = %+v, want one trip and no counted failures", hard, st)
			}
			// The latest error is still what the operator sees, also after a restart.
			if st.LastError != "late" || !st.LastAt.Equal(time.Now()) || saved != st {
				t.Fatalf("hard=%v: state = %+v, saved = %+v, want the latest error in both", hard, st, saved)
			}
			checkCooldown(t, reg, time.Minute-10*time.Second)

			// The probe after the cooldown still climbs the ladder.
			if !reg.Trip(1, "again", true) {
				t.Fatal("a hard failure after the cooldown did not open the breaker")
			}
			checkCooldown(t, reg, 5*time.Minute)
		})
	}
}
