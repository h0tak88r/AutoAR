package traffic

import (
	"math/rand"
	"testing"
)

// blindExtraction returns the durations of a binary search over the characters of
// secret, seven requests each: slow when its character is above the middle.
func blindExtraction(secret string, fast, slow func() int64) []int64 {
	var out []int64
	for _, c := range []byte(secret) {
		for low, high := 0, 127; low < high; {
			mid := (low + high) / 2
			if int(c) > mid {
				out, low = append(out, slow()), mid+1
			} else {
				out, high = append(out, fast()), mid
			}
		}
	}
	return out
}

func between(r *rand.Rand, low, high int64) func() int64 {
	return func() int64 { return low + r.Int63n(high-low+1) }
}

func mixed(r *rand.Rand, slowShare float64, n int, fast, slow func() int64) []int64 {
	out := make([]int64, n)
	for i := range out {
		if out[i] = fast(); r.Float64() < slowShare {
			out[i] = slow()
		}
	}
	return out
}

// bashStop returns after how many equal answers of these durations the Bash guard
// stops the call, 0 when it does not.
func bashStop(t *testing.T, durations []int64) int {
	t.Helper()
	stopped := false
	g := newBashLoopGuard(80)
	call := g.BeginBashCall("7", func() { stopped = true })
	defer call.Finish()
	for i, d := range durations {
		g.ObserveResponse(bashSample("7", call.Token(), itoa(i), 200, `{"ok":true}`, d))
		if stopped {
			return i + 1
		}
	}
	return 0
}

// trackerStop is bashStop for the first warning of the stagnation tracker.
func trackerStop(durations []int64) int {
	tr := NewStagnationTracker(25)
	for i, d := range durations {
		s := stagnationSample(200, "sk", `{"ok":true}`, itoa(i))
		s.DurationMS = d
		if tr.Observe(s).Warn {
			return i + 1
		}
	}
	return 0
}

func TestLatencyOracleIsNotStagnation(t *testing.T) {
	t.Parallel()
	r := rand.New(rand.NewSource(1))
	fast, slow := between(r, 5, 40), between(r, 1000, 1100)
	secret := "users:admin,guest;flag{time_based_blind_extraction_goes_on}"
	timeouts := blindExtraction(secret, fast, slow)
	for i := 30; i < len(timeouts); i += 30 {
		timeouts[i] = 10000
	}
	for name, durations := range map[string][]int64{
		"binary search":              blindExtraction(secret, fast, slow),
		"mostly slow":                blindExtraction("zzz~~~www{{{ooo}}}xyz_zzz~~~www{{{ooo}}}xyz_", fast, slow),
		"fast answers under 1 ms":    blindExtraction(secret, func() int64 { return 0 }, slow),
		"delay of 300 ms":            blindExtraction(secret, fast, between(r, 305, 345)),
		"remote target":              blindExtraction(secret, between(r, 10, 300), between(r, 1010, 1400)),
		"slow server, slower answer": blindExtraction(secret, between(r, 800, 1200), between(r, 1800, 2200)),
		"with timeouts":              timeouts,
	} {
		if at := bashStop(t, durations); at != 0 {
			t.Errorf("%s: the Bash call is stopped at request %d of %d", name, at, len(durations))
		}
		if at := trackerStop(durations); at != 0 {
			t.Errorf("%s: the intent is warned at request %d of %d", name, at, len(durations))
		}
	}
}

// Any order of fast and slow answers, up to 70 percent slow. The Bash call goes on.
// An intent can get the first warning, which costs it one call, when its first 25
// answers hold fewer than three fast ones; it never gets the next ones.
func TestRandomLatencyOracleIsNotStagnation(t *testing.T) {
	t.Parallel()
	for _, share := range []float64{0.3, 0.5, 0.6, 0.7} {
		warned := 0
		for seed := range int64(100) {
			r := rand.New(rand.NewSource(seed))
			durations := mixed(r, share, 600, between(r, 5, 40), between(r, 1000, 1100))
			if at := bashStop(t, durations); at != 0 {
				t.Errorf("%v slow, seed %d: the Bash call is stopped at request %d", share, seed, at)
			}
			tr := NewStagnationTracker(25)
			for i, d := range durations {
				s := stagnationSample(200, "sk", `{"ok":true}`, itoa(i))
				s.DurationMS = d
				if ev := tr.Observe(s); ev.Tier > 25 {
					t.Errorf("%v slow, seed %d: warning tier %d at request %d", share, seed, ev.Tier, i+1)
				} else if ev.Warn {
					warned++
				}
			}
		}
		if warned > 6 {
			t.Errorf("%v slow: %d first warnings in 60000 requests", share, warned)
		}
	}
}

// One speed is a loop, however slow the server and whatever its jitter.
func TestSlowServerLoopIsStillStopped(t *testing.T) {
	t.Parallel()
	fixed := func(d int64) func(*rand.Rand) func() int64 {
		return func(*rand.Rand) func() int64 { return func() int64 { return d } }
	}
	jitter := func(low, high int64) func(*rand.Rand) func() int64 {
		return func(r *rand.Rand) func() int64 { return between(r, low, high) }
	}
	for _, tc := range []struct {
		name  string
		delay func(*rand.Rand) func() int64
		tail  bool // some answers are slow enough for the median rule of the Bash guard
	}{
		{"fast", fixed(10), false},
		{"1000 ms", fixed(1000), false},
		{"1000 ms, 10 percent jitter", jitter(900, 1100), false},
		{"1000 ms, 30 percent jitter", jitter(700, 1300), false},
		{"1000 ms, 50 percent jitter", jitter(500, 1500), false},
		{"1000 ms with a long tail", func(r *rand.Rand) func() int64 {
			return func() int64 { return 800 + int64(400*r.ExpFloat64()) }
		}, true},
	} {
		lateBash, lateTracker := 0, 0
		for seed := range int64(100) {
			next := tc.delay(rand.New(rand.NewSource(seed)))
			durations := make([]int64, 320)
			for i := range durations {
				durations[i] = next()
			}
			atBash, atTracker := bashStop(t, durations), trackerStop(durations)
			if atBash == 0 || atTracker == 0 || atTracker > 100 {
				t.Errorf("%s, seed %d: stopped at %d, warned at %d", tc.name, seed, atBash, atTracker)
			}
			if atBash > 80 && !tc.tail {
				lateBash++
			}
			if atTracker > 25 {
				lateTracker++
			}
		}
		if lateBash+lateTracker > 5 {
			t.Errorf("%s: of 100 loops each, %d Bash stops and %d warnings come late", tc.name, lateBash, lateTracker)
		}
	}
}

// A few slow answers do not make an oracle for the tracker.
func TestRareSlowAnswersDoNotHideALoop(t *testing.T) {
	t.Parallel()
	durations := make([]int64, 200)
	for i := range durations {
		if durations[i] = 20; i%20 == 19 {
			durations[i] = 1000
		}
	}
	if at := trackerStop(durations); at != 25 {
		t.Fatalf("warned at request %d, want 25", at)
	}
}

// The budget starts at the last change of speed: a loop after an extraction is
// stopped as usual, on the slow side as well as on the fast one.
func TestLoopAfterAnExtractionIsStopped(t *testing.T) {
	t.Parallel()
	r := rand.New(rand.NewSource(1))
	fast, slow := between(r, 5, 40), between(r, 1000, 1100)
	extraction := blindExtraction("flag{time_based}", fast, slow)
	for name, tc := range map[string]struct{ last, loop func() int64 }{
		"slow loop": {fast, slow}, "fast loop": {slow, fast},
	} {
		durations := append(append([]int64(nil), extraction...), tc.last())
		before := len(durations)
		for range 200 {
			durations = append(durations, tc.loop())
		}
		// A few slow answers after many fast ones also pass the median rule.
		if at := bashStop(t, durations); at <= before+40 || at > before+90 {
			t.Errorf("%s: the Bash call is stopped at %d, want about 80 after %d", name, at, before)
		}
		if at := trackerStop(durations); at != before+25 {
			t.Errorf("%s: the intent is warned at %d, want %d", name, at, before+25)
		}
	}
}

// Once warned, an intent whose answers turn out to be a timing oracle starts a new
// budget instead of reaching the next tier, and the queued warning is dropped.
func TestLatencyOracleAfterAWarning(t *testing.T) {
	t.Parallel()
	tr := NewStagnationTracker(25)
	observe := func(d int64) StagnationEvent {
		s := stagnationSample(200, "sk", `{"ok":true}`, "1700000000-0001")
		s.DurationMS = d
		return tr.Observe(s)
	}
	var warning StagnationEvent
	for range 25 {
		warning = observe(1000)
	}
	if !warning.Warn || warning.OracleChanged || !tr.EventCurrent(warning) {
		t.Fatalf("25 answers at one speed = %+v, want a current warning", warning)
	}
	var ev StagnationEvent
	for i := range 50 {
		ev = observe(int64(i%2) * 1000)
	}
	if ev.Warn || !ev.OracleChanged || ev.Consecutive != 1 {
		t.Fatalf("answer 75 = %+v, want a new streak", ev)
	}
	// The extraction is over: a loop at the slow speed is warned from the first tier.
	for range 24 {
		ev = observe(1000)
	}
	if !ev.Warn || ev.Tier != 25 || !tr.EventCurrent(ev) {
		t.Fatalf("25 answers at one speed after the oracle = %+v, want a warning of tier 25", ev)
	}
	if tr.EventCurrent(warning) {
		t.Fatal("the warning from before the oracle is current again")
	}
}
