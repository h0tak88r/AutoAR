package traffic

import "slices"

const (
	latencyOracleWarmup = 12  // durations needed before two speeds can be told apart
	latencyOracleMinGap = 250 // ms between the two speeds
)

// latencyRun reports whether the recent durations (last one newest) are the answers
// of a timing oracle, some fast and some slow, and how many answers in a row the
// newest speed has lasted. A time-based blind injection gets the same page every
// time: only its delay says something, and comparing it with the median does not
// see that once half of the answers are slow.
//
// A slow server with jitter has one speed. Two speeds count only when each holds a
// twelfth of the durations (three at least) and the gap between them is wider than
// either of them by half. The extreme eighth of each is left out of its width, so
// that one timeout does not hide the oracle.
func latencyRun(durations []int64) (run int, oracle bool) {
	n := len(durations)
	if n < latencyOracleWarmup {
		return 0, false
	}
	sorted := slices.Clone(durations)
	slices.Sort(sorted)
	least := max(3, n/12)
	run = n
	for i := least; i <= n-least; i++ {
		if sorted[i]-sorted[i-1] < latencyOracleMinGap {
			continue
		}
		fastWidth, fastEnd := latencyWidth(sorted[:i])
		slowWidth, slowEnd := latencyWidth(sorted[i:])
		if gap := slowEnd - slowWidth - fastEnd; 2*gap < 3*max(fastWidth, slowWidth) {
			continue
		}
		oracle = true
		middle := (sorted[i-1] + sorted[i]) / 2
		same := 1
		for same < run && (durations[n-1-same] > middle) == (durations[n-1] > middle) {
			same++
		}
		run = same
	}
	return run, oracle
}

// latencyWidth returns how wide the sorted durations of one speed spread and where
// they end, without the extreme eighth on each side.
func latencyWidth(speed []int64) (width, end int64) {
	cut := len(speed) / 8
	end = speed[len(speed)-1-cut]
	return end - speed[cut], end
}
