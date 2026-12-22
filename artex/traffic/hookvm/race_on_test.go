//go:build race

package hookvm

// raceEnabled is true in a -race build. The race detector makes sync.Pool
// drop one Put in four, so regexp allocates a new matcher for about one
// match in four and TotalAlloc no longer measures what a hook builds.
const raceEnabled = true
