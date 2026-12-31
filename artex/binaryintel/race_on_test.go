//go:build race

package binaryintel

// raceEnabled is true in a -race build, where the expressions of the redaction
// take more than ten times as long.
const raceEnabled = true
