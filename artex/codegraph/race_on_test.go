//go:build race

package codegraph

const (
	slowdown    = 15 // how much longer a -race build may take
	hostileSize = 100 << 10
)
