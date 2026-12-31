//go:build race

package sourceintel

const (
	slowdown    = 15 // how much longer a -race build may take
	hostileSize = 100 << 10
)
