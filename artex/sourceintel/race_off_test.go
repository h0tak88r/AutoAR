//go:build !race

package sourceintel

const (
	slowdown    = 1 // how much longer a -race build may take
	hostileSize = 500 << 10
)
