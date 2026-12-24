//go:build !unix

package server

import "os"

// openStaged is the portable fallback: the type check before it is the only
// guard on platforms without O_NONBLOCK.
func openStaged(root *os.Root, name string) (*os.File, error) {
	return root.Open(name)
}
