//go:build unix

package server

import (
	"os"
	"syscall"
)

// openStaged opens a staged entry without waiting for a writer. A staged name
// can be replaced between the type check and the open, and a FIFO opened for
// reading blocks until a writer appears; O_NONBLOCK returns immediately, and the
// type check that follows rejects anything that is not a regular file. Reads
// from a regular file are unaffected.
func openStaged(root *os.Root, name string) (*os.File, error) {
	return root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
