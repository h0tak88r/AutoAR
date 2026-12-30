//go:build unix

package main

import (
	"os"
	"syscall"
)

// Open nonblocking so a FIFO cannot hang the verifier before the regular-file check.
func openSignatureFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
