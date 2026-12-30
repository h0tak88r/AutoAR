//go:build unix

package codegraph

import "syscall"

// openFlags keep an open from waiting, should a pipe have taken the place of a file or directory.
const openFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK | syscall.O_NOCTTY
