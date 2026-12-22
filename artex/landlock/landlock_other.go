//go:build !linux

package landlock

// ABI returns 0: the package can be built and linked on platforms that have no
// Landlock, but it never enforces anything there.
func ABI() int { return 0 }

// Restrict always returns ErrUnsupported outside Linux.
func Restrict(Policy) error { return ErrUnsupported }
