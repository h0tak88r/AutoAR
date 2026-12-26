//go:build unix

package jepa

import "os"

// truncateArchive shrinks the open archive to size. On unix the append handle
// can be truncated directly, and doing so avoids reopening the path (which
// could block, for example on a FIFO left in the archive's place).
func truncateArchive(root *os.Root, name string, f *os.File, size int64) error {
	return f.Truncate(size)
}
