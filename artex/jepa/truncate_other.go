//go:build !unix

package jepa

import (
	"fmt"
	"os"
)

// truncateArchive shrinks name within root to size. It does not truncate the
// append handle f directly: on Windows an O_APPEND handle holds only
// FILE_APPEND_DATA access, so SetEndOfFile fails with "Access is denied". It
// opens a short-lived write handle instead, confirms it is the same file as f
// (so a swapped name cannot be truncated by mistake), and truncates that.
func truncateArchive(root *os.Root, name string, f *os.File, size int64) error {
	tf, err := root.OpenFile(name, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer tf.Close()
	cur, err := tf.Stat()
	if err != nil {
		return err
	}
	want, err := f.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(cur, want) {
		return fmt.Errorf("jepa: %s changed before truncation", name)
	}
	return tf.Truncate(size)
}
