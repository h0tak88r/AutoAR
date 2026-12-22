//go:build !unix

package jepa

import (
	"fmt"
	"os"
)

// CheckArchiveDir accepts every directory: there is no POSIX owner to check,
// as for the server's other private directories.
func CheckArchiveDir(os.FileInfo) error { return nil }

// checkArchiveFile refuses anything but a regular file: there is no POSIX
// owner or link count to check.
func checkArchiveFile(fi os.FileInfo) error {
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("not a regular file (%s)", fi.Mode().Type())
	}
	return nil
}
