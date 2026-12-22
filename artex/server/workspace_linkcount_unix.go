//go:build unix

package server

import (
	"os"
	"syscall"
)

// wsFileHasMultipleLinks rejects inode aliases in the user-visible workspace.
// A hard link can expose a protected file through an otherwise allowed path;
// refusing nlink > 1 keeps the workspace API from acting as that confused
// deputy. The check is intentionally Unix-only because Windows FileInfo does
// not expose a portable link count through the standard library.
func wsFileHasMultipleLinks(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Nlink > 1
}
