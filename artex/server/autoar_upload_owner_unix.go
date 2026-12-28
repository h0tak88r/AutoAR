//go:build unix

package server

import (
	"io/fs"
	"os"
	"syscall"
)

// keepOwner gives f, which is to replace a file, the owner of that file: one in the folder
// of a hunt belongs to the hunt's user (runowner_unix.go) and would be closed to it otherwise.
func keepOwner(f *os.File, replaced fs.FileInfo) error {
	old, ok := replaced.Sys().(*syscall.Stat_t)
	if !ok || os.Geteuid() != 0 {
		return nil
	}
	return f.Chown(int(old.Uid), int(old.Gid))
}
