//go:build unix

package jepa

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// CheckArchiveDir refuses a directory of the archive that the server's uid
// does not own. A mode says nothing of a directory someone else owns: its
// owner can widen it again, and rename, link or replace what it holds, after
// any check made here. fi describes the opened directory. It is the rule the
// server applies to its other private directories (lockDownPrivateTree).
func CheckArchiveDir(fi os.FileInfo) error {
	return ownedBy(fi, os.Geteuid(), false)
}

// checkArchiveFile refuses a file of the archive that is not a regular file
// the server's uid owns under a single name. A hard link shares its content
// with a file elsewhere: what is appended here would be written there too.
func checkArchiveFile(fi os.FileInfo) error {
	return ownedBy(fi, os.Geteuid(), true)
}

// ownedBy is the rule of both, for a given uid: uid owns what fi describes
// and, for a file, it is a regular one with a single link.
func ownedBy(fi os.FileInfo, uid int, file bool) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case file && !fi.Mode().IsRegular():
		return fmt.Errorf("not a regular file (%s)", fi.Mode().Type())
	case !ok || int(st.Uid) != uid:
		return fmt.Errorf("not owned by the server's uid %d", uid)
	case file && st.Nlink != 1:
		return errors.New("hard-linked: it shares its content with another file")
	}
	return nil
}
