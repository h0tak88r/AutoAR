//go:build unix

package server

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/Autumn-27/artex/traffic"
)

// LockDownPrivateDataDirs keeps the traffic index, transcripts and noa
// owner-only. Each directory in them, the top one included, keeps at most its
// owner bits (0700), and each regular file at most owner read and write (0600);
// a mode already narrower is left as it is. A missing top directory is created
// 0700.
//
// As in LockDownKeyDir, nothing is changed by path: the tree is walked under an
// os.Root at dataDir, every directory must be a real directory, not a symlink,
// the one opened being the one checked (traffic.OpenRealDir), and its mode is
// changed through that descriptor before its entries are read. A file is
// checked with Lstat (a regular file with a single link), opened under the
// root without following a symlink, checked again on the descriptor, and its
// mode is changed through that descriptor. A symlink, a hard-linked file or any
// other entry is refused and left as it is, so the server (root) never changes
// the mode of a file outside the tree; the walk goes on and the refusals are
// returned together.
//
// Each directory must be owned by the server's uid, and it is narrowed before
// its entries are read: from then on only the server can add, rename, link or
// unlink an entry in it, which is what a swap between a check and the chmod,
// or a hard link whose other name is unlinked meanwhile, would need. That is
// why a file is changed in place, not replaced by a copy as LockDownKeyDir's
// keys are: the copy would rewrite every transcript at each start. A directory
// owned by another uid is refused and its tree left as it is.
func LockDownPrivateDataDirs(dataDir string) error {
	if strings.TrimSpace(dataDir) == "" {
		return nil
	}
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return fmt.Errorf("create data dir %s: %w", dataDir, err)
	}
	root, err := os.OpenRoot(dataDir)
	if err != nil {
		return fmt.Errorf("open data dir %s: %w", dataDir, err)
	}
	defer root.Close()
	var errs []error
	if err := traffic.LockDownIndex(filepath.Join(dataDir, "traffic")); err != nil {
		errs = append(errs, fmt.Errorf("protect traffic index: %w", err))
	}
	for _, name := range privateDataDirs {
		shown := filepath.Join(dataDir, name)
		if err := root.Mkdir(name, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			errs = append(errs, fmt.Errorf("create %s: %w", shown, err))
			continue
		}
		dir, err := traffic.OpenRealDir(root, name)
		if err != nil {
			errs = append(errs, fmt.Errorf("open %s: %w", shown, err))
			continue
		}
		errs = append(errs, lockDownPrivateTree(dir, shown))
		dir.Close()
	}
	return errors.Join(errs...)
}

// lockDownPrivateTree narrows the directory dir (shown in errors) and everything
// in it, as LockDownPrivateDataDirs describes.
func lockDownPrivateTree(dir *os.Root, shown string) error {
	d, err := dir.Open(".")
	if err != nil {
		return fmt.Errorf("open %s: %w", shown, err)
	}
	defer d.Close()
	fi, err := d.Stat()
	if err != nil {
		return fmt.Errorf("stat %s: %w", shown, err)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%s is not owned by the server's uid %d: left as it is", shown, os.Geteuid())
	}
	var errs []error
	if err := narrowMode(d, 0o700); err != nil {
		errs = append(errs, fmt.Errorf("chmod %s: %w", shown, err))
	}
	entries, err := d.ReadDir(-1)
	if err != nil {
		return errors.Join(append(errs, fmt.Errorf("read %s: %w", shown, err))...)
	}
	for _, e := range entries {
		name, p := e.Name(), filepath.Join(shown, e.Name())
		fi, err := dir.Lstat(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("lstat %s: %w", p, err))
		case fi.IsDir():
			sub, err := traffic.OpenRealDir(dir, name)
			if err != nil {
				errs = append(errs, fmt.Errorf("open %s: %w", p, err))
				continue
			}
			errs = append(errs, lockDownPrivateTree(sub, p))
			sub.Close()
		case fi.Mode().IsRegular():
			errs = append(errs, lockDownPrivateFile(dir, name, p, fi))
		default:
			errs = append(errs, fmt.Errorf("%s is not a regular file or a directory (%s): left as it is", p, fi.Mode().Type()))
		}
	}
	return errors.Join(errs...)
}

// lockDownPrivateFile narrows dir/name to at most 0600 through a descriptor,
// provided it is the regular, single-link file want describes.
func lockDownPrivateFile(dir *os.Root, name, shown string, want os.FileInfo) error {
	if err := privateSingleLinkFile(shown, want); err != nil {
		return err
	}
	// O_NONBLOCK: should a FIFO replace the file after the Lstat, the open does not
	// wait for a writer; the checks below refuse it.
	f, err := dir.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
	if err != nil {
		return fmt.Errorf("open %s: %w", shown, err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat %s: %w", shown, err)
	}
	if !os.SameFile(want, fi) {
		return fmt.Errorf("%s changed while it was opened: left as it is", shown)
	}
	if err := privateSingleLinkFile(shown, fi); err != nil {
		return err
	}
	if err := narrowMode(f, 0o600); err != nil {
		return fmt.Errorf("chmod %s: %w", shown, err)
	}
	return nil
}

// privateSingleLinkFile refuses anything but a regular file with a single link:
// a hard link shares its inode, and so its mode, with a file elsewhere.
func privateSingleLinkFile(shown string, fi os.FileInfo) error {
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file (%s): left as it is", shown, fi.Mode().Type())
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || st.Nlink != 1 {
		return fmt.Errorf("%s is hard-linked: it shares its mode with another file, left as it is", shown)
	}
	return nil
}

// narrowMode clears the permission bits of f outside allowed, never adding one.
func narrowMode(f *os.File, allowed os.FileMode) error {
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	perm := fi.Mode().Perm()
	if perm&allowed == perm {
		return nil
	}
	return f.Chmod(fi.Mode()&^os.ModePerm | perm&allowed)
}
