//go:build unix

package traffic

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// LockDownIndex protects existing traffic data before the server isolation
// check, including on installations where the recorder is currently disabled.
func LockDownIndex(dir string) error {
	return secureIndex(dir, false)
}

func prepareIndex(dir string) error {
	return secureIndex(dir, true)
}

func secureIndex(dir string, create bool) error {
	root, err := openDataDir(dir)
	if !create && errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	if create {
		if err := root.Mkdir("_index", 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
	}
	index, err := OpenRealDir(root, "_index")
	if !create && errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer index.Close()
	// Narrow the server-owned directory first. Once private, only the server
	// can change the entries. Keep SQLite inodes intact during upgrades.
	if err := narrowIndexEntry(index, ".", 0o700); err != nil {
		return err
	}
	for _, name := range []string{"index.sqlite", "index.sqlite-wal", "index.sqlite-shm", "index.sqlite-journal"} {
		err := narrowIndexEntry(index, name, 0o600)
		if errors.Is(err, fs.ErrNotExist) {
			if create && name == "index.sqlite" {
				// SQLite uses the database mode when creating its sidecars.
				if err := createFile(index, name, nil, 0o600); err != nil {
					return err
				}
			}
			continue
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func narrowIndexEntry(index *os.Root, name string, allowed os.FileMode) error {
	want, err := index.Lstat(name)
	if err != nil {
		return err
	}
	if name != "." {
		if err := singleLinkRegular(name, want); err != nil {
			return err
		}
	}
	f, err := index.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(want, fi) {
		return fmt.Errorf("_index/%s changed while opening", name)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("_index/%s is not owned by the server", name)
	}
	if name != "." {
		if err := singleLinkRegular(name, fi); err != nil {
			return err
		}
	}
	if perm := fi.Mode().Perm(); perm&allowed != perm {
		return f.Chmod(perm & allowed)
	}
	return nil
}
