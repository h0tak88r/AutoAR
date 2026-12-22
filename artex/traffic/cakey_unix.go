//go:build unix

package traffic

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// RestrictCAKey sets the MITM CA private key root/dirs.../mitmproxy-ca.pem to
// 0600. The server runs as root, so a path-based chmod would follow a symlink in
// any component, or change the inode a hard link shares with a file elsewhere.
// Here every step stays under root and is checked on what was opened:
//   - each directory of dirs must be a real directory, not a symlink, and the one
//     opened must be the one checked;
//   - the key must be a regular file with a single link, at the Lstat, on the
//     descriptor opened and again by name just before the chmod, and the
//     descriptor opened must be the file checked;
//   - the key is never chmodded in place: a key not at 0600 yet is replaced by a
//     copy the process creates at 0600, renamed over its name (replaceFile).
//
// os.Root resolves a symlink itself as long as it stays under the root (a
// caller's O_NOFOLLOW does not stop it), hence the Lstat and os.SameFile checks:
// a swap between the check and the open is refused. The second Lstat refuses
// most of the unlink-after-open race: a hard link to a file elsewhere, opened and
// then unlinked, leaves a descriptor whose file has one link left, the outside
// one; its name is then gone, or names another file, or that file has two links
// again. Not all of it: an unlink in progress drops the link count before the
// name goes, so every check can see the key with one link and the same inode
// while the descriptor is on the outside file. Hence the copy: whatever the
// descriptor turns out to be, no existing file's mode changes.
// A missing directory or key returns an error that wraps fs.ErrNotExist, for the
// caller to decide.
func RestrictCAKey(root *os.Root, dirs ...string) error {
	r := root
	for i, d := range dirs {
		sub, err := openRealDir(r, d, filepath.Join(dirs[:i+1]...))
		if err != nil {
			return err
		}
		defer sub.Close()
		r = sub
	}
	return restrictFile(r, caKeyName, filepath.Join(filepath.Join(dirs...), caKeyName), 0o600)
}

// restrictFile sets r/file to perm, with the checks RestrictCAKey describes for
// the key; shown names the file in errors.
func restrictFile(r *os.Root, file, shown string, perm os.FileMode) error {
	want, err := r.Lstat(file)
	if err != nil {
		return err
	}
	if err := singleLinkRegular(shown, want); err != nil {
		return err
	}
	// O_NONBLOCK: should a FIFO replace the file after the Lstat, the open does not
	// wait for a writer; the Stat below refuses it.
	f, err := r.OpenFile(file, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(want, fi) {
		return fmt.Errorf("%s changed while it was opened", shown)
	}
	if err := singleLinkRegular(shown, fi); err != nil {
		return err
	}
	after, err := r.Lstat(file)
	if err != nil {
		return err
	}
	if !os.SameFile(fi, after) {
		return fmt.Errorf("%s changed while it was opened", shown)
	}
	if err := singleLinkRegular(shown, after); err != nil {
		return err
	}
	if fi.Mode().Perm() == perm {
		return nil
	}
	return replaceFile(r, file, f, fi, perm)
}

// replaceFile puts a copy of f, at mode perm and with fi's owner, in place of
// r/file. The copy is a new file this process creates (O_EXCL), so changing its
// owner and mode touches no other file; the rename replaces the name only, never
// the file a hard link would share.
func replaceFile(r *os.Root, file string, f *os.File, fi os.FileInfo, perm os.FileMode) (err error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return err
	}
	tmp := "." + file + "." + hex.EncodeToString(b[:]) + ".tmp"
	nf, err := r.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, perm)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			nf.Close()
			r.Remove(tmp)
		}
	}()
	st := fi.Sys().(*syscall.Stat_t) // singleLinkRegular checked it
	if err = nf.Chown(int(st.Uid), int(st.Gid)); err != nil {
		return err
	}
	if err = nf.Chmod(perm); err != nil {
		return err
	}
	if _, err = io.Copy(nf, f); err != nil {
		return err
	}
	if err = nf.Sync(); err != nil {
		return err
	}
	if err = nf.Close(); err != nil {
		return err
	}
	return r.Rename(tmp, file)
}

// singleLinkRegular refuses anything but a regular file with a single link: a
// hard link shares its inode, and so its mode, with a file elsewhere.
func singleLinkRegular(name string, fi os.FileInfo) error {
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file (%s)", name, fi.Mode().Type())
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%s: no link count", name)
	}
	if st.Nlink != 1 {
		return fmt.Errorf("%s has %d links: a hard link shares its mode with another file", name, st.Nlink)
	}
	return nil
}

// RestrictFile sets root/name to perm with the checks RestrictCAKey describes for
// the key: name must be a regular file with a single link, it is never followed
// as a symlink, and it is never chmodded in place. A missing file returns an
// error that wraps fs.ErrNotExist.
func RestrictFile(root *os.Root, name string, perm os.FileMode) error {
	return restrictFile(root, name, name, perm)
}

// caFiles are the CA files under _ca (loadCA).
var caFiles = []string{caKeyName, caCertName, caCerName}

// checkCATree refuses, before anything is created under it, a traffic directory
// dir that would lead the writes of Open out of dir: dir and dir/_ca must each
// be absent or a directory that is not a symlink, and each CA file absent or a
// regular file with a single link. It only looks: nothing is created or changed.
func checkCATree(dir string) error {
	root, err := openDataDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	ca, err := openRealDir(root, "_ca", filepath.Join(dir, "_ca"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer ca.Close()
	for _, f := range caFiles {
		fi, err := ca.Lstat(f)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if err := singleLinkRegular(filepath.Join(dir, "_ca", f), fi); err != nil {
			return err
		}
	}
	return nil
}

// noFollow is added to the flags of the CA files' O_EXCL create (createFile).
const noFollow = syscall.O_NOFOLLOW

// openCADir opens dir/_ca as a root: dir and _ca must each be a directory and not
// a symlink, the one opened being the one checked.
func openCADir(dir string) (*os.Root, error) {
	root, err := openDataDir(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return openRealDir(root, "_ca", filepath.Join(dir, "_ca"))
}

// readCAKey reads the CA key under the _ca root ca. It must be a regular file
// with a single link, not a symlink (go-mitmproxy's load() followed one), and the
// file read must be the one checked. A missing key returns an error that wraps
// fs.ErrNotExist.
func readCAKey(ca *os.Root) ([]byte, error) {
	want, err := ca.Lstat(caKeyName)
	if err != nil {
		return nil, err
	}
	if err := singleLinkRegular(caKeyName, want); err != nil {
		return nil, err
	}
	f, err := ca.OpenFile(caKeyName, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(want, fi) {
		return nil, fmt.Errorf("%s changed while it was opened", caKeyName)
	}
	return io.ReadAll(f)
}

// restrictCAKey restricts the CA key under the traffic directory dir.
func restrictCAKey(dir string) error {
	root, err := openDataDir(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	return RestrictCAKey(root, "_ca")
}
