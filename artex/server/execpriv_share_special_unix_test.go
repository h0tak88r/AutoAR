//go:build unix

package server

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// makeStaleSocket leaves a unix socket at path with nothing listening on it, as
// a tool killed mid-run does. Opening such a socket fails with ENXIO. It binds a
// relative name from the socket's directory: a socket path is limited to about
// 100 bytes, which a nested test directory can exceed.
func makeStaleSocket(t *testing.T, path string) {
	t.Helper()
	t.Chdir(filepath.Dir(path))
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrUnix{Name: filepath.Base(path)}); err != nil {
		t.Fatal(err)
	}
}

func lstatMode(t *testing.T, path string) (fs.FileMode, uint32) {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode(), fi.Sys().(*syscall.Stat_t).Gid
}

// A stale unix socket or a FIFO in a run directory must not stop the walk: the
// walk leaves them unopened and unchanged, and still shares the regular files and
// directories around them. A socket there once kept the panel from starting.
func TestShareWithExecGroupSkipsSocketsAndFIFOs(t *testing.T) {
	gid := os.Getgid()
	run := filepath.Join(t.TempDir(), "run")
	tls := filepath.Join(run, "out", "tls")
	if err := os.MkdirAll(tls, 0o700); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(tls, "fwd_4.sock")
	makeStaleSocket(t, sock)
	fifo := filepath.Join(tls, "pipe")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	// Sorted after the socket and the FIFO, so the walk must get past them.
	file := filepath.Join(tls, "z-report.txt")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file, 0o600); err != nil {
		t.Fatal(err)
	}
	sockBefore, _ := lstatMode(t, sock)
	fifoBefore, _ := lstatMode(t, fifo)

	if err := shareWithExecGroup(run, gid); err != nil {
		t.Fatalf("walk failed on a socket or a FIFO: %v", err)
	}

	mode, g := lstatMode(t, file)
	if mode.Perm() != 0o660 || g != uint32(gid) {
		t.Fatalf("regular file not shared: mode %v gid %d, want 0660 gid %d", mode, g, gid)
	}
	for _, dir := range []string{run, filepath.Dir(tls), tls} {
		mode, g := lstatMode(t, dir)
		if mode.Perm() != 0o770 || mode&fs.ModeSetgid == 0 || g != uint32(gid) {
			t.Fatalf("%s not shared: mode %v gid %d", dir, mode, g)
		}
	}
	if after, _ := lstatMode(t, sock); after != sockBefore {
		t.Fatalf("socket changed: %v -> %v", sockBefore, after)
	}
	if after, _ := lstatMode(t, fifo); after != fifoBefore {
		t.Fatalf("FIFO changed: %v -> %v", fifoBefore, after)
	}
}

// An entry directly under a task directory goes through shareWithExecGroup as
// the root of the walk; a socket or a FIFO there is left alone too.
func TestShareWithExecGroupSkipsSpecialRoot(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "s.sock")
	makeStaleSocket(t, sock)
	fifo := filepath.Join(dir, "pipe")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{sock, fifo} {
		before, _ := lstatMode(t, p)
		if err := shareWithExecGroup(p, os.Getgid()); err != nil {
			t.Fatalf("%s: %v", filepath.Base(p), err)
		}
		if after, _ := lstatMode(t, p); after != before {
			t.Fatalf("%s changed: %v -> %v", filepath.Base(p), before, after)
		}
	}
}

// A legacy file directly under a task directory has no cache signature. A walk
// of it that reports a changed tree (the file became a FIFO or vanished before it
// was opened) must not fail the start, as for a directory; other errors still do.
func TestPermissionCacheFileRootToleratesChangedTree(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	file := filepath.Join(dir, "notes.txt")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	c := &execPermissionCache{dataDir: dir}
	if err := c.share(file, os.Getgid(), func() error { return errExecPermissionTreeChanged }); err != nil {
		t.Fatalf("changed tree failed the start: %v", err)
	}
	want := errors.New("boom")
	if err := c.share(file, os.Getgid(), func() error { return want }); !errors.Is(err, want) {
		t.Fatalf("other error lost: %v", err)
	}
}
