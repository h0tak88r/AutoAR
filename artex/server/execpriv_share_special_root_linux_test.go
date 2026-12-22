//go:build linux

package server

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// A task left stale unix sockets in its run directory (out/tls/fwd_<n>.sock) and
// the panel then failed every start with "fwd_4.sock: no such device or address".
// The startup migration must leave sockets and FIFOs alone, share everything else,
// and still record the walk as complete.
func TestPermissionMigrationSkipsSocketsAndFIFOsAsRoot(t *testing.T) {
	f := newExecRootFixture(t)
	tls := filepath.Join(f.work, "out", "tls")
	if err := os.MkdirAll(tls, 0o700); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(tls, "fwd_4.sock")
	makeStaleSocket(t, sock)
	fifo := filepath.Join(tls, "pipe")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(tls, "z-report.txt")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A legacy entry directly under the task directory is a walk root of its own.
	legacy := filepath.Join(filepath.Dir(f.work), "legacy.sock")
	makeStaleSocket(t, legacy)
	// Created below the setgid run directory, the special files already carry the
	// executor group; give them root's group so a change by the walk would show.
	before := map[string]os.FileMode{}
	for _, p := range []string{sock, fifo, legacy} {
		if err := os.Lchown(p, 0, 0); err != nil {
			t.Fatal(err)
		}
		before[p], _ = lstatMode(t, p)
	}

	if err := shareRunDirs(f.data, DefaultExecUID, DefaultExecGID); err != nil {
		t.Fatalf("startup migration failed on a socket or a FIFO: %v", err)
	}
	assertSharedPermissionFile(t, file, DefaultExecGID)
	checkDir(t, tls, DefaultExecGID, 0o770|os.ModeSetgid)
	for p, mode := range before {
		if after, gid := lstatMode(t, p); after != mode || gid != 0 {
			t.Fatalf("%s changed: %v -> %v gid %d", p, mode, after, gid)
		}
	}
	// The walk was complete: a warm start reuses it and still succeeds.
	entries, err := os.ReadDir(filepath.Join(f.data, execPermissionCacheDir))
	if err != nil || len(entries) == 0 {
		t.Fatalf("complete migration kept no record: %v, %v", entries, err)
	}
	if err := shareRunDirs(f.data, DefaultExecUID, DefaultExecGID); err != nil {
		t.Fatalf("warm start: %v", err)
	}
}
