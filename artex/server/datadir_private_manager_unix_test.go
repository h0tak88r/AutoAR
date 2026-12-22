//go:build unix

package server

import (
	"os"
	"path/filepath"
	"testing"
)

// mkModeDir creates dir with exactly mode (the umask does not apply).
func mkModeDir(t *testing.T, dir string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, mode); err != nil {
		t.Fatal(err)
	}
}

// newManagerAnyDB starts a manager on dir and closes it. The data directories
// are settled before the database is opened, so the outcome does not depend on
// PostgreSQL.
func newManagerAnyDB(dir string) {
	if m, err := NewManager(dir, ""); err == nil {
		m.Close()
	}
}

// Starting the manager leaves no transcript or noa content readable by another
// uid: directories an earlier version left 0755 become 0700, their 0644 files
// 0600, a narrower file keeps its mode, and noa is created 0700.
func TestNewManagerKeepsTranscriptsAndNoaPrivate(t *testing.T) {
	dir := t.TempDir()
	tr := filepath.Join(dir, "transcripts")
	mkModeDir(t, filepath.Join(tr, "exp1-main"), 0o755)
	mkModeDir(t, tr, 0o755)
	writeMode(t, filepath.Join(tr, "exp1-worker.jsonl"), 0o644)
	writeMode(t, filepath.Join(tr, "exp1-main", "part.jsonl"), 0o644)
	writeMode(t, filepath.Join(tr, "read-only.jsonl"), 0o400)

	newManagerAnyDB(dir)

	wantMode(t, tr, 0o700)
	wantMode(t, filepath.Join(tr, "exp1-main"), 0o700)
	wantMode(t, filepath.Join(tr, "exp1-worker.jsonl"), 0o600)
	wantMode(t, filepath.Join(tr, "exp1-main", "part.jsonl"), 0o600)
	wantMode(t, filepath.Join(tr, "read-only.jsonl"), 0o400)
	fi, err := os.Stat(filepath.Join(dir, "noa"))
	if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		t.Fatalf("noa: %v %v, want a 0700 directory", fi, err)
	}
}

// A transcripts or noa directory replaced by a symlink is not followed by the
// manager's start: the outside directory and its files keep their modes.
func TestNewManagerDoesNotFollowSymlinkedPrivateDirs(t *testing.T) {
	for _, name := range []string{"transcripts", "noa"} {
		t.Run(name, func(t *testing.T) {
			dir, outside := t.TempDir(), t.TempDir()
			mkModeDir(t, outside, 0o755)
			writeMode(t, filepath.Join(outside, "f.jsonl"), 0o644)
			if err := os.Symlink(outside, filepath.Join(dir, name)); err != nil {
				t.Fatal(err)
			}
			newManagerAnyDB(dir)
			wantMode(t, outside, 0o755)
			wantMode(t, filepath.Join(outside, "f.jsonl"), 0o644)
		})
	}
}
