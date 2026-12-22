//go:build unix

package jepa

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A file of the archive that has a second name is refused: what the sink
// appends would be written to the file under its other name too. Once that
// name is gone the file is the archive again.
func TestArchiveRefusesAHardLinkedFile(t *testing.T) {
	dir := t.TempDir()
	clock := newClock()
	path := filepath.Join(dir, archiveName(clock))
	if err := os.WriteFile(path, []byte("{\"v\":1}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "elsewhere.jsonl")
	if err := os.Link(path, other); err != nil {
		t.Skipf("no hard link here: %v", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if f, _, err := openArchive(root, archiveName(clock)); err == nil {
		f.Close()
		t.Fatal("a hard-linked file was opened for appending")
	} else if !strings.Contains(err.Error(), "hard-linked") {
		t.Fatalf("err = %v, want it to say that the file is hard-linked", err)
	}
	s := newSink(root, clock.Now)
	s.offer(Transition{V: WireVersion, Task: 1})
	s.close()
	if raw, _ := os.ReadFile(other); string(raw) != "{\"v\":1}\n" || s.written.Load() != 0 || s.dropped.Load() != 1 {
		t.Fatalf("the other name holds %q, written=%d dropped=%d", raw, s.written.Load(), s.dropped.Load())
	}

	if err := os.Remove(other); err != nil {
		t.Fatal(err)
	}
	s = newSink(root, clock.Now)
	s.offer(Transition{V: WireVersion, Task: 1})
	s.close()
	if s.written.Load() != 1 || s.dropped.Load() != 0 {
		t.Fatalf("under a single name again: written=%d dropped=%d", s.written.Load(), s.dropped.Load())
	}
}

// A directory or a file of the archive that another uid owns is refused,
// whatever its mode: its owner can change it back.
func TestArchiveRefusesAnotherOwner(t *testing.T) {
	dir := t.TempDir()
	clock := newClock()
	path := filepath.Join(dir, archiveName(clock))
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	stat := func(p string) os.FileInfo {
		t.Helper()
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		return fi
	}
	me := os.Geteuid()
	if err := CheckArchiveDir(stat(dir)); err != nil {
		t.Fatalf("the server's own directory: %v", err)
	}
	if err := checkArchiveFile(stat(path)); err != nil {
		t.Fatalf("the server's own file: %v", err)
	}
	if err := ownedBy(stat(dir), me+1, false); err == nil || !strings.Contains(err.Error(), "not owned") {
		t.Fatalf("a directory of another uid: err = %v", err)
	}
	if err := ownedBy(stat(path), me+1, true); err == nil || !strings.Contains(err.Error(), "not owned") {
		t.Fatalf("a file of another uid: err = %v", err)
	}
	if err := checkArchiveFile(stat(dir)); err == nil {
		t.Fatal("a directory passed for a file of the archive")
	}

	t.Run("appending as root", func(t *testing.T) {
		if me != 0 {
			t.Skip("needs root, to give the file to another uid")
		}
		if err := os.Chown(path, 65534, 65534); err != nil {
			t.Fatal(err)
		}
		root, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()
		s := newSink(root, clock.Now)
		s.offer(Transition{V: WireVersion, Task: 1})
		s.close()
		if fi := stat(path); fi.Size() != 0 || s.written.Load() != 0 || s.dropped.Load() != 1 {
			t.Fatalf("a file of another uid: size=%d written=%d dropped=%d", fi.Size(), s.written.Load(), s.dropped.Load())
		}
	})
}
