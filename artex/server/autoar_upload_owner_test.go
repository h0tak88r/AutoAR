//go:build unix

package server

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// A file of a hunt that a person replaces stays the hunt's own.
func TestReplacedFileKeepsItsOwnerAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to give files away")
	}
	dir := t.TempDir()
	for name, text := range map[string]string{"assembled": "new", "notes.txt": "old"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(dir, "notes.txt")
	if err := os.Chown(file, 20001, 20002); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := copyAssembledToWorkspace(root, "assembled", root, "notes.txt"); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	st := info.Sys().(*syscall.Stat_t)
	if text, _ := os.ReadFile(file); string(text) != "new" || st.Uid != 20001 || st.Gid != 20002 || info.Mode().Perm() != 0o640 {
		t.Errorf("%q belongs to %d:%d with %v", text, st.Uid, st.Gid, info.Mode())
	}
}
