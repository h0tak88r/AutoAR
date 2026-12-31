//go:build unix

package codegraph

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A pipe can take the place of a directory after the walk looked at it. Opening it must
// not wait for a writer.
func TestReadDirOfPipe(t *testing.T) {
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, "p"), 0o600); err != nil {
		t.Skip(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	done := make(chan error, 1)
	go func() {
		_, err := readDir(root, "p")
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Error("a pipe was listed")
		}
	case <-time.After(20 * time.Second):
		t.Error("the open waits for a writer")
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "p.go"), 0o600); err != nil {
		t.Fatal(err)
	}
	if src, err := Load(t.Context(), root, Limits{}); err != nil || len(src.Files) > 0 || src.Skipped[SkippedUnreadable] != 1 {
		t.Error("a pipe with the name of a source file:", src, err)
	}
}
