package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUniqueRootUploadPathSuffixesCollisions(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "note.txt"), []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "note-1.txt"), []byte("b"), 0o644); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	rel, name, err := uniqueRootUploadPath(root, ".", "note.txt")
	if err != nil {
		t.Fatal(err)
	}
	if name != "note-2.txt" || rel != "note-2.txt" {
		t.Fatalf("got %s (%s)", name, rel)
	}
}

func TestUniqueRootUploadPathSkipsDanglingSymlink(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.Symlink(filepath.Join(dir, "nonexistent"), filepath.Join(dir, "note.txt")); err != nil {
		t.Skipf("symlink: %v", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	_, name, err := uniqueRootUploadPath(root, ".", "note.txt")
	if err != nil {
		t.Fatal(err)
	}
	if name != "note-1.txt" {
		t.Fatalf("got %s, want note-1.txt", name)
	}
}

func TestUniqueRootUploadPathStopsOnUnstorableName(t *testing.T) {
	t.Parallel()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if _, _, err := uniqueRootUploadPath(root, ".", strings.Repeat("a", 300)+".txt"); err == nil {
		t.Fatal("an overlong file name must not be searched forever")
	}
}
