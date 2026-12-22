//go:build unix

package traffic

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIndexOwnerOnly(t *testing.T) {
	dir := t.TempDir()
	index := filepath.Join(dir, "_index")
	if err := LockDownIndex(dir); err != nil {
		t.Fatal(err)
	}
	wantAbsent(t, index)
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	wantKeyMode(t, index, 0o700)
	for _, name := range []string{"index.sqlite", "index.sqlite-wal", "index.sqlite-shm"} {
		wantKeyMode(t, filepath.Join(index, name), 0o600)
	}
}

func TestIndexLegacyModes(t *testing.T) {
	dir := t.TempDir()
	index := filepath.Join(dir, "_index")
	if err := os.Mkdir(index, 0o755); err != nil {
		t.Fatal(err)
	}
	names := []string{"index.sqlite", "index.sqlite-wal", "index.sqlite-shm", "index.sqlite-journal"}
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(index, name), []byte("fixture"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := LockDownIndex(dir); err != nil {
		t.Fatal(err)
	}
	wantKeyMode(t, index, 0o700)
	for _, name := range names {
		path := filepath.Join(index, name)
		wantKeyMode(t, path, 0o600)
		if data, err := os.ReadFile(path); err != nil || string(data) != "fixture" {
			t.Fatalf("changed %s during migration, err=%v", name, err)
		}
	}
}

func TestIndexRefusesLinks(t *testing.T) {
	for _, kind := range []string{"directory", "file", "hardlink"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			outside := t.TempDir()
			path := filepath.Join(outside, "index.sqlite")
			if err := os.WriteFile(path, nil, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, 0o644); err != nil {
				t.Fatal(err)
			}
			index := filepath.Join(dir, "_index")
			if kind == "directory" {
				if err := os.Symlink(outside, index); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.Mkdir(index, 0o700); err != nil {
					t.Fatal(err)
				}
				link := os.Symlink
				if kind == "hardlink" {
					link = os.Link
				}
				if err := link(path, filepath.Join(index, "index.sqlite-wal")); err != nil {
					t.Fatal(err)
				}
			}
			if err := prepareIndex(dir); err == nil {
				t.Fatal("index must refuse linked entries")
			}
			wantKeyMode(t, path, 0o644)
		})
	}
}
