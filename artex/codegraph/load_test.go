package codegraph

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	at := time.Unix(1700000000, 0)
	for name, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, at, at); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func openRoot(t *testing.T, dir string) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	return root
}

func load(t *testing.T, dir string, lim Limits) (*Source, []string) {
	t.Helper()
	src, err := Load(t.Context(), openRoot(t, dir), lim)
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, f := range src.Files {
		paths = append(paths, f.Path)
	}
	return src, paths
}

func TestLoad(t *testing.T) {
	outside := writeTree(t, map[string]string{"far.go": "package far\n", "sub/deep.py": "x = 1\n"})
	dir := writeTree(t, map[string]string{
		"go.mod":                  "module m\n",
		"b/main.go":               "package main\n",
		"b.py":                    "x = 1\n",
		"a/x.js":                  "let a\n",
		"README.md":               "text",
		"data.bin":                "\x00",
		"zero.c":                  "int a;\x00\x01",
		"late.c":                  strings.Repeat(" ", 600) + "\x00",
		"big.rb":                  strings.Repeat("#", 2000),
		"node_modules/x/index.js": "let a\n",
		".git/hook.py":            "x = 1\n",
		"vendor/v/v.go":           "package v\n",
		"shut.php":                "<?php\n",
		"b/package.json":          "{}",
		"c/web/web.csproj":        "<Project/>",
		"closed/x.go":             "package x\n",
	})
	for link, target := range map[string]string{
		"inside.go": "b/main.go", "outside.go": filepath.Join(outside, "far.go"), "folder": "b", "far": outside, "gone.go": "nothing.go", "note.md": "b/main.go",
	} {
		if err := os.Symlink(target, filepath.Join(dir, link)); err != nil {
			t.Skip("no symbolic links here:", err)
		}
	}
	want := []string{"a/x.js", "b.py", "b/main.go", "closed/x.go", "go.mod", "late.c", "shut.php"}
	skipped := map[string]int{SkippedSymlink: 3, SkippedBinary: 1, SkippedLarge: 1}
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		for _, name := range []string{"shut.php", "closed"} {
			if err := os.Chmod(filepath.Join(dir, name), 0); err != nil {
				t.Fatal(err)
			}
		}
		t.Cleanup(func() { os.Chmod(filepath.Join(dir, "closed"), 0o700) })
		want = []string{"a/x.js", "b.py", "b/main.go", "go.mod", "late.c"}
		skipped[SkippedUnreadable] = 2
	}
	src, paths := load(t, dir, Limits{MaxFileBytes: 1000})
	if !slices.Equal(paths, want) || !maps.Equal(src.Skipped, skipped) || src.Truncated {
		t.Errorf("files %q\nskipped %v, truncated %v", paths, src.Skipped, src.Truncated)
	}
	if want := []string{".", "b", "c/web"}; !slices.Equal(src.Roots, want) {
		t.Errorf("packages in %q, want %q", src.Roots, want)
	}
	if src.Files[1].Content != "x = 1\n" {
		t.Errorf("content %q", src.Files[1].Content)
	}
}

func TestLoadLimits(t *testing.T) {
	dir := writeTree(t, map[string]string{"a.go": "package a\n", "b.go": "package b\n", "c.go": "package c\n", "d.txt": "no source", "e/f.go": "package e\n"})
	for _, c := range []struct {
		name string
		lim  Limits
		want []string
		cut  bool
	}{
		{"none", Limits{}, []string{"a.go", "b.go", "c.go", "e/f.go"}, false},
		{"as many files as there are", Limits{MaxFiles: 4}, []string{"a.go", "b.go", "c.go", "e/f.go"}, false},
		{"files", Limits{MaxFiles: 2}, []string{"a.go", "b.go"}, true},
		{"all bytes", Limits{MaxTreeBytes: 40}, []string{"a.go", "b.go", "c.go", "e/f.go"}, false},
		{"bytes", Limits{MaxTreeBytes: 39}, []string{"a.go", "b.go", "c.go"}, true},
		{"deadline", Limits{Deadline: time.Now().Add(-time.Second)}, nil, true},
	} {
		src, paths := load(t, dir, c.lim)
		if !slices.Equal(paths, c.want) || src.Truncated != c.cut {
			t.Errorf("%s: %q, truncated %v", c.name, paths, src.Truncated)
		}
	}
}

func TestLoadNoRoot(t *testing.T) {
	root := openRoot(t, t.TempDir())
	root.Close()
	if _, err := Load(t.Context(), root, Limits{}); err == nil {
		t.Error("Load of a closed root gave no error")
	}
	if _, err := Fingerprint(t.Context(), root, Limits{}); err == nil {
		t.Error("Fingerprint of a closed root gave no error")
	}
}

// A link that takes the place of a directory after the walk looked at it is not followed.
func TestReadDirReplaced(t *testing.T) {
	root := openRoot(t, writeTree(t, map[string]string{"in/a.go": "package a\n"}))
	if names, err := readDir(root, "in"); err != nil || len(names) != 1 {
		t.Error("a directory:", names, err)
	}
	if err := root.Symlink("in", "link"); err != nil {
		t.Skip("no symbolic links here:", err)
	}
	if names, err := readDir(root, "link"); err == nil {
		t.Errorf("listed %q through a link", names)
	}
}

// A file that changes between the walk and the read is not mixed up with another one.
func TestLoadReplaced(t *testing.T) {
	dir := writeTree(t, map[string]string{"a.go": "package a\n", "b.go": "package b\n"})
	root := openRoot(t, dir)
	found, err := walk(t.Context(), root, Limits{}.withDefaults(), &Source{Skipped: map[string]int{}})
	if err != nil || len(found) != 2 {
		t.Fatal(found, err)
	}
	if err := os.Rename(filepath.Join(dir, "b.go"), filepath.Join(dir, "a.go")); err != nil {
		t.Fatal(err)
	}
	if data, err := readEntry(root, found[0]); err == nil {
		t.Errorf("read %q in the place of another file", data)
	}
	if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte("package b // and more\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if data, err := readEntry(root, entry{"a.go", found[1].info}); err == nil {
		t.Errorf("read %q of a file that grew", data)
	}
}

func TestFingerprint(t *testing.T) {
	files := map[string]string{"a.go": "package a\n", "b/c.py": "x = 1\n", "notes.txt": "a", "node_modules/x.js": "let a\n"}
	print := func(dir string, lim Limits) string {
		t.Helper()
		s, err := Fingerprint(t.Context(), openRoot(t, dir), lim)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	dir := writeTree(t, files)
	first := print(dir, Limits{})
	if len(first) != 64 || first != print(writeTree(t, files), Limits{}) {
		t.Error("equal trees have different fingerprints")
	}
	in := func(name string) string { return filepath.Join(dir, filepath.FromSlash(name)) }
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(in("notes.txt"), []byte("other"), 0o644))
	must(os.WriteFile(in("node_modules/x.js"), []byte("other"), 0o644))
	if print(dir, Limits{}) != first {
		t.Error("files that are not read change the fingerprint")
	}
	seen := map[string]string{first: "at first"}
	check := func(what string) {
		t.Helper()
		s := print(dir, Limits{})
		if was, ok := seen[s]; ok {
			t.Errorf("%s: the same fingerprint as %s", what, was)
		}
		seen[s] = what
	}
	at := time.Unix(1700000000, 0)
	must(os.WriteFile(in("a.go"), []byte("package a // longer\n"), 0o644))
	must(os.Chtimes(in("a.go"), at, at))
	check("content")
	must(os.Chtimes(in("a.go"), at, at.Add(time.Second)))
	check("time")
	must(os.Rename(in("a.go"), in("z.go")))
	check("name")
	must(os.WriteFile(in("new.go"), nil, 0o644))
	check("a new file")
	must(os.WriteFile(in("large.go"), make([]byte, 600<<10), 0o644))
	check("a file that is too large")
	must(os.WriteFile(in("b/package.json"), nil, 0o644))
	check("a package")
	whole := print(dir, Limits{MaxFiles: 3})
	must(os.WriteFile(in("b/z.go"), nil, 0o644))
	if print(dir, Limits{MaxFiles: 3}) == whole {
		t.Error("a fourth file that is left out does not change the fingerprint")
	}
	if _, err := Fingerprint(t.Context(), openRoot(t, dir), Limits{Deadline: time.Now().Add(-time.Second)}); !errors.Is(err, context.DeadlineExceeded) {
		t.Error("deadline:", err)
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Fingerprint(ended, openRoot(t, dir), Limits{}); !errors.Is(err, context.Canceled) {
		t.Error("cancelled:", err)
	}
	if src, err := Load(ended, openRoot(t, dir), Limits{}); err != nil || !src.Truncated || len(src.Files) > 0 {
		t.Error("a cancelled call read on:", src, err)
	}
	// The walk itself ends too, in a tree without a source file.
	many := map[string]string{}
	for i := range 300 {
		many[fmt.Sprint(i, ".txt")] = ""
	}
	if src, err := Load(ended, openRoot(t, writeTree(t, many)), Limits{}); err != nil || !src.Truncated {
		t.Error("a cancelled call walked on:", src, err)
	}
}
