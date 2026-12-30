package codegraph

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/sourceintel"
)

// File is one file of a tree. Path has forward slashes and starts at the root.
type File struct{ Path, Content string }

// Source is what Build reads: the source files of a tree, and its go.mod files.
type Source struct {
	Files     []File
	Roots     []string       // directories that hold the manifest of a package
	Skipped   map[string]int // reason -> number of files
	Truncated bool           // a limit or the deadline ended the walk
}

const (
	goModFile = "go.mod"
	// maxEntries is how many files and directories a walk looks at, whatever they are.
	maxEntries = 500000
)

var manifests = map[string]bool{
	goModFile: true, "package.json": true, "pyproject.toml": true, "setup.py": true, "requirements.txt": true, "Pipfile": true, "pom.xml": true,
	"build.gradle": true, "build.gradle.kts": true, "composer.json": true, "Gemfile": true, "Cargo.toml": true,
}

func isManifest(name string) bool { return manifests[name] || strings.HasSuffix(name, ".csproj") }

// Reasons in Source.Skipped.
const (
	SkippedLarge      = "too large"
	SkippedBinary     = "binary"
	SkippedSymlink    = "symlink"
	SkippedUnreadable = "unreadable"
)

// Wanted reports whether Load reads a file with this name.
func Wanted(name string) bool {
	return path.Base(name) == goModFile || sourceintel.LanguageOf(name) != ""
}

// entry is a file that Load would read.
type entry struct {
	path string
	info os.FileInfo
}

// walk finds the source files under root in a fixed order. It follows no symbolic link.
func walk(ctx context.Context, root *os.Root, lim Limits, src *Source) ([]entry, error) {
	var found []entry
	var size int64
	seen := 0
	dirs := []string{"."} // those to do, the next one last
	for len(dirs) > 0 {
		dir := dirs[len(dirs)-1]
		dirs = dirs[:len(dirs)-1]
		names, err := readDir(root, dir)
		if err != nil {
			if dir == "." {
				return nil, fmt.Errorf("list the root of the tree: %w", err)
			}
			src.Skipped[SkippedUnreadable]++
			continue
		}
		if slices.ContainsFunc(names, isManifest) {
			src.Roots = append(src.Roots, dir)
		}
		var below []string
		for _, name := range names {
			if seen++; seen > maxEntries || seen&255 == 0 && lim.late(ctx) {
				src.Truncated = true
				return found, nil
			}
			rel := path.Join(dir, name)
			info, err := root.Lstat(rel)
			switch {
			case err != nil:
				src.Skipped[SkippedUnreadable]++
			case info.IsDir():
				if !sourceintel.SkipDir(name) {
					below = append(below, rel)
				}
			case !Wanted(name):
			case info.Mode()&os.ModeSymlink != 0:
				src.Skipped[SkippedSymlink]++
			case !info.Mode().IsRegular():
				src.Skipped[SkippedUnreadable]++
			case info.Size() > lim.MaxFileBytes:
				src.Skipped[SkippedLarge]++
			case len(found) == lim.MaxFiles || size+info.Size() > lim.MaxTreeBytes:
				src.Truncated = true
				return found, nil
			default:
				size += info.Size()
				found = append(found, entry{rel, info})
			}
		}
		slices.Reverse(below)
		dirs = append(dirs, below...)
	}
	return found, nil
}

func readDir(root *os.Root, dir string) ([]string, error) {
	info, err := root.Lstat(dir)
	if err != nil {
		return nil, err
	}
	d, err := root.OpenFile(dir, os.O_RDONLY|openFlags, 0)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	// Between the two, somebody may have put a link in its place.
	if now, err := d.Stat(); err != nil || !os.SameFile(info, now) {
		return nil, errors.New("the directory was replaced")
	}
	names, err := d.Readdirnames(maxEntries)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	slices.Sort(names)
	return names, nil
}

// Fingerprint returns a hash over path, size and time of the files that Load would read,
// and over what it says of the others. It reads no content.
func Fingerprint(ctx context.Context, root *os.Root, lim Limits) (string, error) {
	src := Source{Skipped: map[string]int{}}
	files, err := walk(ctx, root, lim.withDefaults(), &src)
	if err != nil {
		return "", err
	}
	if lim.late(ctx) {
		return "", cmp.Or(ctx.Err(), context.DeadlineExceeded)
	}
	h := sha256.New()
	fmt.Fprintf(h, "%q %v %v\n", src.Roots, src.Skipped, src.Truncated)
	for _, f := range files {
		fmt.Fprintf(h, "%d:%s %d %d\n", len(f.path), f.path, f.info.Size(), f.info.ModTime().UnixNano())
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Load reads the source files under root. It starts no goroutine, so that a caller can
// run it on a thread that has another user id. When the context ends or the deadline
// passes, it returns what it has.
func Load(ctx context.Context, root *os.Root, lim Limits) (*Source, error) {
	lim = lim.withDefaults()
	src := &Source{Skipped: map[string]int{}}
	files, err := walk(ctx, root, lim, src)
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		if lim.late(ctx) {
			src.Truncated = true
			break
		}
		data, err := readEntry(root, f)
		switch {
		case err != nil:
			src.Skipped[SkippedUnreadable]++
		case bytes.IndexByte(data[:min(len(data), 512)], 0) >= 0:
			src.Skipped[SkippedBinary]++
		default:
			src.Files = append(src.Files, File{f.path, string(data)})
		}
	}
	slices.SortFunc(src.Files, func(a, b File) int { return strings.Compare(a.Path, b.Path) })
	return src, nil
}

// readEntry reads a file that is still the one that walk saw.
func readEntry(root *os.Root, e entry) ([]byte, error) {
	f, err := root.OpenFile(e.path, os.O_RDONLY|openFlags, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if now, err := f.Stat(); err != nil || !os.SameFile(e.info, now) {
		return nil, errors.New("the file was replaced")
	}
	data, err := io.ReadAll(io.LimitReader(f, e.info.Size()+1))
	if err == nil && int64(len(data)) > e.info.Size() {
		err = errors.New("the file grows")
	}
	return data, err
}
