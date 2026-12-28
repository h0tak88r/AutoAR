package scannode

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// Limits on the files that go with one scan.
const (
	maxUnpackFiles = 200_000
	maxUnpackBytes = 8 << 30
)

// Pack writes files and folders into a gzipped tar. The key is the name in the archive,
// the value the path on disk; what is not there is left out, and so is everything that is
// no plain file or folder. pick leaves out the files it turns down.
func Pack(w io.Writer, items map[string]string, pick func(name string, info fs.FileInfo) bool) error {
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	for name, root := range items {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if errors.Is(err, fs.ErrNotExist) {
				return nil // never there, or deleted meanwhile
			}
			if err != nil {
				return err
			}
			if !d.Type().IsRegular() {
				return nil
			}
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			return packFile(tw, path.Join(name, filepath.ToSlash(rel)), p, pick)
		})
		if err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}

func packFile(tw *tar.Writer, name, from string, pick func(string, fs.FileInfo) bool) error {
	f, err := os.Open(from)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || pick != nil && !pick(name, info) {
		return nil
	}
	size := info.Size()
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0o644, Size: size}); err != nil {
		return err
	}
	// The file can still grow while it is read: exactly the announced size goes in.
	n, err := io.CopyN(tw, f, size)
	if errors.Is(err, io.EOF) { // it was cut short: fill up, the archive stays readable
		_, err = io.CopyN(tw, zeros{}, size-n)
	}
	return err
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

// Unpack writes the files of an archive made by Pack. dirs maps the first part of a name
// to the folder its files go into; a name with another first part is refused. No file can
// land outside its folder, whatever the archive says. Files that keep turns down are left
// out and returned in skipped. Every file is as new as its arrival: the two clocks can differ.
func Unpack(r io.Reader, dirs map[string]string, keep func(name string) bool) (names, skipped []string, err error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, nil, fmt.Errorf("the files cannot be read: %w", err)
	}
	defer gz.Close()
	roots := map[string]*os.Root{}
	defer func() {
		for _, root := range roots {
			root.Close()
		}
	}()
	var total int64
	count := 0
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return names, skipped, nil
		}
		if err != nil {
			return names, skipped, fmt.Errorf("the files cannot be read: %w", err)
		}
		if h.Typeflag != tar.TypeReg {
			return names, skipped, fmt.Errorf("%q is not a plain file", h.Name)
		}
		count++
		if total += h.Size; h.Size < 0 || total > maxUnpackBytes || count > maxUnpackFiles {
			return names, skipped, errors.New("more files than a scan can have")
		}
		first, rest, _ := strings.Cut(h.Name, "/")
		dir, ok := dirs[first]
		if !ok || rest != path.Clean(rest) || !filepath.IsLocal(rest) || rest == "." {
			return names, skipped, fmt.Errorf("%q is not a file of this scan", h.Name)
		}
		if keep != nil && !keep(h.Name) {
			skipped = append(skipped, h.Name)
			continue
		}
		root := roots[first]
		if root == nil {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return names, skipped, err
			}
			if root, err = os.OpenRoot(dir); err != nil {
				return names, skipped, err
			}
			roots[first] = root
		}
		if err := unpackFile(root, rest, tr); err != nil {
			return names, skipped, err
		}
		names = append(names, h.Name)
	}
}

func unpackFile(root *os.Root, name string, r io.Reader) error {
	if dir := path.Dir(name); dir != "." {
		if err := root.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	f, err := root.Create(name)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, r); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
