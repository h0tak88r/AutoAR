package gitobj

import (
	"bytes"
	"cmp"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
)

const (
	maxDepth = 100  // directories in a path
	maxPath  = 1024 // bytes; a walk keeps up to MaxFiles paths
)

// The types of a tree entry that are read. The others are links and submodules.
const (
	modeType = 0o170000
	modeDir  = 0o040000
	modeFile = 0o100000
	modeLink = 0o120000
	modeSub  = 0o160000
)

// emptyTree is the tree without an entry. Git knows it without storing it.
var emptyTree = ID{0x4b, 0x82, 0x5d, 0xc6, 0x42, 0xcb, 0x6e, 0xb9, 0xa0, 0x60, 0xe5, 0x4b, 0xf8, 0xd6, 0x92, 0x88, 0xfb, 0xee, 0x49, 0x04}

// File is a regular file of a commit.
type File struct {
	Path string
	ID   ID
	Mode uint32
}

func byPath(a, b File) int { return strings.Compare(a.Path, b.Path) }

func (f File) isDir() bool { return f.Mode&modeType == modeDir }

// What happened to a file.
const (
	Added    = "added"
	Modified = "modified"
	Deleted  = "deleted"
	Renamed  = "renamed"
)

// Change is a file that is not the same in two commits. When only its mode changed it
// is Modified, with the same id on both sides.
type Change struct {
	Status   string
	Path     string
	OldPath  string // only of a renamed file
	Old, New ID     // zero on the side where the file is not
}

// walk reads trees and counts their entries.
type walk struct {
	r       *Repo
	entries int
}

// Files lists the regular files of a commit, sorted by path.
func (r *Repo) Files(c Commit) ([]File, error) {
	var files []File
	w := walk{r: r}
	err := w.files(File{ID: c.Tree, Mode: modeDir}, func(f File) { files = append(files, f) })
	if err != nil {
		return nil, err
	}
	slices.SortFunc(files, byPath)
	return files, nil
}

// files calls add for f, or for every file below it when it is a directory.
func (w *walk) files(f File, add func(File)) error {
	if !f.isDir() {
		add(f)
		return nil
	}
	entries, err := w.tree(f)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := w.files(e, add); err != nil {
			return err
		}
	}
	return nil
}

// tree reads the directories and regular files of a directory, sorted by path.
func (w *walk) tree(dir File) ([]File, error) {
	if dir.ID == emptyTree {
		return nil, nil
	}
	data, err := w.r.read(dir.ID, kindTree, w.r.lim.MaxObject)
	if err != nil {
		return nil, err
	}
	prefix := ""
	if dir.Path != "" {
		prefix = dir.Path + "/"
	}
	var entries []File
	skipped := 0
	for len(data) > 0 {
		// "100644 name", a zero byte and the 20 bytes of the id.
		head, rest, _ := bytes.Cut(data, []byte{0})
		mode, name, ok := bytes.Cut(head, []byte(" "))
		bits, err := strconv.ParseUint(string(mode[:min(len(mode), 12)]), 8, 32)
		if !ok || err != nil || len(rest) < len(ID{}) {
			return nil, fmt.Errorf("%w: tree %s", ErrCorrupt, dir.ID)
		}
		e := File{ID: ID(rest[:20]), Mode: uint32(bits)}
		data = rest[20:]
		if w.entries++; w.entries > w.r.lim.MaxFiles {
			return nil, fmt.Errorf("%w: the trees have more than %d entries", ErrBudget, w.r.lim.MaxFiles)
		}
		kind := e.Mode & modeType
		if kind == modeLink || kind == modeSub {
			continue
		}
		e.Path = prefix + string(name)
		if kind != modeFile && kind != modeDir || !usableName(string(name)) || !fits(e.Path) {
			skipped++
			continue
		}
		entries = append(entries, e)
	}
	slices.SortStableFunc(entries, byPath)
	all := len(entries)
	entries = slices.CompactFunc(entries, func(a, b File) bool { return a.Path == b.Path })
	w.r.skipped[dir.ID] = skipped + all - len(entries)
	return entries, nil
}

// usablePath tells whether a path can be the one of a file in a work tree.
func usablePath(p string) bool {
	if !fits(p) {
		return false
	}
	for name := range strings.SplitSeq(p, "/") {
		if !usableName(name) {
			return false
		}
	}
	return true
}

func fits(p string) bool { return len(p) <= maxPath && strings.Count(p, "/") <= maxDepth }

func usableName(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.EqualFold(name, ".git") &&
		!strings.Contains(name, "/") && !hasControl(name)
}

// Changes compares the regular files of two commits. The result is sorted by path. A
// file is Renamed only when its content is the same.
func (r *Repo) Changes(base, head Commit) ([]Change, error) {
	w := walk{r: r}
	var changes []Change
	err := w.compare(File{ID: base.Tree, Mode: modeDir}, File{ID: head.Tree, Mode: modeDir}, func(c Change) { changes = append(changes, c) })
	if err != nil {
		return nil, err
	}
	changes = pairRenames(changes)
	slices.SortFunc(changes, func(a, b Change) int {
		return cmp.Or(strings.Compare(a.Path, b.Path), strings.Compare(a.Status, b.Status))
	})
	return changes, nil
}

// compare walks two directories side by side and does not enter equal ones.
func (w *walk) compare(a, b File, add func(Change)) error {
	if a.ID == b.ID {
		return nil
	}
	old, err := w.tree(a)
	if err != nil {
		return err
	}
	now, err := w.tree(b)
	if err != nil {
		return err
	}
	deleted := func(f File) { add(Change{Status: Deleted, Path: f.Path, Old: f.ID}) }
	added := func(f File) { add(Change{Status: Added, Path: f.Path, New: f.ID}) }
	for len(old) > 0 || len(now) > 0 {
		order := 0
		switch {
		case len(now) == 0:
			order = -1
		case len(old) == 0:
			order = 1
		default:
			order = strings.Compare(old[0].Path, now[0].Path)
		}
		switch {
		case order < 0:
			err = w.files(old[0], deleted)
			old = old[1:]
		case order > 0:
			err = w.files(now[0], added)
			now = now[1:]
		default:
			o, n := old[0], now[0]
			old, now = old[1:], now[1:]
			switch {
			case o.isDir() && n.isDir():
				err = w.compare(o, n, add)
			case o.isDir() || n.isDir():
				if err = w.files(o, deleted); err == nil {
					err = w.files(n, added)
				}
			case o.ID != n.ID || o.Mode != n.Mode:
				add(Change{Status: Modified, Path: o.Path, Old: o.ID, New: n.ID})
			}
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// pairRenames joins a deleted and an added file with the same content, first those
// that also kept their name.
func pairRenames(changes []Change) []Change {
	type key struct {
		id   ID
		name string
	}
	for _, name := range []func(string) string{path.Base, func(string) string { return "" }} {
		deleted := map[key][]int{}
		for i, c := range changes {
			if c.Status == Deleted {
				k := key{c.Old, name(c.Path)}
				deleted[k] = append(deleted[k], i)
			}
		}
		for i, c := range changes {
			k := key{c.New, name(c.Path)}
			if from := deleted[k]; c.Status == Added && len(from) > 0 {
				old := &changes[from[0]]
				deleted[k] = from[1:]
				changes[i] = Change{Status: Renamed, Path: c.Path, OldPath: old.Path, Old: c.New, New: c.New}
				old.Status = ""
			}
		}
	}
	return slices.DeleteFunc(changes, func(c Change) bool { return c.Status == "" })
}
