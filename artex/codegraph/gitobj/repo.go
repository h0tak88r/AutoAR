// Package gitobj reads the commits, trees and files of a git repository from its
// object store. It runs no program, follows nothing outside the directory it was
// given, and bounds everything it reads. The repository is untrusted.
package gitobj

import (
	"bufio"
	"cmp"
	"container/list"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"syscall"
	"time"
)

// What a caller can tell apart with errors.Is.
var (
	ErrNotRepository   = errors.New("not a git repository")
	ErrUnsupported     = errors.New("unsupported git repository")
	ErrUnknownRevision = errors.New("unknown revision")
	ErrAmbiguous       = errors.New("ambiguous short id")
	ErrMissing         = errors.New("object is not in the repository (a shallow or partial clone?)")
	ErrTooLarge        = errors.New("over the size limit")
	ErrBudget          = errors.New("budget used up")
	ErrCorrupt         = errors.New("broken git data")
)

const (
	maxSmallFile = 1 << 20  // .git, commondir, config
	maxListFile  = 64 << 20 // packed-refs, shallow
	maxPacks     = 512      // each one holds two open files
)

// ID is the SHA-1 name of an object.
type ID [20]byte

func (id ID) String() string { return hex.EncodeToString(id[:]) }

func parseID(s []byte) (id ID, ok bool) {
	if len(s) != 2*len(id) {
		return id, false
	}
	_, err := hex.Decode(id[:], s)
	return id, err == nil
}

// Limits bound what one Repo reads. A field that is zero gets its default. They do not
// bound the time: many small objects can have long chains of deltas, so an untrusted
// repository needs a Deadline.
type Limits struct {
	MaxObject  int64     // bytes of one inflated object, default 32 MiB
	MaxTotal   int64     // all inflated bytes of one Repo, default 1 GiB
	MaxCommits int       // commits looked at for a merge base or by the steps of a revision, default 50000
	MaxFiles   int       // entries of one tree walk, default 200000
	Deadline   time.Time // zero: none
}

// Repo is an opened repository. It is not safe for concurrent use, and it starts
// no goroutine: a caller may have bound its thread to another user id.
type Repo struct {
	root *os.Root
	lim  Limits
	used int64 // inflated bytes so far

	dir    string // of HEAD
	common string // of the objects and the refs; another one in a linked worktree

	shallow    map[ID]bool // commits whose parents were not fetched
	alternates bool        // some objects are in another repository, which is not read
	packedRefs []byte      // nil until it is read
	packs      []*pack     // the one of the last hit comes first
	badPack    error       // the first pack that could not be opened

	inflater io.ReadCloser // the one zlib reader, used again for every object
	buffer   *bufio.Reader
	bases    map[place]*list.Element
	recent   *list.List // of *object, the last used one first
	baseSize int

	skipped map[ID]int // tree -> entries that were left out
}

// Open opens the repository whose work tree is root, or a bare one. The data of a
// linked worktree or a submodule is read only when it lies inside root. root stays
// open when the Repo is closed.
func Open(root *os.Root, lim Limits) (*Repo, error) {
	lim.MaxObject = cmp.Or(lim.MaxObject, 32<<20)
	lim.MaxTotal = cmp.Or(lim.MaxTotal, 1<<30)
	lim.MaxCommits = cmp.Or(lim.MaxCommits, 50_000)
	lim.MaxFiles = cmp.Or(lim.MaxFiles, 200_000)
	r := &Repo{root: root, lim: lim, bases: map[place]*list.Element{}, recent: list.New(), skipped: map[ID]int{}}
	for _, step := range []func() error{r.locate, r.checkConfig, r.readShallow, r.openPacks} {
		if err := step(); err != nil {
			r.Close()
			return nil, err
		}
	}
	return r, nil
}

// Close closes the files of the repository.
func (r *Repo) Close() error {
	var errs []error
	for _, p := range r.packs {
		errs = append(errs, p.close())
	}
	r.packs = nil
	return errors.Join(errs...)
}

// Skipped counts the entries that were left out of the trees read so far, because
// their name cannot be the one of a file in a work tree, or their path is too long
// or too deep. Symbolic links and submodules are left out too, but not counted.
func (r *Repo) Skipped() int {
	n := 0
	for _, k := range r.skipped {
		n += k
	}
	return n
}

// locate finds the directories of the repository.
func (r *Repo) locate() error {
	info, err := r.root.Stat(".git")
	switch {
	case errors.Is(err, fs.ErrNotExist):
		r.dir = "."
	case err != nil:
		return fmt.Errorf("%w: .git cannot be followed inside this directory: %v", ErrUnsupported, err)
	case info.IsDir():
		r.dir = ".git"
	default:
		text, err := r.readFile(".git", maxSmallFile)
		if err != nil {
			return err
		}
		to, ok := strings.CutPrefix(string(text), "gitdir:")
		if !ok {
			return fmt.Errorf("%w: the file .git names no directory", ErrNotRepository)
		}
		if r.dir, err = r.inside(".git", ".", to); err != nil {
			return err
		}
	}
	r.common = r.dir
	text, err := r.readFile(path.Join(r.dir, "commondir"), maxSmallFile)
	if err == nil {
		r.common, err = r.inside("commondir", r.dir, string(text))
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	_, err = r.root.Stat(path.Join(r.dir, "HEAD"))
	if !r.isDir(path.Join(r.common, "objects")) || err != nil {
		return fmt.Errorf("%w: HEAD or the directory of the objects is not there", ErrNotRepository)
	}
	_, err = r.root.Lstat(path.Join(r.common, "objects/info/alternates"))
	r.alternates = err == nil
	return nil
}

// inside resolves the place that a file of the repository names, relative to dir.
func (r *Repo) inside(file, dir, to string) (string, error) {
	to = strings.TrimSpace(to)
	p := path.Join(dir, to) // when it leads out, the root refuses it
	if path.IsAbs(to) || !r.isDir(p) {
		return "", fmt.Errorf("%w: %s leads to %.200q, which is not a directory inside this one; use the main repository or a complete clone",
			ErrUnsupported, file, to)
	}
	return p, nil
}

func (r *Repo) isDir(name string) bool {
	info, err := r.root.Stat(name)
	return err == nil && info.IsDir()
}

// open opens a file or a directory without waiting for the writer of a named pipe.
func (r *Repo) open(name string) (*os.File, error) {
	return r.root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}

// openFile opens a regular file and gives its size.
func (r *Repo) openFile(name string) (*os.File, int64, error) {
	f, err := r.open(name)
	if err != nil {
		return nil, 0, err
	}
	info, err := f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = fmt.Errorf("%w: %s is not a regular file", ErrCorrupt, name)
	}
	if err != nil {
		f.Close()
		return nil, 0, err
	}
	return f, info.Size(), nil
}

// readFile reads a complete file of at most limit bytes.
func (r *Repo) readFile(name string, limit int64) ([]byte, error) {
	f, _, err := r.openFile(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(data)) > limit {
		err = fmt.Errorf("%w: %s has more than %d bytes", ErrTooLarge, name, limit)
	}
	return data, err
}

// eachName calls f with every name in a directory. A directory that is not there
// has none.
func (r *Repo) eachName(dir string, f func(name string) error) error {
	d, err := r.open(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer d.Close()
	for {
		names, err := d.Readdirnames(1024)
		for _, name := range names {
			if err := f(name); err != nil {
				return err
			}
		}
		if err == io.EOF {
			return nil
		}
		if err == nil {
			err = r.spend(0)
		}
		if err != nil {
			return err
		}
	}
}

// spend takes n bytes off the budget.
func (r *Repo) spend(n int64) error {
	r.used += n
	if r.used > r.lim.MaxTotal {
		return fmt.Errorf("%w: more than %d bytes of objects", ErrBudget, r.lim.MaxTotal)
	}
	if !r.lim.Deadline.IsZero() && time.Now().After(r.lim.Deadline) {
		return fmt.Errorf("%w: out of time", ErrBudget)
	}
	return nil
}

// checkConfig refuses the formats that this package cannot read. It looks at two
// keys of the configuration and follows no include.
func (r *Repo) checkConfig() error {
	data, err := r.readFile(path.Join(r.common, "config"), maxSmallFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	section := ""
	for line := range strings.Lines(string(data)) {
		line = strings.TrimSpace(line)
		if head, rest, ok := strings.Cut(line, "]"); ok && line[0] == '[' {
			section, line = strings.TrimSpace(head[1:]), rest
		}
		if !strings.EqualFold(section, "extensions") {
			continue
		}
		key, value, _ := strings.Cut(line, "=")
		if i := strings.IndexAny(value, "#;"); i >= 0 {
			value = value[:i]
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.ToLower(strings.Trim(value, " \t\""))
		if key == "objectformat" && value != "sha1" || key == "refstorage" && value != "files" {
			return fmt.Errorf("%w: extensions.%s is %.40q", ErrUnsupported, key, value)
		}
	}
	return nil
}

func (r *Repo) readShallow() error {
	data, err := r.readFile(path.Join(r.common, "shallow"), maxListFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	r.shallow = map[ID]bool{}
	for line := range strings.Lines(string(data)) {
		if id, ok := parseID([]byte(strings.TrimSpace(line))); ok {
			r.shallow[id] = true
		}
	}
	return nil
}

// openPacks opens the index of every pack. One that cannot be read is left out, as
// git does it; an object that is missing then says so.
func (r *Repo) openPacks() error {
	dir := path.Join(r.common, "objects/pack")
	var names []string
	err := r.eachName(dir, func(name string) error {
		base, ok := strings.CutSuffix(name, ".idx")
		if !ok {
			return nil
		}
		// An index can outlive its pack.
		if _, err := r.root.Stat(path.Join(dir, base+".pack")); errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if len(names) == maxPacks {
			return fmt.Errorf("%w: more than %d packs; run git gc in it", ErrUnsupported, maxPacks)
		}
		names = append(names, path.Join(dir, base))
		return nil
	})
	if err != nil {
		return err
	}
	slices.Sort(names)
	for _, name := range names {
		p, err := r.openPack(name)
		if err == nil {
			r.packs = append(r.packs, p)
		} else if r.badPack == nil {
			r.badPack = err
		}
	}
	return nil
}
