package gitobj

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// oneCommit fills a store with a file and a commit on main.
func oneCommit(s *store) ID {
	c := s.commit(s.tree(File{"a.go", s.blob("package a\n"), 0o100644}), 100)
	s.write("refs/heads/main", c.String()+"\n")
	return c
}

func TestOpenLayouts(t *testing.T) {
	check := func(t *testing.T, s *store, want ID) {
		t.Helper()
		r := s.open(Limits{})
		c := resolve(t, r, "HEAD")
		files, err := r.Files(c)
		if c.ID != want || err != nil || len(files) != 1 || files[0].Path != "a.go" {
			t.Fatalf("commit %s, files %v, %v", c.ID, files, err)
		}
	}
	t.Run("work tree", func(t *testing.T) {
		s := newStore(t)
		check(t, s, oneCommit(s))
	})
	t.Run("bare", func(t *testing.T) {
		s := newStoreAt(t, t.TempDir(), ".")
		check(t, s, oneCommit(s))
	})
	t.Run("submodule data inside", func(t *testing.T) {
		s := newStoreAt(t, t.TempDir(), "data/module")
		id := oneCommit(s)
		s.dir = "."
		s.write(".git", "gitdir: data/x/../module\n")
		check(t, s, id)
	})
	t.Run("linked worktree inside", func(t *testing.T) {
		s := newStoreAt(t, t.TempDir(), "main/.git")
		id := oneCommit(s)
		other := s.commit(s.tree(), 200, id)
		s.write("refs/heads/main", other.String())
		s.write("refs/heads/side", id.String())
		s.write("worktrees/w/HEAD", "ref: refs/heads/side\n")
		s.write("worktrees/w/commondir", "../..\n")
		s.dir = "."
		s.write(".git", "gitdir: main/.git/worktrees/w\r\n")
		check(t, s, id)
	})
	t.Run("linked directory inside", func(t *testing.T) {
		s := newStoreAt(t, t.TempDir(), "elsewhere")
		id := oneCommit(s)
		if err := os.Symlink("elsewhere", filepath.Join(s.top, ".git")); err != nil {
			t.Skip(err)
		}
		check(t, s, id)
	})
}

func TestOpenRefuses(t *testing.T) {
	outside := newStoreAt(t, t.TempDir(), "x.git")
	oneCommit(outside)
	at := outside.path("")
	for _, c := range []struct {
		name string
		make func(s *store) // on a good repository with one commit
		err  error
		text string
	}{
		{"nothing", func(s *store) { os.RemoveAll(s.path("")) }, ErrNotRepository, ""},
		{"no objects", func(s *store) { os.RemoveAll(s.path("objects")) }, ErrNotRepository, "HEAD"},
		{"no HEAD", func(s *store) { os.Remove(s.path("HEAD")) }, ErrNotRepository, "HEAD"},
		{"file without gitdir", func(s *store) { gitFile(s, "hello") }, ErrNotRepository, "names no directory"},
		{"huge file", func(s *store) { gitFile(s, "gitdir: "+strings.Repeat("x", 2<<20)) }, ErrTooLarge, ".git"},
		{"absolute gitdir", func(s *store) { gitFile(s, "gitdir: "+filepath.ToSlash(at)) }, ErrUnsupported, "not a directory inside"},
		{"absolute gitdir that is also a relative one", func(s *store) { gitFile(s, "gitdir: /x"); s.mkdir("x/objects"); s.write("x/HEAD", "") }, ErrUnsupported, `"/x"`},
		{"gitdir outside", func(s *store) { gitFile(s, "gitdir: ../../x.git") }, ErrUnsupported, "main repository"},
		{"gitdir not there", func(s *store) { gitFile(s, "gitdir: nowhere") }, ErrUnsupported, `"nowhere"`},
		{"commondir outside", func(s *store) { s.write("commondir", "../../..") }, ErrUnsupported, "commondir"},
		{"absolute commondir", func(s *store) { s.write("commondir", filepath.ToSlash(at)) }, ErrUnsupported, "commondir"},
		{"sha256", func(s *store) { s.write("config", "[core]\n\tbare = false\n[extensions]\n\tobjectFormat = sha256\n") }, ErrUnsupported, `objectformat is "sha256"`},
		{"sha256 in one line", func(s *store) { s.write("config", "[ Extensions ] objectformat=\"SHA256\" ; new\r\n") }, ErrUnsupported, `"sha256"`},
		{"reftable", func(s *store) { s.write("config", "[extensions]\nrefstorage = reftable # x\n") }, ErrUnsupported, `refstorage is "reftable"`},
		{"huge config", func(s *store) { s.write("config", strings.Repeat("#", maxSmallFile+1)) }, ErrTooLarge, "config"},
		{"config is a directory", func(s *store) { s.mkdir("config") }, ErrCorrupt, "not a regular file"},
		{"shallow is a directory", func(s *store) { s.mkdir("shallow") }, ErrCorrupt, "not a regular file"},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newStore(t)
			oneCommit(s)
			c.make(s)
			_, err := s.tryOpen(Limits{})
			wantErr(t, err, c.err, c.text)
		})
	}
}

func gitFile(s *store, text string) {
	os.RemoveAll(s.path(""))
	s.dir = "."
	s.write(".git", text)
}

func TestOpenAcceptsOtherSettings(t *testing.T) {
	s := newStore(t)
	id := oneCommit(s)
	s.write("config", "[core]\nobjectformat = sha256\n[extensions]\nobjectformat = sha1 # the usual one\nrefstorage = files\npartialclone = origin\n"+
		"[include]\npath = /nowhere\n[extensions \"x\"]\nrefstorage = reftable\n")
	if c := resolve(t, s.open(Limits{}), "main"); c.ID != id {
		t.Fatal(c.ID)
	}
}

func TestLinksOutOfTheDirectory(t *testing.T) {
	outside := newStoreAt(t, t.TempDir(), "x.git")
	id := oneCommit(outside)
	t.Run("git directory", func(t *testing.T) {
		s := &store{t, t.TempDir(), "."}
		if err := os.Symlink(outside.path(""), s.path(".git")); err != nil {
			t.Skip(err)
		}
		_, err := s.tryOpen(Limits{})
		wantErr(t, err, ErrUnsupported, ".git cannot be followed")
	})
	t.Run("object", func(t *testing.T) {
		s := newStore(t)
		s.write("refs/heads/main", id.String())
		s.mkdir(loosePath(id)[:len("objects/00")])
		if err := os.Symlink(outside.path(loosePath(id)), s.path(loosePath(id))); err != nil {
			t.Skip(err)
		}
		if c, err := s.open(Limits{}).Resolve("main"); err == nil {
			t.Fatalf("read %v through a link that leaves the directory", c)
		}
	})
}

func TestAlternatesAreNotRead(t *testing.T) {
	other := newStoreAt(t, t.TempDir(), "other")
	id := oneCommit(other)
	s := newStoreAt(t, other.top, ".git")
	s.write("objects/info/alternates", "../../other/objects\n")
	s.write("refs/heads/main", id.String())
	_, err := s.open(Limits{}).Resolve("main")
	wantErr(t, err, ErrMissing, "alternates")
}

func TestTooManyPacks(t *testing.T) {
	s := newStore(t)
	for i := range maxPacks + 1 {
		s.write(fmt.Sprintf("objects/pack/%d.idx", i), "")
		if i > 0 {
			s.write(fmt.Sprintf("objects/pack/%d.pack", i), "")
		}
	}
	// One index has no pack, so there are 512, and none of them can be read.
	id := oneCommit(s)
	r := s.open(Limits{})
	if resolve(t, r, "main").ID != id {
		t.Fatal("wrong commit")
	}
	_, err := r.Blob(ID{1}, 0)
	wantErr(t, err, ErrMissing, "a pack was left out: broken git data: .git/objects/pack/1.idx")
	s.write("objects/pack/0.pack", "")
	_, err = s.tryOpen(Limits{})
	wantErr(t, err, ErrUnsupported, "git gc")
}

func TestClose(t *testing.T) {
	s := newStore(t)
	p := newPack()
	id := p.add(kindBlob, "x")
	s.pack("p", p, false)
	r := s.open(Limits{})
	if _, err := r.Blob(id, 0); err != nil {
		t.Fatal(err)
	}
	idx, data := r.packs[0].idx, r.packs[0].data
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	for _, f := range []*os.File{idx, data} {
		if err := f.Close(); !errors.Is(err, os.ErrClosed) {
			t.Errorf("%s is still open: %v", f.Name(), err)
		}
	}
	if _, err := r.root.Stat("."); err != nil {
		t.Errorf("the root belongs to the caller: %v", err)
	}
}

func allocated(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}
