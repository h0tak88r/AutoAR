package gitobj

import (
	"bytes"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// answers is what a caller asks for in TestPropertyDamage.
type answers struct {
	commit, base Commit
	files        []File
	changes      []Change
	blob         []byte
}

// ask asks for everything and gives nil for an answer that is an error.
func ask(r *Repo, main, side Commit, blob ID) (got [5]any) {
	if c, err := r.Resolve("main~1"); err == nil {
		got[0] = c
	}
	if c, ok, err := r.MergeBase(main, side); err == nil && ok {
		got[1] = c
	}
	if files, err := r.Files(main); err == nil {
		got[2] = files
	}
	if changes, err := r.Changes(side, main); err == nil {
		got[3] = changes
	}
	if data, err := r.Blob(blob, 0); err == nil {
		got[4] = data
	}
	return got
}

// Whatever is broken in the object store: the answer is the right one or an error,
// and it takes a bounded amount of memory.
func TestPropertyDamage(t *testing.T) {
	s := newStore(t)
	p := newPack()
	f1 := p.add(kindBlob, numbered(0, 400))
	f2 := p.delta(f1, numbered(3, 400), false)
	f3 := p.delta(f2, numbered(3, 390), true)
	dir := treeText(File{"x.go", f1, regular}, File{"y.go", f2, regular}, File{"z.go", f1, regular})
	d1 := p.add(kindTree, dir)
	d2 := p.delta(d1, treeText(File{"x.go", f3, regular}, File{"y.go", f2, regular}, File{"z.go", f1, regular}), true)
	t1 := p.add(kindTree, treeText(File{"a", d1, modeDir}, File{"b", f1, regular}))
	t2 := p.add(kindTree, treeText(File{"a", d2, modeDir}, File{"c", f1, program}))
	root := p.add(kindCommit, commitText(t1, 1))
	mid := p.delta(root, commitText(t1, 2, root), false)
	main := p.delta(mid, commitText(t2, 3, mid), true)
	side := s.commit(s.loose(kindTree, treeText(File{"a", d1, modeDir}, File{"e", f2, regular})), 4, root)
	s.pack("p", p, false)
	s.write("refs/heads/main", main.String())

	r := s.open(Limits{})
	mainCommit, sideCommit := resolve(t, r, "main"), resolve(t, r, side.String())
	want := ask(r, mainCommit, sideCommit, f3)
	for i, v := range want {
		if v == nil {
			t.Fatalf("no answer %d", i)
		}
	}
	if changes := want[3].([]Change); len(changes) != 3 {
		t.Fatal(changes)
	}
	if !bytes.Equal(want[4].([]byte), []byte(numbered(3, 390))) {
		t.Fatal("wrong content")
	}

	var files []string
	filepath.WalkDir(s.path("objects"), func(name string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			files = append(files, name)
		}
		return err
	})
	if len(files) != 4 {
		t.Fatal(files)
	}
	rnd := rand.New(rand.NewPCG(11, 4))
	answered, failed := 0, 0
	for round := range 3000 {
		name := files[round%len(files)]
		good, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		bad := bytes.Clone(good)
		for range 1 + rnd.IntN(3) {
			bad[rnd.IntN(len(bad))] ^= byte(1 + rnd.IntN(255))
		}
		if rnd.IntN(8) == 0 {
			bad = bad[:rnd.IntN(len(bad))]
		}
		if err := os.WriteFile(name, bad, 0o644); err != nil {
			t.Fatal(err)
		}
		n := allocated(func() {
			r, closeRepo := s.openCloser(Limits{MaxObject: 1 << 20, MaxTotal: 8 << 20})
			defer closeRepo()
			got := ask(r, mainCommit, sideCommit, f3)
			for i, v := range got {
				if v == nil {
					failed++
				} else if answered++; !reflect.DeepEqual(v, want[i]) {
					t.Errorf("round %d: answer %d is wrong: %.300v", round, i, v)
				}
			}
		})
		if n > 16<<20 {
			t.Errorf("round %d: %d bytes allocated", round, n)
		}
		if err := os.WriteFile(name, good, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if answered < 1000 || failed < 1000 {
		t.Errorf("%d answers and %d errors: the damage says little", answered, failed)
	}
}
