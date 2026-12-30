package gitobj

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

const (
	regular = 0o100644
	program = 0o100755
)

func paths(files []File) string {
	var out []string
	for _, f := range files {
		out = append(out, f.Path)
	}
	return strings.Join(out, " ")
}

func TestFiles(t *testing.T) {
	s := newStore(t)
	a, b := s.blob("a"), s.blob("b")
	sub := s.tree(File{"x.go", a, regular})
	c := s.commit(s.tree(
		File{"lib-x", a, regular},
		File{"lib", sub, modeDir}, // git puts it here, as if it were lib/
		File{"lib0", b, program},
		File{"link", a, modeLink},
		File{"module", a, modeSub},
		File{"old", a, 0o100664},
		File{"empty", emptyTree, modeDir}, // git does not always store this one
		File{"caf\xe9 \xc3\xa9", b, regular},
	), 1)
	r := s.open(Limits{})
	files, err := r.Files(resolve(t, r, c.String()))
	want := []File{{"caf\xe9 \xc3\xa9", b, regular}, {"lib-x", a, regular}, {"lib/x.go", a, regular}, {"lib0", b, program}, {"old", a, 0o100664}}
	if err != nil || !reflect.DeepEqual(files, want) || r.Skipped() != 0 {
		t.Fatalf("%v, %v, %d skipped", files, err, r.Skipped())
	}
	if files, err := r.Files(Commit{Tree: emptyTree}); err != nil || len(files) != 0 {
		t.Fatal(files, err)
	}
}

func TestFilesLeavesOutUnusableNames(t *testing.T) {
	s := newStore(t)
	a := s.blob("a")
	inner := s.tree(File{"config", a, regular})
	long := strings.Repeat("n", maxPath-2)
	deep := s.tree(File{long, a, regular}, File{long + "n", a, regular})
	top := s.tree(
		File{"ok", a, regular},
		File{"d", deep, modeDir},
		File{"..", inner, modeDir}, File{".", inner, modeDir}, File{".git", inner, modeDir}, File{".GiT", inner, modeDir},
		File{"", a, regular}, File{"a/b", a, regular}, File{"a\nb", a, regular}, File{"a\x7f", a, regular},
		File{"pipe", a, 0o010644}, File{"zero", a, 0},
		File{"ok", inner, modeDir}, // the same name again
		File{".gitignore", a, regular}, File{"..x", a, regular},
	)
	r := s.open(Limits{})
	for range 2 {
		files, err := r.Files(Commit{Tree: top})
		if err != nil || paths(files) != "..x .gitignore d/"+long+" ok" {
			t.Fatalf("%.200s, %v", paths(files), err)
		}
		if r.Skipped() != 12 {
			t.Fatalf("%d skipped", r.Skipped())
		}
	}
}

func TestFilesDepth(t *testing.T) {
	s := newStore(t)
	a := s.blob("a")
	id := s.tree(File{"f", a, regular})
	for range maxDepth {
		id = s.tree(File{"d", id, modeDir})
	}
	r := s.open(Limits{})
	files, err := r.Files(Commit{Tree: id})
	if err != nil || len(files) != 1 || strings.Count(files[0].Path, "/") != 100 || r.Skipped() != 0 {
		t.Fatal(files, err, r.Skipped())
	}
	files, err = r.Files(Commit{Tree: s.tree(File{"d", id, modeDir})})
	if err != nil || len(files) != 0 || r.Skipped() != 1 {
		t.Fatal(files, err, r.Skipped())
	}
}

func TestFilesLimits(t *testing.T) {
	s := newStore(t)
	a := s.blob("a")
	// Each level has the one below ten times: 10^8 files in nine small trees.
	id := s.tree(File{"f", a, regular})
	for range 8 {
		var level []File
		for i := range 10 {
			level = append(level, File{fmt.Sprint(i), id, modeDir})
		}
		id = s.tree(level...)
	}
	_, err := s.open(Limits{MaxFiles: 1000}).Files(Commit{Tree: id})
	wantErr(t, err, ErrBudget, "more than 1000 entries")

	three := s.tree(File{"a", a, regular}, File{"b", a, regular}, File{"l", a, modeLink})
	if _, err := s.open(Limits{MaxFiles: 3}).Files(Commit{Tree: three}); err != nil {
		t.Fatal(err)
	}
	_, err = s.open(Limits{MaxFiles: 2}).Files(Commit{Tree: three})
	wantErr(t, err, ErrBudget, "more than 2 entries")
	_, err = s.open(Limits{MaxFiles: 5}).Changes(Commit{Tree: three}, Commit{Tree: s.tree(File{"a", a, program}, File{"b", a, program}, File{"c", a, program})})
	wantErr(t, err, ErrBudget, "more than 5 entries")
}

func TestBrokenTrees(t *testing.T) {
	s := newStore(t)
	good := treeText(File{"a", s.blob("a"), regular})
	r := s.open(Limits{})
	for _, text := range []string{good[:len(good)-1], good + "100644 b", "100644\x00" + good, "x" + good, " a\x00" + good, "77777777777 a\x00" + good} {
		_, err := r.Files(Commit{Tree: s.loose(kindTree, text)})
		wantErr(t, err, ErrCorrupt, "tree ")
	}
	_, err := r.Files(Commit{Tree: ID{9}})
	wantErr(t, err, ErrMissing, "09000000")
	_, err = r.Files(Commit{Tree: s.tree(File{"d", ID{9}, modeDir})})
	wantErr(t, err, ErrMissing, "09000000")
	_, err = r.Files(Commit{Tree: s.tree(File{"d", s.blob("a"), modeDir})})
	wantErr(t, err, ErrCorrupt, "is a blob, not a tree")
	for _, pair := range [][2]Commit{{{Tree: ID{9}}, {Tree: s.tree()}}, {{Tree: s.tree()}, {Tree: ID{9}}}} {
		_, err = r.Changes(pair[0], pair[1])
		wantErr(t, err, ErrMissing, "09000000")
	}
}

func TestChanges(t *testing.T) {
	s := newStore(t)
	id := map[string]ID{}
	for _, text := range []string{"1", "2", "3", "4", "5"} {
		id[text] = s.blob(text)
	}
	same := ID{0xee} // not in the repository: an equal directory is not read
	old := s.tree(
		File{"same", same, modeDir},
		File{"dir", s.tree(File{"gone", id["1"], regular}, File{"kept", id["2"], regular}, File{"edit", id["3"], regular}), modeDir},
		File{"mode", id["1"], regular},
		File{"was-dir", s.tree(File{"x", id["4"], regular}), modeDir},
		File{"was-file", id["1"], regular},
		File{"was-link", id["1"], modeLink},
		File{"z-gone", id["5"], regular},
	)
	now := s.tree(
		File{"a-new", id["1"], regular},
		File{"dir", s.tree(File{"kept", id["2"], regular}, File{"edit", id["4"], regular}), modeDir},
		File{"mode", id["1"], program},
		File{"same", same, modeDir},
		File{"was-dir", id["3"], regular},
		File{"was-file", s.tree(File{"y", id["2"], regular}), modeDir},
		File{"was-link", id["2"], regular},
	)
	r := s.open(Limits{})
	got, err := r.Changes(Commit{Tree: old}, Commit{Tree: now})
	want := []Change{
		{Renamed, "a-new", "dir/gone", id["1"], id["1"]}, // both deleted files have the content, the first path is taken
		{Modified, "dir/edit", "", id["3"], id["4"]},
		{Modified, "mode", "", id["1"], id["1"]},
		{Added, "was-dir", "", ID{}, id["3"]},
		{Deleted, "was-dir/x", "", id["4"], ID{}},
		{Deleted, "was-file", "", id["1"], ID{}},
		{Added, "was-file/y", "", ID{}, id["2"]},
		{Added, "was-link", "", ID{}, id["2"]},
		{Deleted, "z-gone", "", id["5"], ID{}},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("%v\n%v", err, got)
	}
	if got, err := r.Changes(Commit{Tree: old}, Commit{Tree: old}); err != nil || len(got) != 0 {
		t.Fatal(got, err)
	}
	if got, err := r.Changes(Commit{Tree: emptyTree}, Commit{Tree: s.tree(File{"a", id["1"], regular})}); err != nil ||
		!reflect.DeepEqual(got, []Change{{Added, "a", "", ID{}, id["1"]}}) {
		t.Fatal(got, err)
	}
}

func TestRenamesPreferTheSameName(t *testing.T) {
	s := newStore(t)
	a := s.blob("a")
	old := s.tree(File{"1", a, regular}, File{"b", s.tree(File{"x", a, regular}), modeDir}, File{"c", a, regular})
	now := s.tree(File{"m", a, regular}, File{"n", s.tree(File{"x", a, program}), modeDir})
	got, err := s.open(Limits{}).Changes(Commit{Tree: old}, Commit{Tree: now})
	want := []Change{{Deleted, "c", "", a, ID{}}, {Renamed, "m", "1", a, a}, {Renamed, "n/x", "b/x", a, a}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("%v\n%v", err, got)
	}
}

// Many files with one content must not be compared in pairs.
func TestRenamesOfEqualFiles(t *testing.T) {
	const n = 60_000
	changes := make([]Change, 0, 2*n)
	for i := range n {
		changes = append(changes, Change{Status: Deleted, Path: fmt.Sprintf("a/%d", i)}, Change{Status: Added, Path: fmt.Sprintf("b/x%d", i)})
	}
	if got := pairRenames(changes); len(got) != n || got[n-1].OldPath != fmt.Sprintf("a/%d", n-1) {
		t.Fatal(len(got), got[len(got)-1])
	}
}
