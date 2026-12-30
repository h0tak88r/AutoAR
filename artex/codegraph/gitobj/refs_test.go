package gitobj

import (
	"fmt"
	"strings"
	"testing"
)

func TestResolve(t *testing.T) {
	s := newStore(t)
	blob := s.blob("x")
	tree := s.tree(File{"a", blob, 0o100644})
	var ids []ID
	for i := range 6 {
		ids = append(ids, s.commit(tree, int64(i)))
	}
	child := s.commit(tree, 10, ids[0], ids[1])
	top := s.commit(tree, 11, child)
	tag := s.tag(ids[2], kindCommit)
	tags := s.tag(tag, kindTag)
	s.write("refs/heads/main", top.String()+"\n")
	s.write("refs/heads/both", ids[3].String())
	s.write("refs/tags/both", ids[4].String())
	s.write("refs/tags/v1", tags.String()+"\n")
	s.write("refs/tags/tree", tree.String())
	s.write("refs/heads/feature/x", ids[3].String())
	s.write("refs/remotes/origin/HEAD", "ref: refs/remotes/origin/dev\n")
	s.write("refs/heads/moved", ids[5].String())
	s.write("refs/heads/broken", "")
	s.write("refs/heads/long", ids[5].String()+"0")
	s.write("refs/heads/out", "ref: refs/../../secret\n")
	s.write("refs/heads/top", "ref: HEAD\n")
	s.write("refs/heads/loop", "ref: refs/heads/loop\n")
	s.write("refs/heads/dangling", "ref: refs/heads/none\n")
	s.write("refs/heads/s0", ids[0].String())
	for i := range 6 {
		s.write(fmt.Sprintf("refs/heads/s%d", i+1), fmt.Sprintf("ref: refs/heads/s%d\n", i))
	}
	s.write("FETCH_HEAD", ids[1].String()+"\tnot-for-merge\tbranch 'x' of example.test\n")
	s.write("packed-refs", "# pack-refs with: peeled fully-peeled sorted \n"+
		ids[1].String()+" refs/heads/moved\n"+
		ids[1].String()+" refs/heads/feature\n"+
		"zz"+ids[1].String()[2:]+" refs/heads/odd\n"+
		"00"+ids[1].String()+" refs/heads/wide\n"+
		ids[1].String()+" refs/remotes/origin/dev\n"+
		tag.String()+" refs/tags/old\n^"+ids[2].String()+"\n"+
		ids[5].String()+" refs/tags/last") // no line break at the end
	r := s.open(Limits{MaxCommits: 40})
	for rev, want := range map[string]ID{
		"HEAD": top, "@": top, "main": top, "heads/main": top, "refs/heads/main": top,
		"both": ids[4], "heads/both": ids[3],
		"v1": ids[2], "tags/v1": ids[2], "v1^{commit}": ids[2], "old": ids[2], "last": ids[5],
		"feature": ids[1], "feature/x": ids[3], // the first one is a directory among the loose refs
		"moved":  ids[5], // the loose one wins
		"origin": ids[1], "origin/dev": ids[1], "refs/remotes/origin/dev": ids[1],
		"FETCH_HEAD": ids[1], "s5": ids[0],
		top.String(): top, strings.ToUpper(top.String()): top, tag.String(): ids[2],
		"HEAD~": child, "HEAD^": child, "HEAD~1": child, "HEAD~0": top, "HEAD^0": top,
		"HEAD~2": ids[0], "HEAD^^": ids[0], "HEAD^^2": ids[1], "HEAD~1^2": ids[1], "HEAD~1^{commit}^2~0": ids[1],
	} {
		if c := resolve(t, r, rev); c.ID != want || c.Tree != tree {
			t.Errorf("%s: %s, want %s", rev, c.ID, want)
		}
	}
	for _, c := range []struct {
		rev  string
		err  error
		text string
	}{
		{"none", ErrUnknownRevision, `"none"`},
		{"", ErrUnknownRevision, ""},
		{"~1", ErrUnknownRevision, ""},
		{"dangling", ErrUnknownRevision, ""},
		{"odd", ErrUnknownRevision, ""},
		{"wide", ErrUnknownRevision, ""},
		{"tree", ErrUnknownRevision, "is a tree, not a commit"},
		{blob.String(), ErrUnknownRevision, "is a blob, not a commit"},
		{strings.Repeat("0", 40), ErrMissing, strings.Repeat("0", 40)},
		{"HEAD^2", ErrUnknownRevision, "has 1 parents"},
		{"HEAD~3", ErrUnknownRevision, "has 0 parents"},
		{"HEAD^{tree}", ErrUnknownRevision, "cannot read"},
		{"HEAD~x", ErrUnknownRevision, "cannot read"},
		{"HEAD~1:a", ErrUnknownRevision, "cannot read"},
		{"HEAD~99999999999999999999", ErrUnknownRevision, "cannot read"},
		{"broken", ErrCorrupt, "has no id"},
		{"long", ErrCorrupt, "has no id"},
		{"out", ErrCorrupt, "symbolic ref"},
		{"top", ErrCorrupt, "symbolic ref"},
		{"loop", ErrCorrupt, "in a row"},
		{"s6", ErrCorrupt, "in a row"},
		{"config", ErrUnknownRevision, ""},
		{"-n", ErrUnknownRevision, "is not a name"},
		{"../HEAD", ErrUnknownRevision, "is not a name"},
		{"a..b", ErrUnknownRevision, "is not a name"},
		{"./main", ErrUnknownRevision, "is not a name"},
		{"/main", ErrUnknownRevision, "is not a name"},
		{"heads//main", ErrUnknownRevision, "is not a name"},
		{"main/", ErrUnknownRevision, "is not a name"},
		{"heads\\main", ErrUnknownRevision, "is not a name"},
		{"HEAD:a", ErrUnknownRevision, "is not a name"},
		{"HEAD@{1}", ErrUnknownRevision, "is not a name"},
		{"ma*n", ErrUnknownRevision, "is not a name"},
		{"ma in", ErrUnknownRevision, "is not a name"},
		{"ma\x00in", ErrUnknownRevision, "is not a name"},
		{"ma\x7fin", ErrUnknownRevision, "is not a name"},
		{"refs/heads/main\n", ErrUnknownRevision, "is not a name"},
		{strings.Repeat("a", 257), ErrUnknownRevision, "longer than 256"},
	} {
		_, err := r.Resolve(c.rev)
		if err == nil {
			t.Errorf("%q: no error", c.rev)
			continue
		}
		t.Run(fmt.Sprintf("%.20q", c.rev), func(t *testing.T) { wantErr(t, err, c.err, c.text) })
	}
}

func TestResolveCountsItsSteps(t *testing.T) {
	s := newStore(t)
	c := s.commit(s.tree(), 1)
	for i := range 20 {
		c = s.commit(s.tree(), int64(i), c)
	}
	s.write("refs/heads/main", c.String())
	r := s.open(Limits{MaxCommits: 10})
	resolve(t, r, "main~5~5")
	_, err := r.Resolve("main~5~6")
	wantErr(t, err, ErrBudget, "more than 10 commits")
}

func TestResolveNestedTags(t *testing.T) {
	s := newStore(t)
	c := s.commit(s.tree(), 1)
	last := s.tag(c, kindCommit)
	for range maxTags - 2 {
		last = s.tag(last, kindTag)
	}
	r := s.open(Limits{})
	resolve(t, r, last.String())
	_, err := r.Resolve(s.tag(s.tag(last, kindTag), kindTag).String())
	wantErr(t, err, ErrCorrupt, "tags in a row")
	_, err = r.Resolve(s.loose(kindTag, "type commit\n").String())
	wantErr(t, err, ErrCorrupt, "names no object")
}

func TestResolveShortID(t *testing.T) {
	s := newStore(t)
	tree := s.tree()
	c := s.commit(tree, 1)
	s.write("refs/heads/"+c.String()[:5], s.commit(tree, 2).String())

	// Other objects that begin like the commit. Their content does not matter here.
	p := newPack()
	put := func(name string, k kind) ID {
		id, ok := parseID([]byte(name + strings.Repeat("7", 40-len(name))))
		if !ok {
			t.Fatal(name)
		}
		p.raw(id, k, 0, nil, deflate(nil))
		return id
	}
	digits := c.String()
	other := func(n int) string { return digits[:n] + map[bool]string{true: "1", false: "0"}[digits[n] == '0'] }
	put(other(8), kindBlob)
	put(other(6), kindCommit)
	put("0123", kindBlob)
	put("01230", kindTree)
	inPack := p.add(kindCommit, commitText(tree, 3))
	for i := range maxShort + 1 {
		put(fmt.Sprintf("ffff%02x", i), kindBlob)
	}
	s.pack("p", p, false)
	r := s.open(Limits{})
	for rev, want := range map[string]ID{
		digits[:7]: c, digits[:39]: c, strings.ToUpper(digits[:9]) + "^0": c,
		digits[:8]:           c, // the blob is no commit
		inPack.String()[:12]: inPack,
	} {
		if got := resolve(t, r, rev); got.ID != want {
			t.Errorf("%s: %s, want %s", rev, got.ID, want)
		}
	}
	if got := resolve(t, r, digits[:5]); got.ID == c {
		t.Error("a branch comes before a short id")
	}
	_, err := r.Resolve(digits[:6])
	wantErr(t, err, ErrAmbiguous, "3 objects begin with "+digits[:6])
	_, err = r.Resolve("0123")
	wantErr(t, err, ErrAmbiguous, "2 objects")
	_, err = r.Resolve("ffff")
	wantErr(t, err, ErrAmbiguous, "more than 32")
	_, err = r.Resolve("01230777")
	wantErr(t, err, ErrUnknownRevision, "is a tree")
	_, err = r.Resolve(digits[:3])
	wantErr(t, err, ErrUnknownRevision, digits[:3])
	_, err = r.Resolve("eeeeeee")
	wantErr(t, err, ErrUnknownRevision, "eeeeeee")
}

func TestBrokenCommits(t *testing.T) {
	s := newStore(t)
	tree := s.tree()
	r := s.open(Limits{})
	for _, text := range []string{"", "parent " + tree.String() + "\n", "tree 12\n", "tree " + tree.String() + "0\n"} {
		_, err := r.Resolve(s.loose(kindCommit, text).String())
		wantErr(t, err, ErrCorrupt, "has no tree")
	}
	for text, date := range map[string]int64{
		"\ncommitter A <a> 12 +0000\n\n": 12, "\ncommitter A <a> x +0000\n": 0, "\ncommitter A": 0, "": 0, "\ncommitter A <a>": 0,
		"\n\ncommitter A <a> 12 +0000\n": 0,
	} {
		if c := resolve(t, r, s.loose(kindCommit, "tree "+tree.String()+"\nauthor x"+text).String()); c.date != date {
			t.Errorf("%q: date %d", text, c.date)
		}
	}
}
