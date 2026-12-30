package gitobj

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"testing"
)

func mergeBase(t testing.TB, r *Repo, a, b ID) (Commit, bool) {
	t.Helper()
	c, ok, err := r.MergeBase(resolve(t, r, a.String()), resolve(t, r, b.String()))
	if err != nil {
		t.Fatal(err)
	}
	return c, ok
}

func TestMergeBase(t *testing.T) {
	s := newStore(t)
	tree := s.tree()
	root := s.commit(tree, 1)
	left := s.commit(tree, 2, root)
	right := s.commit(tree, 3, root)
	cross1 := s.commit(tree, 4, left, right)
	cross2 := s.commit(tree, 5, right, left)
	merged := s.commit(tree, 6, cross1, right)
	alone := s.commit(tree, 7)
	// Two equal dates: the lowest id is taken.
	twin1, twin2 := s.commit(tree, 20, root), s.commit(tree, 20, left)
	low := twin1
	if twin2.String() < twin1.String() {
		low = twin2
	}
	r := s.open(Limits{})
	for _, c := range []struct {
		name       string
		a, b, want ID
	}{
		{"itself", left, left, left},
		{"ancestor", merged, root, root},
		{"siblings", left, right, root},
		{"criss-cross, the latest", cross1, cross2, right},
		{"merged side", merged, right, right},
		{"none", merged, alone, ID{}},
		{"equal dates", s.commit(tree, 21, twin1, twin2), s.commit(tree, 22, twin2, twin1), low},
	} {
		for _, pair := range [][2]ID{{c.a, c.b}, {c.b, c.a}} {
			got, ok := mergeBase(t, r, pair[0], pair[1])
			if got.ID != c.want || ok != (c.want != ID{}) {
				t.Errorf("%s: %s %v, want %s", c.name, got.ID, ok, c.want)
			}
		}
	}
}

// The base has a date before the one of its own ancestor.
func TestMergeBaseWithWrongDates(t *testing.T) {
	s := newStore(t)
	tree := s.tree()
	root := s.commit(tree, 1)
	old := s.commit(tree, 1000, root)
	mid := s.commit(tree, 5, old)
	base := s.commit(tree, 4, mid)
	// Both reach old directly as well, so it is found first.
	a := s.commit(tree, 2000, base, old)
	b := s.commit(tree, 2001, base, old)
	if got, _ := mergeBase(t, s.open(Limits{}), a, b); got.ID != base {
		t.Fatalf("%s, want %s", got.ID, base)
	}
}

func TestMergeBaseShallow(t *testing.T) {
	s := newStore(t)
	tree := s.tree()
	gone := ID{1}
	edge1, edge2 := s.commit(tree, 2, gone), s.commit(tree, 3, gone)
	a, b := s.commit(tree, 4, edge1), s.commit(tree, 5, edge2)
	joined := s.commit(tree, 6, a, b)
	r := s.open(Limits{})
	_, _, err := r.MergeBase(resolve(t, r, a.String()), resolve(t, r, b.String()))
	wantErr(t, err, ErrMissing, gone.String())

	s.write("shallow", edge1.String()+"\n"+edge2.String()+"\n")
	r = s.open(Limits{})
	if got, ok := mergeBase(t, r, a, b); ok {
		t.Fatalf("found %s", got.ID)
	}
	if got, _ := mergeBase(t, r, joined, b); got.ID != b {
		t.Fatalf("found %s", got.ID)
	}
	_, err = r.Resolve(a.String() + "~2")
	wantErr(t, err, ErrMissing, "shallow")
}

func TestMergeBaseLimit(t *testing.T) {
	s := newStore(t)
	tree := s.tree()
	root := s.commit(tree, 1)
	a, b := root, root
	for i := range 10 {
		a, b = s.commit(tree, int64(i+2), a), s.commit(tree, int64(i+100), b)
	}
	if got, _ := mergeBase(t, s.open(Limits{MaxCommits: 22}), a, b); got.ID != root {
		t.Fatal(got.ID)
	}
	r := s.open(Limits{MaxCommits: 21})
	_, _, err := r.MergeBase(resolve(t, r, a.String()), resolve(t, r, b.String()))
	wantErr(t, err, ErrBudget, "21 commits")
}

// Random histories, some with wrong dates, against the definition: a best common
// ancestor is a common one that is not an ancestor of another common one.
func TestPropertyMergeBase(t *testing.T) {
	rnd := rand.New(rand.NewPCG(7, 1))
	for round := range 60 {
		s := newStore(t)
		tree := s.tree()
		type node struct {
			id    ID
			date  int64
			above map[int]bool // the ancestors and itself
		}
		var nodes []node
		for i := range 25 {
			n := node{date: int64(i), above: map[int]bool{i: true}}
			if round%2 == 1 {
				n.date = rnd.Int64N(20)
			}
			var parents []ID
			for range rnd.IntN(4) {
				if i == 0 {
					break
				}
				k := max(0, i-1-rnd.IntN(6))
				parents = append(parents, nodes[k].id)
				for above := range nodes[k].above {
					n.above[above] = true
				}
			}
			n.id = s.loose(kindCommit, commitText(tree, n.date, parents...)+fmt.Sprint(i))
			nodes = append(nodes, n)
		}
		r := s.open(Limits{})
		for range 40 {
			a, b := nodes[rnd.IntN(25)], nodes[rnd.IntN(25)]
			var want *node
			for i := range nodes {
				best := a.above[i] && b.above[i]
				for j := range nodes {
					if i != j && a.above[j] && b.above[j] && nodes[j].above[i] {
						best = false
					}
				}
				n := &nodes[i]
				if best && (want == nil || n.date > want.date || n.date == want.date && n.id.String() < want.id.String()) {
					want = n
				}
			}
			got, ok := mergeBase(t, r, a.id, b.id)
			if ok != (want != nil) || ok && got.ID != want.id {
				t.Fatalf("round %d: %s %v, want %v", round, got.ID, ok, want)
			}
		}
	}
}

func TestCommitOfAnotherRepository(t *testing.T) {
	s := newStore(t)
	r := s.open(Limits{})
	c := resolve(t, r, s.commit(s.tree(), 1).String())
	_, _, err := r.MergeBase(c, Commit{ID: ID{5}, Parents: []ID{{6}}})
	if !errors.Is(err, ErrMissing) {
		t.Fatal(err)
	}
}
