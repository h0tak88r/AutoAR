package gitobj

import (
	"bytes"
	"cmp"
	"container/heap"
	"fmt"
	"slices"
	"strconv"
)

// Commit is a commit without its message and its people.
type Commit struct {
	ID, Tree ID
	Parents  []ID
	date     int64 // of the committer, in seconds
}

func (r *Repo) commit(id ID) (Commit, error) {
	data, err := r.read(id, kindCommit, r.lim.MaxObject)
	if err != nil {
		return Commit{}, err
	}
	c := Commit{ID: id}
	var ok bool
	if c.Tree, data, ok = idLine(data, "tree "); !ok {
		return Commit{}, fmt.Errorf("%w: commit %s has no tree", ErrCorrupt, id)
	}
	for {
		parent, rest, ok := idLine(data, "parent ")
		if !ok {
			break
		}
		c.Parents, data = append(c.Parents, parent), rest
	}
	// "committer Name <mail> 1700000000 +0100". A date that cannot be read is 0, as in git.
	header, _, _ := bytes.Cut(data, []byte("\n\n"))
	if _, line, ok := bytes.Cut(header, []byte("\ncommitter ")); ok {
		line, _, _ = bytes.Cut(line, []byte("\n"))
		if f := bytes.Fields(line[bytes.LastIndexByte(line, '>')+1:]); len(f) > 0 {
			c.date, _ = strconv.ParseInt(string(f[0]), 10, 64)
		}
	}
	return c, nil
}

// MergeBase finds the best common ancestor of two commits: one that is not an
// ancestor of another common ancestor. Of several the one with the latest date is
// taken, then the lowest id. It is false when there is none; in a shallow clone the
// history ends where the clone does.
func (r *Repo) MergeBase(a, b Commit) (Commit, bool, error) {
	h := &history{r: r, commits: map[ID]*Commit{a.ID: &a, b.ID: &b}}
	bases, err := h.common(a.ID, b.ID)
	if err != nil {
		return Commit{}, false, err
	}
	slices.SortFunc(bases, compareCommits)
	// Dates can be wrong, so one of them may still be an ancestor of another.
	for _, c := range bases {
		best := true
		for _, other := range bases {
			if c == other {
				continue
			}
			got, err := h.common(c.ID, other.ID)
			if err != nil {
				return Commit{}, false, err
			}
			if slices.Contains(got, c) {
				best = false
				break
			}
		}
		if best {
			return *c, true, nil
		}
	}
	return Commit{}, false, nil
}

// compareCommits puts the latest commit first.
func compareCommits(a, b *Commit) int {
	return cmp.Or(cmp.Compare(b.date, a.date), bytes.Compare(a.ID[:], b.ID[:]))
}

type history struct {
	r       *Repo
	commits map[ID]*Commit
	looked  int // also the ones that were in commits already
}

func (h *history) commit(id ID) (*Commit, error) {
	if h.looked++; h.looked > h.r.lim.MaxCommits {
		return nil, fmt.Errorf("%w: no merge base within %d commits", ErrBudget, h.r.lim.MaxCommits)
	}
	if c := h.commits[id]; c != nil {
		return c, nil
	}
	c, err := h.r.commit(id)
	if err != nil {
		return nil, err
	}
	h.commits[id] = &c
	return &c, nil
}

// The colours of a walk.
const (
	fromA  = 1 << iota // an ancestor of the first commit
	fromB              // and of the second one
	below              // an ancestor of a common ancestor, so not a best one
	queued             // in the queue
)

// queue has the latest commit first.
type queue []*Commit

func (q queue) Len() int           { return len(q) }
func (q queue) Less(i, j int) bool { return compareCommits(q[i], q[j]) < 0 }
func (q queue) Swap(i, j int)      { q[i], q[j] = q[j], q[i] }
func (q *queue) Push(c any)        { *q = append(*q, c.(*Commit)) }
func (q *queue) Pop() any {
	last := len(*q) - 1
	c := (*q)[last]
	*q = (*q)[:last]
	return c
}

// common walks back from both commits, the latest one first, and gives common
// ancestors. All the best ones are among them, whatever the dates are: a commit comes
// back into the queue when it gets a new colour, and the walk ends only when
// everything left is below a common ancestor. With wrong dates there can be others.
func (h *history) common(a, b ID) ([]*Commit, error) {
	colour := map[*Commit]int{}
	var q queue
	open := 0 // commits in the queue that are not below a common ancestor
	paint := func(c *Commit, with int) {
		was := colour[c]
		now := was | with | queued
		if now == was || was&with == with {
			return
		}
		colour[c] = now
		if was&queued == 0 {
			heap.Push(&q, c)
		}
		if was&queued != 0 && was&below == 0 {
			open--
		}
		if now&below == 0 {
			open++
		}
	}
	for i, id := range []ID{a, b} {
		c, err := h.commit(id)
		if err != nil {
			return nil, err
		}
		paint(c, []int{fromA, fromB}[i])
	}
	var found []*Commit
	for open > 0 {
		c := heap.Pop(&q).(*Commit)
		mark := colour[c]
		if mark&below == 0 {
			open--
		}
		with := mark & (fromA | fromB | below)
		if with == fromA|fromB {
			found = append(found, c)
			with |= below
		}
		colour[c] = mark &^ queued
		if h.r.shallow[c.ID] {
			continue
		}
		for _, id := range c.Parents {
			parent, err := h.commit(id)
			if err != nil {
				return nil, err
			}
			paint(parent, with)
		}
	}
	return found, nil
}
