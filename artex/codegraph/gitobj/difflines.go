package gitobj

import "bytes"

// The search for a shortest edit takes at most the product of the two in steps, and
// memory for half the square of maxEdits.
const (
	maxDiffLines = 1 << 18 // lines of both sides that are compared one by one
	maxEdits     = 4000    // removed and added lines, without those that only one side has
)

// Hunk is a changed range as in "@@ -a,b +c,d @@" of git diff -U0: lines count from 1,
// and a side without a line has the number of the line before the change.
type Hunk struct {
	OldStart, OldLines int
	NewStart, NewLines int
}

func newHunk(oldBefore, oldLines, newBefore, newLines int) Hunk {
	h := Hunk{oldBefore, oldLines, newBefore, newLines}
	if oldLines > 0 {
		h.OldStart++
	}
	if newLines > 0 {
		h.NewStart++
	}
	return h
}

// DiffLines compares two files line by line. A last line without a line break is
// another one than the same line with it. The hunks lead from old to new, but they
// need not be the ones of git. When the files differ too much, one hunk covers
// everything between the first and the last change.
func DiffLines(old, new []byte) []Hunk {
	if bytes.Equal(old, new) {
		return nil
	}
	same := commonLines(old, new)
	before := bytes.Count(old[:same], []byte("\n"))
	old, new = old[same:], new[same:]
	tail := commonTail(old, new)
	old, new = old[:len(old)-tail], new[:len(new)-tail]

	n, m := countLines(old), countLines(new)
	removed, added := make([]bool, n), make([]bool, m)
	if n+m > maxDiffLines || !compareLines(old, new, removed, added) {
		return []Hunk{newHunk(before, n, before, m)}
	}
	var hunks []Hunk
	for i, j := 0, 0; i < n || j < m; {
		i0, j0 := i, j
		for i < n && removed[i] {
			i++
		}
		for j < m && added[j] {
			j++
		}
		if i == i0 && j == j0 {
			i, j = i+1, j+1 // the same line on both sides
			continue
		}
		hunks = append(hunks, newHunk(before+i0, i-i0, before+j0, j-j0))
	}
	return hunks
}

func countLines(text []byte) int {
	n := bytes.Count(text, []byte("\n"))
	if len(text) > 0 && text[len(text)-1] != '\n' {
		n++
	}
	return n
}

// commonLines gives the size of the lines that both files begin with.
func commonLines(a, b []byte) int {
	n := 0
	for n < len(a) && n < len(b) && a[n] == b[n] {
		n++
	}
	return bytes.LastIndexByte(a[:n], '\n') + 1
}

// commonTail gives the size of the lines that both files end with.
func commonTail(a, b []byte) int {
	n := 0
	for n < len(a) && n < len(b) && a[len(a)-1-n] == b[len(b)-1-n] {
		n++
	}
	if startsLine(a, len(a)-n) && startsLine(b, len(b)-n) {
		return n
	}
	tail := a[len(a)-n:]
	i := bytes.IndexByte(tail, '\n')
	if i < 0 {
		return 0
	}
	return len(tail) - i - 1
}

func startsLine(text []byte, at int) bool { return at == 0 || text[at-1] == '\n' }

// compareLines marks the lines that only one side has. It is false when that takes
// too long.
func compareLines(old, new []byte, removed, added []bool) bool {
	numbers := map[string]int32{} // equal lines have the same number
	split := func(text []byte) []int32 {
		var lines []int32
		for line := range bytes.Lines(text) {
			k, ok := numbers[string(line)]
			if !ok {
				k = int32(len(numbers))
				numbers[string(line)] = k
			}
			lines = append(lines, k)
		}
		return lines
	}
	a, b := split(old), split(new)
	inA, inB := make([]bool, len(numbers)), make([]bool, len(numbers))
	for _, k := range a {
		inA[k] = true
	}
	for _, k := range b {
		inB[k] = true
	}
	// A line that the other side does not have at all needs no search.
	a, atA := keepShared(a, inB, removed)
	b, atB := keepShared(b, inA, added)
	return shortestEdit(a, b, func(i int) { removed[atA[i]] = true }, func(j int) { added[atB[j]] = true })
}

// keepShared drops and marks the lines that the other side does not have. at gives
// the position of each one that is left.
func keepShared(lines []int32, other, marked []bool) (kept []int32, at []int) {
	for i, k := range lines {
		if other[k] {
			kept, at = append(kept, k), append(at, i)
		} else {
			marked[i] = true
		}
	}
	return kept, at
}

// shortestEdit is the greedy algorithm of Myers. A point (x, y) stands for x lines of a
// and y lines of b that are done, a diagonal k is x-y, and far[k] is the point furthest
// down the diagonal that d edits reach.
func shortestEdit(a, b []int32, remove, add func(int)) bool {
	limit := min(len(a)+len(b), maxEdits)
	far := make([]int32, 2*limit+3)
	mid := limit + 1
	var trace [][]int32 // for each d, far of its diagonals -d, -d+2, ... d
	for d := 0; d <= limit; d++ {
		row := make([]int32, 0, d+1)
		for k := -d; k <= d; k += 2 {
			x := int(far[mid+k+1]) // a line of b is added
			if k > -d && (k == d || far[mid+k-1] >= far[mid+k+1]) {
				x = int(far[mid+k-1]) + 1 // a line of a is removed
			}
			for x < len(a) && x-k < len(b) && a[x] == b[x-k] {
				x++
			}
			far[mid+k] = int32(x)
			row = append(row, int32(x))
			if x == len(a) && x-k == len(b) {
				walkBack(trace, k, remove, add)
				return true
			}
		}
		trace = append(trace, row)
	}
	return false
}

// walkBack follows the path from its end and names each edit on it.
func walkBack(trace [][]int32, k int, remove, add func(int)) {
	for d := len(trace); d > 0; d-- {
		// The diagonal k-1 is at (k-1+d-1)/2 in the row before, k+1 is the next one.
		row, i := trace[d-1], (k+d)/2-1
		if k > -d && (k == d || row[i] >= row[i+1]) {
			k--
			remove(int(row[i]))
		} else {
			k++
			add(int(row[i+1]) - k)
		}
	}
}
