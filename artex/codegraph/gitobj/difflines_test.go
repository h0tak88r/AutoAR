package gitobj

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestDiffLines(t *testing.T) {
	abc := "a\nb\nc\nd\ne\n"
	for _, c := range []struct {
		name, old, new string
		want           []Hunk
	}{
		{"same", abc, abc, nil},
		{"both empty", "", "", nil},
		{"new file", "", "a\nb\n", []Hunk{{0, 0, 1, 2}}},
		{"no file any more", "a\nb", "", []Hunk{{1, 2, 0, 0}}},
		{"one line", abc, "a\nb\nX\nd\ne\n", []Hunk{{3, 1, 3, 1}}},
		{"first line", abc, "X\nb\nc\nd\ne\n", []Hunk{{1, 1, 1, 1}}},
		{"insert at the start", abc, "X\n" + abc, []Hunk{{0, 0, 1, 1}}},
		{"insert at the end", abc, abc + "X\nY\n", []Hunk{{5, 0, 6, 2}}},
		{"insert between", abc, "a\nb\nX\nc\nd\ne\n", []Hunk{{2, 0, 3, 1}}},
		{"remove between", abc, "a\nb\ne\n", []Hunk{{3, 2, 2, 0}}},
		{"two places", abc, "a\nX\nc\nd\nY\nZ\n", []Hunk{{2, 1, 2, 1}, {5, 1, 5, 2}}},
		{"insert and remove", abc, "X\na\nb\nc\ne\n", []Hunk{{0, 0, 1, 1}, {4, 1, 4, 0}}},
		{"line break added at the end", "a\nb", "a\nb\n", []Hunk{{2, 1, 2, 1}}},
		{"line break removed at the end", "a\nb\n", "a\nb", []Hunk{{2, 1, 2, 1}}},
		{"no line break on both sides", "a\nb\nx", "a\nc\nx", []Hunk{{2, 1, 2, 1}}},
		{"longer last line", "a\nb", "a\nbc", []Hunk{{2, 1, 2, 1}}},
		{"same end of another line", "a\nxb\nc\n", "a\nyb\nc\n", []Hunk{{2, 1, 2, 1}}},
		{"longer line", "a\nb\n", "a\nxb\n", []Hunk{{2, 1, 2, 1}}},
		{"shorter line", "a\nxb\n", "a\nb\n", []Hunk{{2, 1, 2, 1}}},
		{"other line ends", "a\r\nb\r\n", "a\nb\r\n", []Hunk{{1, 1, 1, 1}}},
		{"repeated lines", "a\na\na\n", "a\na\n", []Hunk{{3, 1, 2, 0}}},
		{"moved line", "x\na\nb\nc\n", "a\nb\nc\nx\n", []Hunk{{1, 1, 0, 0}, {4, 0, 4, 1}}},
	} {
		if got := DiffLines([]byte(c.old), []byte(c.new)); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// apply builds the new file from the old one, the hunks and the added lines.
func apply(t *testing.T, old, new []byte, hunks []Hunk) []byte {
	t.Helper()
	a, b := slices.Collect(bytes.Lines(old)), slices.Collect(bytes.Lines(new))
	var out []byte
	done, made := 0, 0
	for _, h := range hunks {
		from, to := h.OldStart, h.NewStart
		if h.OldLines > 0 {
			from--
		}
		if h.NewLines > 0 {
			to--
		}
		if from < done || h.OldLines+h.NewLines == 0 || to-made != from-done {
			t.Fatalf("hunk %+v does not follow line %d and %d", h, done, made)
		}
		for _, line := range a[done:from] {
			out = append(out, line...)
		}
		for _, line := range b[to : to+h.NewLines] {
			out = append(out, line...)
		}
		done, made = from+h.OldLines, to+h.NewLines
	}
	for _, line := range a[done:] {
		out = append(out, line...)
	}
	return out
}

func TestPropertyDiffLines(t *testing.T) {
	rnd := rand.New(rand.NewPCG(3, 9))
	text := func(words, lines int) []byte {
		var b []byte
		for range rnd.IntN(lines) {
			b = append(b, []string{"a\n", "ba\n", "b\n", "\n", "aba\n", "bb\n", "c\n", "cba\n"}[rnd.IntN(words)]...)
		}
		if len(b) > 0 && rnd.IntN(3) == 0 {
			b = b[:len(b)-1]
		}
		return b
	}
	for range 5000 {
		words := 1 + rnd.IntN(8)
		old, new := text(words, 30), text(words, 30)
		hunks := DiffLines(old, new)
		if got := apply(t, old, new, hunks); !bytes.Equal(got, new) {
			t.Fatalf("%q to %q: %v gives %q", old, new, hunks, got)
		}
		edits := 0
		for _, h := range hunks {
			edits += h.OldLines + h.NewLines
		}
		if want := fewestEdits(old, new); edits != want {
			t.Fatalf("%q to %q: %d edits in %v, %d are enough", old, new, edits, hunks, want)
		}
	}
}

func fewestEdits(old, new []byte) int {
	a, b := slices.Collect(bytes.Lines(old)), slices.Collect(bytes.Lines(new))
	row := make([]int, len(b)+1)
	for _, x := range a {
		diagonal := 0
		for j, y := range b {
			above := row[j+1]
			if bytes.Equal(x, y) {
				row[j+1] = diagonal + 1
			} else {
				row[j+1] = max(above, row[j])
			}
			diagonal = above
		}
	}
	return len(a) + len(b) - 2*row[len(b)]
}

func TestDiffLinesLimits(t *testing.T) {
	one := func(name string, old, new string, want []Hunk) {
		t.Helper()
		start := time.Now()
		got := DiffLines([]byte(old), []byte(new))
		if len(got) != len(want) || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %d hunks, the first ones %v", name, len(got), got[:min(3, len(got))])
		}
		if d := time.Since(start); d > 30*time.Second {
			t.Errorf("%s: %v", name, d)
		}
	}
	// Everything is new: that needs no search, however long the files are.
	one("other file", numbered(0, 50_000)+"same\nold\n", numbered(50_000, 110_000)+"same\nnew\n", []Hunk{{1, 50_000, 1, 60_000}, {50_002, 1, 60_002, 1}})

	// The lines are there on both sides, in the opposite order.
	reversed := func(n int) string {
		lines := strings.SplitAfter(numbered(0, n), "\n")
		slices.Reverse(lines)
		return strings.Join(lines, "")
	}
	one("too many edits", "h\n"+numbered(0, 5000), "h\n"+reversed(5000), []Hunk{{2, 5000, 2, 5000}})
	if got := DiffLines([]byte(numbered(0, 1000)), []byte(reversed(1000))); len(got) != 2 {
		t.Errorf("%d hunks", len(got))
	}

	// Too many lines to look at one by one.
	many := strings.Repeat("\n", maxDiffLines/2)
	one("too many lines", "a\n"+many+"b\n", "c\n"+many+"d\n", []Hunk{{1, maxDiffLines/2 + 2, 1, maxDiffLines/2 + 2}})
	few := strings.Repeat("\n", maxDiffLines/2-2)
	one("just not too many", "a\n"+few+"b\n", "c\n"+few+"d\n", []Hunk{{1, 1, 1, 1}, {maxDiffLines / 2, 1, maxDiffLines / 2, 1}})
}

func BenchmarkDiffLines(b *testing.B) {
	old := numbered(0, 5000)
	new := strings.ReplaceAll(old, "7 of", "seven of")
	b.SetBytes(int64(len(old)))
	for b.Loop() {
		if got := DiffLines([]byte(old), []byte(new)); len(got) != 500 {
			b.Fatal(fmt.Sprint(len(got)))
		}
	}
}
