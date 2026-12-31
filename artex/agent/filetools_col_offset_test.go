package agent

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

var cutNotice = regexp.MustCompile(`\.\.\. \[line truncated: (\d+) bytes in total\. Read on with offset=(\d+) col_offset=(\d+)\]$`)

// readWindow returns what a Read of one line shows of it, and the next col_offset, 0
// at the end of the line. A notice must name the line and its length.
func readWindow(t *testing.T, f *confinedFixture, name string, line, col, size int) (string, int) {
	t.Helper()
	res := f.call(t, "Read", map[string]any{"file_path": name, "offset": line, "limit": 1, "col_offset": col})
	text, ok := strings.CutPrefix(res.Flatten(), fmt.Sprintf("%6d\t", line))
	text, end := strings.CutSuffix(text, "\n")
	if res.IsError || !ok || !end || strings.Contains(text, "\n") {
		t.Fatalf("Read of line %d from %d = %.200q", line, col, res.Flatten())
	}
	m := cutNotice.FindStringSubmatch(text)
	if m == nil {
		return text, 0
	}
	if m[1] != strconv.Itoa(size) || m[2] != strconv.Itoa(line) {
		t.Fatalf("notice %q of line %d with %d bytes", m[0], line, size)
	}
	next, _ := strconv.Atoi(m[3])
	return strings.TrimSuffix(text, m[0]), next
}

// Windows read one after the other join to the line, byte for byte.
func TestReadColOffsetJoinsLongLines(t *testing.T) {
	t.Parallel()
	var js strings.Builder
	for i := 0; js.Len() < 10000; i++ {
		fmt.Fprintf(&js, "function f%d(a){return a+%d};", i, i)
	}
	max := confinedMaxLineLen
	for name, c := range map[string]struct {
		line    string
		windows int
	}{
		"javascript":        {js.String()[:10000], 5},
		"exact":             {strings.Repeat("x", max), 1},
		"one more":          {strings.Repeat("x", max) + "y", 2},
		"two windows":       {strings.Repeat("x", 2*max), 2},
		"carriage return":   {strings.Repeat("x", max) + "\r", 2},
		"split by the edge": {strings.Repeat("x", max-1) + strings.Repeat("\u20ac", 1000), 3},
		"four bytes":        {"x" + strings.Repeat("\U0001F600", 1500), 4},
		"invalid UTF-8":     {strings.Repeat("\x80", 3*max) + "abc", 4},
		"cut short runes":   {strings.Repeat("x", max-1) + "\xe2\x82" + strings.Repeat("\xff", max), 3},
	} {
		f := newGrepFixture(t)
		// Once followed by a line, once at the end of a file without a newline.
		f.write(t, "between.js", "before\n"+c.line+"\nafter\n")
		f.write(t, "last.js", "before\n"+c.line)
		for _, file := range []string{"between.js", "last.js"} {
			got, col, windows := "", 0, 0
			for {
				part, next := readWindow(t, f, file, 2, col, len(c.line))
				if len(part) > max || (next > 0 && next != col+len(part)) {
					t.Fatalf("%s: window of %d bytes from %d, then %d", name, len(part), col, next)
				}
				got, windows = got+part, windows+1
				if next == 0 {
					break
				}
				col = next
			}
			if got != c.line || windows != c.windows {
				t.Errorf("%s in %s: %d bytes in %d windows, want %d in %d", name, file, len(got), windows, len(c.line), c.windows)
			}
		}
	}
}

func TestReadColOffset(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	long := strings.Repeat("a", 3000) + "\u20ac" + strings.Repeat("b", 500) // the euro sign is at 3000 to 3002
	f.write(t, "a.js", "short\n"+long+"\nafter\n")
	read := func(in map[string]any) actool.Result {
		in["file_path"] = "a.js"
		return f.call(t, "Read", in)
	}
	// Without the parameter, or with 0, the lines after a cut one follow as before.
	want := "     1\tshort\n     2\t" + long[:2000] + "... [line truncated: 3503 bytes in total. Read on with offset=2 col_offset=2000]\n     3\tafter\n     4\t\n"
	for _, in := range []map[string]any{{}, {"col_offset": 0}} {
		if got := read(in).Flatten(); got != want {
			t.Errorf("Read %v = %q", in, got)
		}
	}
	for _, c := range []struct {
		in   map[string]any
		want string
	}{
		// Only the one line, limit or not, and the first one by default.
		{map[string]any{"offset": 2, "col_offset": 3400}, "     2\t" + strings.Repeat("b", 103) + "\n"},
		{map[string]any{"offset": 2, "col_offset": 3400, "limit": 50}, "     2\t" + strings.Repeat("b", 103) + "\n"},
		{map[string]any{"col_offset": 2}, "     1\tort\n"},
		// Inside a character the window starts after it.
		{map[string]any{"offset": 2, "col_offset": 3000}, "     2\t\u20ac" + strings.Repeat("b", 500) + "\n"},
		{map[string]any{"offset": 2, "col_offset": 3001}, "     2\t" + strings.Repeat("b", 500) + "\n"},
		{map[string]any{"offset": 2, "col_offset": 3002}, "     2\t" + strings.Repeat("b", 500) + "\n"},
		// Past the end.
		{map[string]any{"offset": 2, "col_offset": 3503}, "(col_offset=3503 is past the end of line 2, which has 3503 bytes)"},
		{map[string]any{"offset": 2, "col_offset": 1 << 40}, "(col_offset=1099511627776 is past the end of line 2, which has 3503 bytes)"},
		{map[string]any{"offset": 4, "col_offset": 1}, "(col_offset=1 is past the end of line 4, which has 0 bytes)"},
		{map[string]any{"offset": 9, "col_offset": 1}, "(no lines in the requested range)"},
	} {
		if res := read(c.in); res.IsError || res.Flatten() != c.want {
			t.Errorf("Read %v = %q, want %q", c.in, res.Flatten(), c.want)
		}
	}
	if res := read(map[string]any{"offset": 2, "col_offset": -1}); !res.IsError || !strings.Contains(res.Flatten(), "col_offset must be 0 or greater") {
		t.Errorf("a negative col_offset = %q", res.Flatten())
	}
}

// The harness captures a result over the output limit again, which would cut off the
// notice that says where to go on. Read stays within the limit, notice included.
func TestReadStaysWithinOutputLimit(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	f.tc.OutputDir = t.TempDir()
	for _, size := range []int{30, 1999, 5000} {
		f.write(t, "a.js", strings.Repeat(strings.Repeat("x", size)+"\n", 4000))
		for _, limit := range []int{0, 29529, 29000} {
			f.tc.MaxOutputChars = limit
			out := f.call(t, "Read", map[string]any{"file_path": "a.js", "offset": 100}).Flatten()
			if got := actool.CaptureOnce(f.tc, out); got != out {
				t.Fatalf("lines of %d bytes, limit %d: %d bytes were captured again", size, limit, len(out))
			}
			next := fmt.Sprintf("Read offset=%d ", 100+strings.Count(out, "\txx"))
			if !strings.Contains(out[len(out)-200:], next) {
				t.Errorf("lines of %d bytes, limit %d: no %q in %q", size, limit, next, out[len(out)-200:])
			}
		}
	}
}

// A window of a line is not the whole line, however short the line is.
func TestSourceExposureIgnoresWindows(t *testing.T) {
	const task = 900011
	ctx := exposureTask(t, task)
	f := newGrepFixture(t)
	f.write(t, "src/app.py", exposedApp)
	readSource(t, f, ctx, `{"file_path":"src/app.py","offset":1,"col_offset":3}`)
	readSource(t, f, ctx, `{"file_path":"src/app.py","offset":4,"col_offset":1}`)
	if got := measuredExposure(t, task); got["lines_read"] != 0 {
		t.Errorf("lines read = %v, want 0", got["lines_read"])
	}
	readSource(t, f, ctx, `{"file_path":"src/app.py","offset":1,"limit":1}`)
	if got := sourceExposures.overview(task); got["lines_read"] != 1 {
		t.Errorf("lines read = %v, want 1", got["lines_read"])
	}
}

// The column Grep reports for a long line is the col_offset that shows the match.
func TestGrepColumnFitsRead(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	for _, at := range []int{0, 495, 3000, grepBlockSize - 3, grepBlockSize + 700, 5 * grepBlockSize} {
		// The line before has a match too, and the match in a later block must not win.
		f.write(t, "a.js", "x = needle\n"+strings.Repeat("\u00e9", at/2)+strings.Repeat("z", at%2)+"needle();"+strings.Repeat("y", 2*grepBlockSize)+"needle")
		size := at + 15 + 2*grepBlockSize
		out := f.call(t, "Grep", map[string]any{"pattern": "needle", "path": "a.js", "output_mode": "content"}).Flatten()
		want := fmt.Sprintf("a.js:1:x = needle\na.js:2:[Omitted long matching line: %d bytes, first match at col_offset=%d]\n", size, at)
		if out != want {
			t.Errorf("match at %d: %q, want %q", at, out, want)
			continue
		}
		if part, _ := readWindow(t, f, "a.js", 2, at, size); at > 0 && !strings.HasPrefix(part, "needle();") {
			t.Errorf("Read at %d = %.40q", at, part)
		}
	}
	// Only a literal has a known column, and a context line has no match.
	f.write(t, "a.js", strings.Repeat("y", 600)+"\n"+strings.Repeat("z", 600)+"needle\nneedle"+strings.Repeat("z", 600))
	for pattern, want := range map[string]string{
		"needle":  "a.js-1-[Omitted long context line: 600 bytes]\na.js:2:[Omitted long matching line: 606 bytes, first match at col_offset=600]\na.js:3:[Omitted long matching line: 606 bytes, first match at col_offset=0]\n",
		"nee+dle": "a.js-1-[Omitted long context line: 600 bytes]\na.js:2:[Omitted long matching line: 606 bytes]\na.js:3:[Omitted long matching line: 606 bytes]\n",
	} {
		if out := f.call(t, "Grep", map[string]any{"pattern": pattern, "path": "a.js", "output_mode": "content", "-B": 1}).Flatten(); out != want {
			t.Errorf("%s: %q, want %q", pattern, out, want)
		}
	}
}
