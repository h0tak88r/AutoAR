package codegraph

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/codegraph/gitobj"
)

func diffRenames(old, now map[string]string) *diffRun {
	d := &diffRun{res: &DiffResult{}}
	for name, text := range old {
		d.files = append(d.files, &diffChange{DiffFile: DiffFile{Status: gitobj.Deleted, Path: name}, oldPath: name, old: text, code: true})
	}
	for name, text := range now {
		d.files = append(d.files, &diffChange{DiffFile: DiffFile{Status: gitobj.Added, Path: name}, now: text, code: true})
	}
	slices.SortFunc(d.files, func(a, b *diffChange) int { return strings.Compare(a.Path, b.Path) })
	d.pairRenames()
	return d
}

// Which files were renamed and changed at once. Each letter stands for a line.
func TestDiffRenamedFiles(t *testing.T) {
	files := func(list string) map[string]string {
		all := map[string]string{}
		for f := strings.Fields(list); len(f) > 0; f = f[2:] {
			all[f[0]] = strings.Join(strings.Split(f[1], ""), "\n") + "\n"
		}
		return all
	}
	for name, c := range map[string]struct{ old, now, want string }{
		"half of the lines": {"a.go abcd", "b.go abxy", "renamed a.go b.go"},
		"less than half":    {"a.go abcd", "b.go axyz", "deleted a.go, added b.go"},
		"another language":  {"a.go abcd", "b.py abcd", "deleted a.go, added b.py"},
		"one line often":    {"a.go abcd", "b.go aaaa", "deleted a.go, added b.go"},
		"the same name":     {"x/a.go abcd y/b.go abcd", "z/b.go abcd", "deleted x/a.go, renamed y/b.go z/b.go"},
		"the most lines":    {"a.go abcdefgh", "b.go abcdwxyz c.go abcdefgx", "added b.go, renamed a.go c.go"},
		"two new files":     {"a.go abcd", "b.go abcd c.go abcx", "renamed a.go b.go, added c.go"},
		"two old files":     {"a.go abcd b.go abcx", "c.go abcd", "deleted b.go, renamed a.go c.go"},
	} {
		var got []string
		for _, f := range diffRenames(files(c.old), files(c.now)).files {
			got = append(got, strings.Join(strings.Fields(f.Status+" "+f.OldPath+" "+f.Path), " "))
		}
		if got := strings.Join(got, ", "); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}

func TestDiffRenamedFilesLimit(t *testing.T) {
	many := func(line string) string { return strings.Repeat(line, maxDiffPairLines/2+1) }
	d := diffRenames(map[string]string{"a.go": many("a\n")}, map[string]string{"b.go": many("b\n"), "c.go": many("a\n")})
	if len(d.files) != 3 || len(d.res.Truncated) != 1 {
		t.Errorf("%d files, notes: %q", len(d.files), d.res.Truncated)
	}
	// A file of another size needs no look.
	d = diffRenames(map[string]string{"a.go": "a\n"}, map[string]string{"b.go": many("a\n"), "c.go": many("a\n")})
	if len(d.files) != 3 || len(d.res.Truncated) != 0 {
		t.Errorf("%d files, notes: %q", len(d.files), d.res.Truncated)
	}
}

// Which functions have another name now. Each letter stands for a line, - for one that is
// nothing but brackets.
func TestDiffRenamedFunctions(t *testing.T) {
	code := func(list string) string {
		var b strings.Builder
		for f := strings.Fields(list); len(f) > 0; f = f[2:] {
			b.WriteString("function " + f[0] + "() {\n")
			for _, line := range strings.Split(f[1], "") {
				b.WriteString("  " + strings.ReplaceAll(line+"();", "-();", "{}") + "\n")
			}
			b.WriteString("}\n")
		}
		return b.String()
	}
	side := func(text string) diffSide {
		return newDiffSide(newDiffGraph(Build(context.Background(), diffSource(map[string]string{"a.js": text}), Limits{}), true, func() bool { return false }), "a.js")
	}
	for name, c := range map[string]struct{ old, now, want string }{
		"half of the lines":   {"a pqr", "b pqx", "a>b"},
		"one line of many":    {"a pqrstu", "b pxyzvw", ""},
		"of the shorter one":  {"a pq", "b pqrstuvw", "a>b"},
		"nothing but bracket": {"a -", "b -", ""},
		"split in two":        {"a pqrst", "b pqr c st", "a>b"},
		"two in one":          {"a pqr b st", "c pqrst", "a>c"},
		"the same names":      {"a pqr b st", "b pqr a st", "a>a b>b"},
	} {
		f := &diffChange{old: code(c.old), now: code(c.now)}
		f.compare()
		f.was, f.is = side(f.old), side(f.now)
		for _, h := range f.hunks {
			for i := range h.OldLines {
				f.was.changed[h.OldStart+i] = true
			}
			for i := range h.NewLines {
				f.is.changed[h.NewStart+i] = true
			}
		}
		partner := map[int]int{}
		for now, old := range diffPairs(f.was.functions(), f.is.functions()) {
			partner[old.ID] = now.ID
		}
		f.pairRenamed(partner)
		var got []string
		for old, now := range partner {
			got = append(got, f.was.ix.Symbols[old].Name+">"+f.is.ix.Symbols[now].Name)
		}
		slices.Sort(got)
		if got := strings.Join(got, " "); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// The widest calls of all lines and the names in front of the routes are read in one go
// over the calls. Here each line and each route is looked at alone.
func TestDiffWidestAndHanded(t *testing.T) {
	widest := func(g *diffGraph, f *FileInfo, line int) *Call {
		var best *Call
		start := int(f.offset(line))
		from, routes := start, false
		if d, ok := f.declared[line]; ok {
			from, routes = min(start, d.root), f.Lang == "javascript" || f.Lang == "typescript"
		}
		calls := g.calls(f, from, int(f.offset(line+1)))
		for i := range calls {
			c := &calls[i]
			if c.Kind == KindCall && (c.Line == line || !routes && c.Pos.Start >= start) && (best == nil || c.Pos.End > best.Pos.End) {
				best = c
			}
		}
		return best
	}
	handed := func(g *diffGraph, f *FileInfo) map[int]bool {
		at := map[int]bool{}
		take := func(c *Call, handler string) {
			for _, arg := range c.Args {
				if text := f.Masked[arg.Start:arg.End]; text != handler && reDiffHanded.MatchString(text) {
					for _, word := range reDiffWord.FindAllStringIndex(text, -1) {
						at[arg.Start+word[0]] = true
					}
				}
			}
		}
		for _, c := range g.stacks[f.Path] {
			take(c, "")
		}
		for _, id := range g.byFile[f.Path] {
			route := &g.routes[id]
			calls := g.calls(f, route.span.Start, route.span.End)
			for i := range calls {
				if calls[i].Caller == route.caller {
					take(&calls[i], route.Handler)
				}
			}
		}
		return at
	}
	sources := []map[string]string{
		{"a.js": "router.get('/a', x, h).get('/b', h, y).post('/c', z, h);\nrouter.get('/d', h, h);\nrouter\n  .get('/e', h, k)\n  .get('/f', m, h); router.get('/g', n, h);\nfunction f(app) { app.get('/h', p, h); app.get('/i', f(() => { app.get('/j', w, i); }), v); }\n"},
		{"a.js": "router.get('/k', f(\n  router.get('/l', n1, hl)), g(m2, hk, hl),\n  k(hk, hl), hk);\nrouter.get('/m',\n  a1,\n  x(hm, hn)); router.get('/n', b1, hn);\nrouter.get('/o',\n  a1,\n  x(ho)); router.get('/p', b1, ho);\n"},
		{"a.js": "router.get('/q', hq\n  , f(router.get('/r', hr\n    , f(router.get('/s', hs)),\n    g(hq)), z));\nstart(\n).z(router.get('/t', o, ht).post('/u', p, hu));\n"},
		{"a.go": "package a\n\nfunc f(r R) {\n\tr.Route(\"/a\", func(r R) { r.Get(\"/b\", x(h)); r.With(y).Get(\"/c\", h); r.With(h).Get(\"/d\", z) })\n\tr.\n\t\tWith(a, b).\n\t\tGet(\"/e\", h)\n}\n"},
	}
	for _, c := range diffCases {
		old := diffFiles(c.files)
		sources = append(sources, old, diffApply(old, c.change))
	}
	calls, names := 0, 0
	for _, files := range sources {
		ix := Build(context.Background(), diffSource(files), Limits{})
		g := newDiffGraph(ix, true, func() bool { return false })
		for _, f := range ix.Files {
			for line := 1; line <= len(f.lines)+1; line++ {
				got, want := g.widest(f, line), widest(g, f, line)
				if got != want {
					t.Errorf("%s:%d: %+v, want %+v\n%s", f.Path, line, got, want, f.Content)
				}
				if want != nil {
					calls++
				}
			}
			got, want := g.handed(f), handed(g, f)
			if names += len(want); !maps.Equal(got, want) {
				t.Errorf("%s: %v, want %v\n%s", f.Path, got, want, f.Content)
			}
		}
	}
	if calls < 500 || names < 200 {
		t.Errorf("only %d calls and %d names", calls, names)
	}

	// Many routes on one line take no longer than on lines of their own, and the clock is seen.
	text, count := "router", 3000
	if slowdown > 1 {
		count = 600
	}
	for i := range count {
		text += fmt.Sprintf(".get('/a%d', auth, h%d)", i, i)
	}
	ix := Build(context.Background(), diffSource(map[string]string{"a.js": text}), Limits{})
	start := time.Now()
	asked := 0
	g := newDiffGraph(ix, true, func() bool { asked++; return false })
	if n := len(g.handed(ix.Files[0])); len(g.routes) != count || n < 2*count || asked > 6*count || time.Since(start) > time.Second*slowdown {
		t.Errorf("%d routes, %d names, %d steps, %v", len(g.routes), n, asked, time.Since(start))
	}
	for _, more := range []int{2 * count / 3, 5 * count / 3, 7 * count / 3} { // in the calls, the routes, the names
		left := more
		g := newDiffGraph(ix, true, func() bool { left--; return left < 0 })
		n := len(g.handed(ix.Files[0]))
		if !g.stopped || n >= 2*count || !slices.Equal(ix.Truncated, []string{"time: stopped before the end"}) {
			t.Errorf("after %d questions: %d routes, %d names, %q", more, len(g.routes), n, ix.Truncated)
		}
	}
}

type diffStops struct {
	context.Context
	left atomic.Int32
}

func (c *diffStops) Err() error {
	if c.left.Add(-1) < 0 {
		return context.DeadlineExceeded
	}
	return nil
}

// Wherever the time ends, no check is gone that is still there, and what is missing is told.
func TestDiffStops(t *testing.T) {
	old := map[string]string{"a.js": "router.get('/a', auth, a);\nrouter.get('/b', auth, b);\n"}
	now := map[string]string{"a.js": "router.get('/a', auth, a2);\nrouter.get('/b', b);\n"}
	patch := []byte(diffPatch(old, now, false))
	most := 0
	for n := int32(0); ; n++ {
		ctx := &diffStops{Context: context.Background()}
		ctx.left.Store(n)
		res, err := PatchSurface(ctx, diffSource(now), patch, DiffQuery{}, Limits{})
		if err != nil || n > 500 {
			t.Fatal(n, err)
		}
		for _, g := range res.GuardChanges {
			if g.Change == DiffGuardRemoved && g.OldLine != 2 {
				t.Errorf("after %d questions: %+v", n, g)
			}
		}
		most = max(most, len(res.GuardChanges))
		if !res.Partial {
			if most != 2 || len(res.GuardChanges) != 2 || len(res.EntryPoints) != 2 || n < 10 {
				t.Errorf("after %d questions: %q", n, diffShow(res))
			}
			break
		}
	}
}
