package codegraph

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestBuildEmpty(t *testing.T) {
	ix := Build(context.Background(), &Source{}, Limits{})
	if len(ix.Files)+len(ix.Symbols)+len(ix.Calls)+len(ix.Truncated) != 0 || ix.File("a.go") != nil || ix.FuncAt("a.go", 1) != nil {
		t.Errorf("%+v", ix)
	}
	if f, _ := ix.Body(0); f != nil || ix.CallsFrom(0) != nil || ix.CallsTo(-1) != nil {
		t.Error("an empty index has a function")
	}
	if res := ix.FindSymbols(SymbolQuery{}); res.Total != 0 || res.Symbols == nil {
		t.Errorf("%+v", res)
	}
}

func TestPlaces(t *testing.T) {
	src := "-- a.ts --\n" + `import x from "./y";

@Component({ a: 1 })
class Foo {
  @Input()
  run(a, b) {
    call(a, [1, 2], "x,y");
    const f = () => 1;
  }
  short = (a) => a + 1;
}
function after() {}`
	ix := build(t, src)
	f := ix.File("a.ts")
	at := func(line int) string {
		if s := ix.FuncAt("a.ts", line); s != nil {
			return s.Qualified()
		}
		return ""
	}
	for line, want := range []string{0: "", 1: "", 3: "", 4: "", 5: "Foo.run", 6: "Foo.run", 7: "Foo.run", 8: "f", 9: "Foo.run", 10: "Foo.short", 11: "", 12: "after", 13: ""} {
		if at(line) != want {
			t.Errorf("line %d is in %q", line, at(line))
		}
	}
	body := func(name string) string {
		for id, s := range ix.Symbols {
			if s.Qualified() == name {
				f, b := ix.Body(id)
				return f.Content[b.Start:b.End]
			}
		}
		return "?"
	}
	if got := strings.TrimSpace(body("Foo.run")); !strings.HasPrefix(got, "call(") || !strings.HasSuffix(got, "1;") {
		t.Errorf("body %q", got)
	}
	if body("after") != "" || strings.TrimSpace(body("Foo.short")) != "a + 1" {
		t.Errorf("bodies %q %q", body("after"), body("Foo.short"))
	}
	run := ix.FuncAt("a.ts", 6)
	if run.Decl != 5 || run.Line != 6 || run.EndLine != 9 {
		t.Errorf("place of the method: %+v", run)
	}
	calls := ix.CallsFrom(run.ID)
	if len(calls) != 2 || calls[0].Name != "Input" {
		t.Fatalf("%d calls", len(calls))
	}
	calls = calls[1:]
	var args []string
	for _, a := range calls[0].Args {
		args = append(args, f.Content[a.Start:a.End])
	}
	if p := calls[0].Pos; f.Content[p.Start:p.End] != `call(a, [1, 2], "x,y")` || !slices.Equal(args, []string{"a", "[1, 2]", `"x,y"`}) || calls[0].Line != 7 {
		t.Errorf("call %+v, arguments %q", calls[0], args)
	}
	if ix.Line(f, 0) != 1 || ix.Line(f, len(f.Content)) != 13 || ix.Line(f, strings.Index(f.Content, "class")) != 4 {
		t.Error("lines of offsets")
	}
	if len(f.Imports) != 1 || f.Imports[0].Alias != "x" || f.Imports[0].Path != "./y" || f.Imports[0].Line != 1 || f.Imports[0].Target != "" {
		t.Errorf("imports %+v", f.Imports)
	}
}

func TestBodies(t *testing.T) {
	ix := build(t, `
-- a.py --
def one(a,
        b=")"): return a
def two():
    """Doc."""
    x = 1

    return x

y = 2
-- a.rb --
def one; 1; end
def two(a) = a + 1
def three
  2
end
-- a.go --
package a

func one() { x() }
-- a.cs --
class A { int One() => 5; int Two() { return 1; } }
`)
	var got []string
	for id, s := range ix.Symbols {
		f, b := ix.Body(id)
		if s.callable() {
			got = append(got, fmt.Sprintf("%s %s %d %q", s.File, s.Name, s.EndLine, strings.TrimSpace(f.Content[b.Start:b.End])))
		}
	}
	compare(t, "bodies", got, `
a.cs One 1 "5"
a.cs Two 1 "return 1;"
a.go one 3 "x()"
a.py one 2 "return a"
a.py two 7 "\"\"\"Doc.\"\"\"\n    x = 1\n\n    return x"
a.rb one 1 "; 1;"
a.rb two 2 "a + 1"
a.rb three 5 "2"
`)
}

func TestTestFiles(t *testing.T) {
	ix := build(t, `
-- src/a.go --
package a
func f() {}
-- src/a_test.go --
package a
func TestF() { f() }
-- tests/helper.py --
def helper(): pass
-- src/lib.rs --
fn f() {}
#[cfg(test)]
mod tests { fn inner() {} }
#[test]
fn one() {}
-- src/routes.test.js --
app.get("/x", function (req, res) {});
-- src/routes.js --
app.get("/x", function (req, res) {});
`)
	var tests []string
	for _, s := range ix.Symbols {
		if s.Test {
			tests = append(tests, s.Name)
		}
	}
	if want := []string{"TestF", "tests", "inner", "one", "helper"}; !slices.Equal(tests, want) {
		t.Errorf("tests %q", tests)
	}
	if n := len(ix.File("src/routes.test.js").Scan.Routes); n != 0 {
		t.Errorf("%d routes in a test", n)
	}
	if n := len(ix.File("src/routes.js").Scan.Routes); n != 1 {
		t.Errorf("%d routes", n)
	}
}

func TestGoModules(t *testing.T) {
	ix := build(t, `
-- go.mod --
// one module
module "example.com/top" // name
-- a.go --
package top
import (
	"example.com/inner/lib"
	other "example.com/top/x/v2"
	. "example.com/top/x/v2"
)
func f() { lib.Do(); other.Do(); lib.none() }
-- x/v2/x.go --
package x
func Do() {}
-- inner/go.mod --
module example.com/inner
-- inner/lib/lib.go --
package lib
func Do() {}
-- inner/lib/broken.go --
package lib
func before() { Do() }
func broken( {
`)
	compare(t, "edges", edgeLines(ix), `
a.go:7 example.com/top.f -> example.com/inner/lib.Do exact
a.go:7 example.com/top.f -> example.com/top/x/v2.Do exact
a.go:7 example.com/top.f -> lib.none?
inner/lib/broken.go:2 example.com/inner/lib.before -> example.com/inner/lib.Do exact
`)
	if f := ix.File("a.go"); len(f.Imports) != 3 || f.Imports[0].Target != "inner/lib" || f.Imports[1].Target != "x/v2" || f.Imports[1].Alias != "other" {
		t.Errorf("imports %+v", f.Imports)
	}
	if len(ix.Truncated) != 1 || !strings.Contains(ix.Truncated[0], "inner/lib/broken.go") {
		t.Errorf("a file that does not parse is not named: %q", ix.Truncated)
	}
	plain := build(t, "-- pkg/a.go --\npackage a\nfunc f() { g() }\n-- pkg/b.go --\npackage a\nfunc g() {}\n")
	compare(t, "without go.mod", edgeLines(plain), "pkg/a.go:2 pkg.f -> pkg.g exact")
}

func TestBuildLimits(t *testing.T) {
	var b strings.Builder
	for i := range 100 {
		fmt.Fprintf(&b, "-- f%02d.py --\ndef a(): b()\ndef b(): a()\n", i)
	}
	src := tree(b.String())
	full := Build(context.Background(), src, Limits{})
	if len(full.Symbols) != 200 || len(full.Calls) != 200 || len(full.Truncated) != 0 {
		t.Fatalf("%d symbols, %d calls, %q", len(full.Symbols), len(full.Calls), full.Truncated)
	}
	for _, c := range []struct {
		lim            Limits
		symbols, calls int
		note           string
	}{
		{Limits{MaxSymbols: 200, MaxCalls: 200}, 200, 200, ""},
		{Limits{MaxSymbols: 51}, 51, 64, "limit of 51 functions"},
		{Limits{MaxCalls: 51}, 64, 51, "limit of 51 calls"},
	} {
		ix := Build(context.Background(), src, c.lim)
		if len(ix.Symbols) != c.symbols || len(ix.Calls) != c.calls || !strings.Contains(strings.Join(ix.Truncated, "\n"), c.note) || (c.note == "") != (len(ix.Truncated) == 0) {
			t.Errorf("%+v: %d symbols, %d calls, %q", c.lim, len(ix.Symbols), len(ix.Calls), ix.Truncated)
		}
		check(t, ix)
	}
	src.Truncated = true
	if ix := Build(context.Background(), src, Limits{}); len(ix.Truncated) != 1 {
		t.Errorf("a cut tree: %q", ix.Truncated)
	}
	// Ten variables and ten references that lead nowhere in each file, next to one call.
	b.Reset()
	for i := range 64 {
		fmt.Fprintf(&b, "-- f%02d.py --\ndef a(): a()\n%s", i, strings.Repeat("x = y\n", 10))
	}
	src = tree(b.String())
	for calls, files := range map[int]int{111: 16, 112: 32, 224: 48, 400: 64} { // 16 files have 336 of all
		if ix := Build(context.Background(), src, Limits{MaxCalls: calls}); len(ix.Files) != files || len(ix.Calls) != files || (len(ix.Truncated) == 0) != (files == 64) {
			t.Errorf("limit of %d calls: %d files, %d calls, %q", calls, len(ix.Files), len(ix.Calls), ix.Truncated)
		}
	}
}

// Members keep the names of all classes around them, so those have a limit too.
func TestLongOwners(t *testing.T) {
	for ext, class := range map[string]string{"java": "class %s { ", "cs": "namespace x { class %s { ", "cpp": "namespace %s { ", "rb": "module %s; ", "ts": "namespace %s { "} {
		class = fmt.Sprintf(class, "A"+strings.Repeat("a", 189))
		ix := build(t, "\n-- a."+ext+" --\n"+strings.Repeat(class, 5)+"void f() { }\n")
		check(t, ix)
		if len(ix.Symbols) < 2 || !strings.Contains(strings.Join(ix.Truncated, "\n"), "nesting: 1 files") {
			t.Errorf("%s: %d symbols, %q", ext, len(ix.Symbols), ix.Truncated)
		}
		for _, s := range ix.Symbols {
			if len(s.Owner) > maxOwnerBytes || strings.Count(s.Owner, ".") > 1 {
				t.Errorf("%s: owner of %d bytes", ext, len(s.Owner))
			}
		}
	}
}

func TestBuildStops(t *testing.T) {
	src := tree(shop)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for what, ix := range map[string]*Index{
		"context":  Build(ctx, src, Limits{}),
		"deadline": Build(context.Background(), src, Limits{Deadline: time.Now().Add(-time.Second)}),
	} {
		if len(ix.Symbols) != 0 || !strings.Contains(strings.Join(ix.Truncated, "\n"), "stopped before the end") {
			t.Errorf("%s: %d symbols, %q", what, len(ix.Symbols), ix.Truncated)
		}
		check(t, ix)
	}
	// While the names of all files are gathered, too: that asks before each file, each import and each base.
	many := &Source{}
	for i := range 40 {
		many.Files = append(many.Files, File{fmt.Sprintf("d/f%d.rs", i), strings.Repeat("use crate::a::b;\n", 100)}, File{fmt.Sprintf("f%d.rb", i), "class A < B\n include C\nend\n"})
	}
	many.Files = append(many.Files, File{"z.rb", "class Z\n" + strings.Repeat(" include C\n", 500) + "end\n"})
	ix := Build(context.Background(), many, Limits{})
	var all []*parsed
	for _, f := range ix.Files {
		all = append(all, readFile(f, func() bool { return false }))
	}
	asked := 0
	tables := newTables(ix, all, func() bool { asked++; return false })
	want := 3 * len(ix.Files)
	for _, f := range ix.Files {
		want += len(f.Imports)
	}
	for _, c := range tables.classes {
		want += len(c.bases)
	}
	if want < 40*100+500 || asked < want {
		t.Errorf("asked %d times, want %d", asked, want)
	}
	for _, left := range []int{0, 1, 100, 2000, asked - 400, asked - 1} {
		n := 0
		newTables(ix, all, func() bool { n++; return n > left })
		if n > left+10 {
			t.Errorf("went on for %d steps", n-left)
		}
	}
	// Before each call, too.
	n := 0
	ix = build(t, "-- a.js --\nfunction g() {}\n"+strings.Repeat("g();\n", 100))
	all = []*parsed{readFile(ix.Files[0], func() bool { return false })}
	ix.tables = newTables(ix, all, func() bool { return false })
	if calls := resolveCalls(ix, all, 0, func() bool { n++; return n > 5 }); len(calls) != 5 {
		t.Errorf("%d calls", len(calls))
	}
	// And in the middle of a file.
	n = 0
	f := newFile("a.js", strings.Repeat("function f() { g(); }\n", 5000))
	p := readFile(f, func() bool { n++; return n > 5 })
	if len(p.syms) == 0 || len(p.syms) == 5000 || !slices.Equal(p.notes, []string{"time"}) {
		t.Errorf("%d functions, %q", len(p.syms), p.notes)
	}
}

// A reader that fails costs its file and nothing else.
func TestReaderFails(t *testing.T) {
	n := 0
	p := readFile(newFile("a.js", strings.Repeat("function f() { g(); }\n", 5000)), func() bool {
		if n++; n > 20 {
			panic("a mistake in the reader")
		}
		return false
	})
	if len(p.syms) == 0 || len(p.syms) == 5000 || !slices.Equal(p.notes, []string{"reader failed"}) {
		t.Errorf("%d functions, notes %q", len(p.syms), p.notes)
	}
}

// failingContext makes the question whether to stop fail once.
type failingContext struct {
	context.Context
	left atomic.Int64
}

func (c *failingContext) Err() error {
	if c.left.Add(-1) == 0 {
		panic("a mistake")
	}
	return nil
}

// So does one that fails before it, or while its calls are looked up: the others stay.
func TestFailureCostsItsFile(t *testing.T) {
	src := tree("-- a.js --\nfunction one() { two(); }\n-- b.js --\nfunction two() { two(); }\n")
	for at, want := range map[int64]string{ // 1 is the batch
		2:  "1 functions, 1 calls", // read
		4:  "2 functions, 2 calls", // the types, the imports and the members of the two files
		6:  "2 functions, 2 calls",
		8:  "2 functions, 2 calls",
		10: "2 functions, 1 calls", // its calls
	} {
		ctx := &failingContext{Context: context.Background()}
		ctx.left.Store(at)
		ix := Build(ctx, src, Limits{})
		if got := fmt.Sprintf("%d functions, %d calls", len(ix.Symbols), len(ix.Calls)); got != want {
			t.Errorf("failed at %d: %s, want %s", at, got, want)
		}
		if len(ix.Truncated) != 1 || !strings.HasPrefix(ix.Truncated[0], "reader failed: 1 files, the first is ") {
			t.Errorf("failed at %d: %q", at, ix.Truncated)
		}
		check(t, ix)
		ix.FindSymbols(SymbolQuery{})
	}
	if failed := parallel(20, func(i int) {
		if i%7 == 3 {
			panic(i)
		}
	}); !slices.Equal(failed, []int{3, 10, 17}) {
		t.Errorf("failed: %v", failed)
	}
}

// Types that nothing closes: a file that is not finished must not end the server.
func TestUnfinishedTypes(t *testing.T) {
	for _, text := range []string{
		"a.py --\nx: list[\nx[0].foo()\n",
		"a.py --\nclass A:\n    items: dict[str, \n    def f(self):\n        self.items[0].foo()\n",
		"a.py --\ndef f(x: list[):\n    x[0].foo()\n",
		"a.ts --\nfunction f(x: Array<) { x[0].foo() }\n",
		"a.ts --\nconst x: Map<string,  = 1;\nx[0].foo()\n",
		"a.rs --\nfn f(x: Vec<) { x[0].foo() }\nfn g(x: &[u8) { x[0].foo() }\n",
		"a.java --\nclass A { void f(List<String x) { x[0].foo(); } }\n",
		"a.cs --\nclass A { void f(List<String, x) { x[0].foo(); } int[ y; void g() { y[0].foo(); } }\n",
		"a.cpp --\nstruct A { std::vector<int x; void g() { x[0].foo(); } };\n",
		"a.go --\npackage a\nfunc f(x []) { x[0].foo() }\nfunc g(x map[string]) { x[0].foo() }\n",
		"a.php --\n<?php function f(array[ $x) { $x[0]->foo(); }\n",
	} {
		ix := build(t, "\n-- "+text)
		check(t, ix)
		if len(ix.Truncated) > 0 && strings.Contains(ix.Truncated[0], readerFailed) || len(ix.Files) != 1 {
			t.Errorf("%q: %q", text, ix.Truncated)
		}
	}
	for typ, want := range map[string]string{
		"list[": "", "a<b,": "", "[": "", "<": "", "": "", "int": "", "Map<K,": "", "dict[str, ": "", "a[b": "",
		"Foo<Bar,>": "", "[]Foo": "Foo", "Foo[]": "Foo", "*[]*Foo": "*Foo", "Vec<Foo>": "Foo", "Vec<Vec<Foo>>": "Vec<Foo>", "dict[str, list[Foo]]": "list[Foo]",
		"Map<K, Pair<A, B> >": "Pair<A, B>", "Map<Pair<A, B>, C>": "C", "List<A>.B": "A", "List<Fn(A, B)>": "Fn(A, B)",
	} {
		if got := elementType(typ); got != want {
			t.Errorf("element of %q is %q, want %q", typ, got, want)
		}
	}
}

// Any file can end anywhere, and hold what no compiler takes.
func TestDamagedFiles(t *testing.T) {
	files := tree(allFixtures()).Files
	for _, c := range targetCases {
		files = append(files, tree(c.files).Files...)
	}
	for _, f := range files {
		for end := range len(f.Content) {
			if end%slowdown != 0 { // each place without the race detector
				continue
			}
			if p := readFile(newFile(f.Path, f.Content[:end]), func() bool { return false }); slices.Contains(p.notes, readerFailed) {
				t.Fatalf("%s, up to %q", f.Path, f.Content[max(end-60, 0):end])
			}
		}
	}
	long := strings.Repeat("a", 190)
	for _, text := range []string{
		"a.c --\nC)\nC():d C({",
		"a.cpp --\nd()const.e\np({",
		"a.cpp --\nt().t n({",
		"a.cpp --\nh():*_({",
		"a.rs --\nfn a() { use b::c as",
		"a.rs --\nfn a() { use b as",
		"a.rs --\nlet a = b;",
		"a.ts --\nfor (",
		"a.ts --\nfor (let",
		"a.ts --\nlet a: b",
		"a.ts --\nlet a:",
		"a.js --\nconst " + long + " = { " + strings.Repeat(long+": { ", 4) + " f" + long + "() { let x = y; x(); z = 1; } }",
	} {
		ix := build(t, "-- "+text)
		check(t, ix)
		if strings.Contains(strings.Join(ix.Truncated, "\n"), readerFailed) || len(ix.Files) != 1 {
			t.Errorf("%q: %q", text, ix.Truncated)
		}
	}
}

func dump(ix *Index) string {
	data, _ := json.Marshal([]any{ix.Files, ix.Symbols, ix.Calls, ix.Truncated, ix.from, ix.to, ix.FindSymbols(SymbolQuery{}), ix.FindSymbols(SymbolQuery{Query: "find"})})
	return string(data)
}

func allFixtures() string {
	var b strings.Builder
	for _, c := range languageCases {
		b.WriteString(strings.ReplaceAll(c.files, "\n-- ", "\n-- "+c.name+"/"))
	}
	return b.String() + shop
}

func TestDeterministic(t *testing.T) {
	src := tree(allFixtures() + "-- broken.go --\npackage a\nfunc broken( {\n-- deep.js --\n" + strings.Repeat("function f() { ", 300))
	want := dump(Build(context.Background(), src, Limits{}))
	if len(want) < 100000 || strings.Count(want, "the first is") != 6 {
		t.Fatalf("%d bytes, without the notes of two files", len(want))
	}
	random := rand.New(rand.NewPCG(1, 2))
	for range 20 {
		random.Shuffle(len(src.Files), func(a, b int) { src.Files[a], src.Files[b] = src.Files[b], src.Files[a] })
		if got := dump(Build(context.Background(), src, Limits{})); got != want {
			t.Fatal("two builds differ")
		}
	}
}

func TestBytes(t *testing.T) {
	small, big := build(t, "-- a.py --\ndef f(): pass\n"), build(t, allFixtures())
	content := 0
	for _, f := range big.Files {
		content += len(f.Content) + len(f.Masked)
	}
	if small.Bytes() <= 0 || big.Bytes() < int64(content+100*len(big.Symbols)) {
		t.Errorf("%d and %d bytes", small.Bytes(), big.Bytes())
	}
}

// check looks at what holds for every index, whatever its files are.
func check(t *testing.T, ix *Index) {
	t.Helper()
	for id, s := range ix.Symbols {
		f, body := ix.Body(id)
		if s.ID != id || f == nil || s.from < 0 || s.from > s.to || int(s.to) > len(f.Content) || body.Start < int(s.from) || body.Start > body.End || body.End > int(s.to) {
			t.Fatalf("place of %s in %s: %d-%d, body %+v", s.Name, s.File, s.from, s.to, body)
		}
		if s.Decl < 1 || s.Decl > s.Line || s.Line > s.EndLine || s.EndLine > len(f.lines) || s.Name == "" {
			t.Fatalf("lines of %q in %s: %d %d %d", s.Name, s.File, s.Decl, s.Line, s.EndLine)
		}
		if s.parent >= 0 {
			if p := ix.Symbols[s.parent]; p.File != s.File || p.from > s.from || p.to < s.to || s.parent >= int32(id) {
				t.Fatalf("%s is not in %s", s.Name, p.Name)
			}
		}
	}
	for n := range ix.Calls {
		c := &ix.Calls[n]
		f := ix.File(c.File)
		if f == nil || c.Pos.Start < 0 || c.Pos.Start > c.Pos.End || c.Pos.End > len(f.Content) || c.Caller < -1 || c.Caller >= len(ix.Symbols) || c.Line < 1 || c.Line > len(f.lines) {
			t.Fatalf("call %+v", c)
		}
		if c.Caller >= 0 && (!ix.Symbols[c.Caller].callable() || ix.Symbols[c.Caller].File != c.File) {
			t.Fatalf("caller of %+v", c)
		}
		last := c.Pos.Start
		for _, a := range c.Args {
			if a.Start < last || a.End <= a.Start || a.End > c.Pos.End {
				t.Fatalf("argument %+v of %+v", a, c)
			}
			last = a.End
		}
		if !slices.IsSorted(c.Targets) || len(c.Targets) > maxTargets || (len(c.Targets) > 0) != (c.Certainty == Exact || c.Certainty == ByName) || (c.Candidates > 0) != (c.Certainty == Ambiguous) {
			t.Fatalf("targets of %+v", c)
		}
		for _, id := range c.Targets {
			if id < 0 || id >= len(ix.Symbols) || family(ix.Symbols[id].Lang) != family(f.Lang) {
				t.Fatalf("target %d of %+v", id, c)
			}
		}
	}
}

// Random cuts and joins of the fixtures: whatever stands in a file, the index holds.
func TestAnySource(t *testing.T) {
	files := tree(allFixtures()).Files
	for _, c := range targetCases {
		files = append(files, tree(c.files).Files...)
	}
	random := rand.New(rand.NewPCG(7, 11))
	pieces := []string{"{", "}", "(", ")", "[", "]", ";", "\n", "\"", "'", "`", "/*", "#", "<", ">", "=>", "class ", "def ", "function ", "end\n", "\x00", "\xff", "  ", "::", ".", "@", "#if A\n", "#else\n", "|", "\\"}
	for range 400 {
		src := &Source{}
		for range 3 {
			f := files[random.IntN(len(files))]
			text := []byte(f.Content)
			for range 1 + random.IntN(6) {
				at, to := random.IntN(len(text)+1), random.IntN(len(text)+1)
				switch random.IntN(4) {
				case 0: // cut something out
					text = slices.Delete(text, min(at, to), max(at, to))
				case 1:
					text = slices.Insert(text, at, []byte(pieces[random.IntN(len(pieces))])...)
				case 2: // a part of any other file
					other := files[random.IntN(len(files))].Content
					from := random.IntN(len(other) + 1)
					text = slices.Insert(text, at, []byte(other[from:from+random.IntN(len(other)-from+1)])...)
				default:
					text = text[:at]
				}
			}
			src.Files = append(src.Files, File{f.Path, string(text)})
		}
		ix := Build(context.Background(), src, Limits{})
		for _, note := range ix.Truncated {
			if strings.Contains(note, "failed") {
				t.Fatalf("%s\n%q", note, src.Files)
			}
		}
		check(t, ix)
		if ix.Bytes() < 0 || dump(ix) == "" {
			t.Fatal("no answer")
		}
	}
}

func TestHostile(t *testing.T) {
	size := hostileSize
	if slowdown > 1 { // it looks for races here, not for time
		size /= 5
	}
	repeat := func(s string) string { return strings.Repeat(s, size/len(s)) }
	many := func(format string, n int) string {
		var b strings.Builder
		for i := 0; i < n && b.Len() < size; i++ {
			fmt.Fprintf(&b, format, i, i+1)
		}
		return b.String()
	}
	texts := map[string]string{
		"one line":         repeat("a.b(c);"),
		"braces":           strings.Repeat("{", size/5) + strings.Repeat("}", size/5),
		"open braces":      strings.Repeat("{", size/5),
		"closed braces":    strings.Repeat("}", size/5),
		"parentheses":      "f" + strings.Repeat("(", size/10) + strings.Repeat(")", size/10),
		"open parentheses": repeat("f("),
		"brackets":         repeat("a["),
		"mixed":            repeat("([{"),
		"same name":        many("function same(a%d) { same(a%d); }\n", size/25),
		"same method":      many("class C%d { public void same(int a) { x.same(%d); } }\n", size/50),
		"same class":       "class A {\n" + many("void m%d() { this.m%d(); }\n", size) + "}",
		"nested functions": repeat("function f() { "),
		"nested classes":   repeat("class A { "),
		"nested defs":      nestedDefs(size),
		"arrows":           repeat("a => "),
		"arrow bodies":     repeat("a => { "),
		"endless header":   "class A extends " + repeat("B, "),
		"endless params":   "function f(" + repeat("a, ") + ") { }",
		"endless type":     "x: " + repeat("A<") + " = 1",
		"generics":         repeat("a<b>c<"),
		"chain":            "x = " + repeat("a.b().") + "c()",
		"scopes":           repeat("A::"),
		"annotations":      repeat("@A(x) "),
		"attributes":       repeat("#[a] "),
		"attributes 2":     repeat("[a] "),
		"equals":           repeat("a = b = "),
		"variables":        many("var v%d = new V%d();\n", size),
		"one variable":     "function f() {\n" + repeat("v = g(); v.x();\n") + "}",
		"fields":           "class A { f() {\n" + repeat("this.a = b; this.a.c();\n") + "} }",
		"imports":          many("import a%d from './b%d';\n", size),
		"extends":          many("class A%d extends A%d { m() { this.zzz(); } }\n", size/40),
		"interfaces":       "interface I { void m(); }\n" + many("class A%d implements I { void m() { i%d.m(); } I i; }\n", size/50),
		"conditions":       repeat("#if A\n{\n#else\n"),
		"words":            repeat("a b "),
		"quotes":           repeat("'"),
		"routes":           many("app.get('/a%d', h%d);\n", size),
		"inline routes":    many("app.get('/a%d', (a) => %d);\n", size),
		"long routes":      many("app.get(\n'/a%d',\n(a) => { b%d(); });\n", size),
		"chain of routes":  "app" + many("\n.route('/a%d').get(b%d)", size),
		"routes in routes": repeat("path('a',\n"),
		"routes in a gap":  "app.get(" + strings.Repeat("\n", size/2) + "'', b)" + strings.Repeat("\n", size/2),
		"routes in pieces": repeat("get\n\n("),
		"object routes":    "app.get('/a', " + repeat("{} ") + ")",
		"routes to one":    repeat("app.get('/a', same);\nfunction same(a) {}\n"),
		"lines":            repeat("\n"),
		"operators":        "var x = " + repeat("!"),
		"sums":             "var x = " + repeat("a + "),
		"else":             "func f() {\n" + repeat("if a { b() } else "),
		"heads":            repeat("def a{"),
		"class heads":      repeat("class A; "),
		"class words":      repeat("class A "),
		"open structs":     repeat("{struct A"),
		"annotated":        repeat("@A public "),
		"open bodies":      repeat("int a{"),
		"arrow arguments":  repeat("as => ("),
		"open functions":   repeat("func a){"),
		"anonymous":        repeat("new Aa({"),
		"type arguments":   repeat("<fn a"),
		"scoped name":      "namespace a" + repeat("::a") + " {",
		"dotted name":      "namespace a" + repeat(".a") + " {",
		"scoped class":     "class A" + repeat("::A"),
		"not text":         repeat("\xff\x00"),
		"declarators":      "var a = 1, " + many("a%d = b%d, ", size),
		"patterns":         repeat("const {a, b: [c]} = d; "),
		"open patterns":    repeat("const {a: ["),
		"pattern in one":   "const {" + repeat("a, ") + "} = b;",
		"loops":            repeat("for (const {a} of b) "),
		"lambdas":          repeat("lambda a, b: "),
		"targets":          repeat("a, *b = "),
		"withs":            "with " + repeat("a as (b, c), ") + ":",
		"cases":            "match a:\n" + repeat("  case [a, b]: c()\n"),
		"blocks":           repeat("a { |b, c| "),
		"bars":             repeat("|a| "),
		"uses":             "fn f() { " + repeat("use a::{b, "),
		"function imports": "function f() {\n" + repeat("const a = require('b');\n") + "}",
		"python imports":   "def f():\n" + repeat("  import a\n"),
		"binds":            repeat("a.bind(b, "),
		"wide classes":     "class Mix:\n  def m1(self): pass\nclass Base:\n" + many("  def m%d(self): self.m%d()\n", size/70) + many("class K%d(Mix, Base): pass # %d\n", size/70),
	}
	for _, ext := range []string{"go", "py", "ts", "js", "java", "cs", "php", "rb", "rs", "c", "cpp"} {
		t.Run(ext, func(t *testing.T) {
			t.Parallel()
			for what, text := range texts {
				switch ext {
				case "go":
					text = "package a\n" + text
				case "php":
					text = "<?php\n" + text
				}
				name := ".test." // whose routes nobody looks for
				if strings.Contains(what, "routes") {
					name = "."
				}
				start := time.Now()
				ix := Build(context.Background(), &Source{Files: []File{{"a" + name + ext, text}, {"b" + name + ext, text[:min(len(text), 2000)]}}}, Limits{})
				built := time.Since(start)
				ix.FindSymbols(SymbolQuery{})
				ix.Graph(GraphQuery{Symbol: "same", MaxDepth: 4})
				if all := time.Since(start); all > 10*time.Second*slowdown {
					t.Errorf("%s: %v, %v of it to build", what, all, built)
				} else if all > time.Second {
					t.Logf("%s: %v, %v of it to build", what, all, built)
				}
				check(t, ix)
			}
		})
	}
}

func nestedDefs(size int) string {
	var b strings.Builder
	for i := 0; b.Len() < size; i++ {
		fmt.Fprintf(&b, "%sdef f%d(a):\n", strings.Repeat(" ", i%1000), i)
	}
	return b.String()
}

func TestNesting(t *testing.T) {
	ix := build(t, "-- a.js --\n"+strings.Repeat("function f() { ", 500)+strings.Repeat("}", 500)+"\nfunction last() { f(); }\n")
	if len(ix.Truncated) != 1 || !strings.Contains(ix.Truncated[0], "nesting") {
		t.Errorf("truncated %q", ix.Truncated)
	}
	if ix.FuncAt("a.js", 2) == nil {
		t.Error("the function behind the nested ones is not found")
	}
	check(t, ix)
	ix = build(t, "-- a.cpp --\n"+strings.Repeat("extern \"C\" {\n", 500)+strings.Repeat("}", 500)+"\nvoid last() { }\n")
	if len(ix.Truncated) != 1 || !strings.Contains(ix.Truncated[0], "nesting") || ix.FuncAt("a.cpp", 502) == nil {
		t.Errorf("blocks without a name: truncated %q", ix.Truncated)
	}
	ix = build(t, "-- a.go --\npackage a\nvar x = "+strings.Repeat("(", maxGoDepth+1)+"1"+strings.Repeat(")", maxGoDepth+1))
	if len(ix.Truncated) != 1 || !strings.Contains(ix.Truncated[0], "nesting") {
		t.Errorf("truncated %q", ix.Truncated)
	}
}

// The arguments of a call without brackets are read up to a limit.
func TestLongArguments(t *testing.T) {
	for args, want := range map[int]int{100: 100, maxHeadTokens: 0} {
		ix := build(t, "-- a.rb --\ndef go(*a); end\ngo 1"+strings.Repeat(", 1", args-1)+"\n")
		if len(ix.Calls) != 1 || len(ix.Calls[0].Args) != want {
			t.Errorf("%d arguments: %d calls, the first %+v", args, len(ix.Calls), ix.Calls[:min(1, len(ix.Calls))])
		}
	}
}

// Many readers at once, for the race detector.
func TestReaders(t *testing.T) {
	ix := build(t, shop)
	want := dump(ix)
	parallel(8, func(int) {
		for _, f := range ix.Files {
			for _, r := range f.Scan.Routes {
				ix.Handler(f, r)
			}
		}
		ix.Graph(GraphQuery{Symbol: "main", Direction: "callees"})
		if dump(ix) != want {
			t.Error("the index has changed")
		}
	})
}
