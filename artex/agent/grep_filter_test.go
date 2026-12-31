package agent

import (
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestConfinedGrepRecursiveGlob(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	for _, name := range []string{"ignored.js", "old.txt", "sub/new.txt", "sub/other.js"} {
		f.write(t, filepath.Join("docs", name), "needle\n")
	}
	out := f.call(t, "Grep", map[string]any{"path": "docs", "pattern": "needle", "glob": "**/*.txt", "output_mode": "count"}).Flatten()
	if want := "old.txt: 1\n" + filepath.Join("sub", "new.txt") + ": 1\n"; out != want {
		t.Fatalf("recursive glob = %q, want %q", out, want)
	}
	for mode, suffix := range map[string]string{"content": ":1:needle\n", "count": ": 1\n"} {
		query := map[string]any{"path": "docs", "pattern": "needle", "glob": "**/*.txt", "output_mode": mode, "head_limit": 1}
		first := f.call(t, "Grep", query).Flatten()
		if !strings.HasPrefix(first, "old.txt"+suffix) || !strings.Contains(first, "offset=1") || !strings.Contains(first, "After a version change, restart at 0") {
			t.Errorf("%s first page: %q", mode, first)
		}
		query["offset"] = 1
		if last := f.call(t, "Grep", query).Flatten(); last != filepath.Join("sub", "new.txt")+suffix {
			t.Errorf("%s last page: %q", mode, last)
		}
	}
}

func TestConfinedGrepGlobRootAndSubtree(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	for _, name := range []string{"a/src", "b/src/main.go", "top.go"} {
		f.write(t, filepath.Join("docs", name), "hit\n")
	}
	child := filepath.Join("b", "src", "main.go") + ": 1\n"
	for glob, want := range map[string]string{
		"/*.go": "top.go: 1\n", "/b/src/*.go": child, "**/src/**": child,
		"**/b[/]src/*.go": child, "**": filepath.Join("a", "src") + ": 1\n" + child + "top.go: 1\n",
	} {
		got := f.call(t, "Grep", map[string]any{"pattern": "hit", "path": "docs", "glob": glob, "output_mode": "count"}).Flatten()
		if got != want {
			t.Errorf("glob %q: got %q, want %q", glob, got, want)
		}
	}
}

func TestConfinedGrepGlobBraces(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	for _, name := range []string{"a.ts", "b.tsx", "c.js"} {
		f.write(t, name, "needle\n")
	}
	out := f.call(t, "Grep", map[string]any{"pattern": "needle", "glob": "*.{ts,tsx}", "output_mode": "files_with_matches"}).Flatten()
	if !strings.Contains(out, "a.ts") || !strings.Contains(out, "b.tsx") || strings.Contains(out, "c.js") {
		t.Fatalf("brace glob result = %q", out)
	}
	if !globMatch("**/**/**/**/**/x", "a/b/c/d/e/x") {
		t.Fatal("repeated ** should match the path")
	}
}

func TestConfinedGrepCompiledGlobBounds(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	excess := strings.Repeat("{a,b}", 6)
	res := f.call(t, "Grep", map[string]any{"pattern": "x", "glob": excess})
	if !res.IsError || !strings.Contains(res.Flatten(), "alternatives") {
		t.Fatalf("excess brace glob result = %q (err=%v)", res.Flatten(), res.IsError)
	}
	g, err := compileGlob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	ok, tooLong := g.match(strings.Repeat("dir/", 300) + "main.go")
	if !ok || tooLong {
		t.Fatalf("basename match on long path = %v/%v, want true/false", ok, tooLong)
	}
	for _, pat := range []string{"**/*.go", "docs[/]a.go"} {
		g, err = compileGlob(pat)
		if err != nil {
			t.Fatal(err)
		}
		ok, tooLong = g.match(strings.Repeat("dir/", 1100) + "main.go")
		if ok || !tooLong {
			t.Fatalf("%q on overlong path = %v/%v, want false/true", pat, ok, tooLong)
		}
	}
}

func TestConfinedGrepGlobLiterals(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	for _, name := range []string{"a.txt", "b.txt", "{a,b}.txt", "{.txt", "}.txt", ",.txt"} {
		f.write(t, name, "needle")
	}
	for glob, want := range map[string]string{
		`[{,}].txt`:   ",.txt: 1\n{.txt: 1\n}.txt: 1\n",
		`{a,[,]}.txt`: ",.txt: 1\na.txt: 1\n",
		`\{a,b\}.txt`: "{a,b}.txt: 1\n",
	} {
		if runtime.GOOS == "windows" && strings.Contains(glob, `\`) {
			continue
		}
		out := f.call(t, "Grep", map[string]any{"pattern": "needle", "glob": glob, "output_mode": "count"}).Flatten()
		if out != want {
			t.Errorf("glob %q = %q, want %q", glob, out, want)
		}
	}
	// The standalone Glob tool must keep accepting existing literal patterns.
	out := f.call(t, "Glob", map[string]any{"pattern": "{a,b}.txt"}).Flatten()
	if out != filepath.Join(f.work, "{a,b}.txt")+"\n" {
		t.Errorf("literal Glob changed: %q", out)
	}
}

func TestConfinedGrepExplicitFileFilters(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	f.write(t, "docs/a.go", "target\n")
	for _, glob := range []string{"[^/]*.go", "docs/[^/]*.go", "**/[^/]*.go", "docs[/]a.go", "docs[+-9]a.go"} {
		got := f.call(t, "Grep", map[string]any{"pattern": "target", "glob": glob})
		if got.Flatten() != filepath.Join("docs", "a.go")+"\n" {
			t.Errorf("glob %q: %q", glob, got.Flatten())
		}
	}
	for _, tc := range []struct{ glob, typ, want string }{
		{"*.txt", "", "No matches found"},
		{"docs/*.go", "js", "No matches found"},
		{"other/*.go", "go", "No matches found"},
		{"docs/*.go", "go", "a.go: 1\n"},
		{"docs[/]a.go", "go", "a.go: 1\n"},
	} {
		got := f.call(t, "Grep", map[string]any{"pattern": "target", "path": "docs/a.go", "glob": tc.glob, "type": tc.typ, "output_mode": "count"})
		if got.IsError || got.Flatten() != tc.want {
			t.Errorf("glob=%q type=%q: %q, want %q", tc.glob, tc.typ, got.Flatten(), tc.want)
		}
	}
	for _, glob := range []string{"[a.go", "docs/[a.go", "{*.go,bad[}"} {
		got := f.call(t, "Grep", map[string]any{"pattern": "target", "glob": glob})
		if !got.IsError || !strings.Contains(got.Flatten(), "invalid glob") {
			t.Errorf("invalid glob %q: %q", glob, got.Flatten())
		}
	}
	for path, want := range map[string]string{".": "docs/a.go\n", "docs/a.go": "a.go\n"} {
		got := f.call(t, "Grep", map[string]any{"pattern": "target", "path": path, "type": "["})
		if !got.IsError || !strings.Contains(got.Flatten(), "invalid file type") {
			t.Errorf("malformed type on %q: %q", path, got.Flatten())
		}
		if runtime.GOOS != "windows" {
			for _, glob := range []string{`docs\/a.go`, `docs\/[^\/]*.go`} {
				got := f.call(t, "Grep", map[string]any{"pattern": "target", "path": path, "glob": glob})
				if got.IsError || got.Flatten() != want {
					t.Errorf("glob %q on %q: %q, want %q", glob, path, got.Flatten(), want)
				}
			}
		}
	}
}

func TestConfinedGrepGlobWork(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	// Each five-byte filename costs at least 40 units for *.go and *.js.
	// Neither file passes the filter, so no file-read budget is consumed.
	f.write(t, "sample/x.txt", "hit")
	f.write(t, "sample/y.txt", "hit")
	limits := defaultConfinedGrepLimits
	limits.MaxGlobWork = 50
	for _, q := range []string{
		`{"path":"sample","glob":"*.{go,js}","pattern":"hit"}`,
		`{"path":"sample","glob":"**/*.{go,js}","pattern":"hit"}`,
		`{"path":"sample","glob":"[/]x","pattern":"hit"}`,
		`{"path":"sample","type":"js","pattern":"hit"}`,
	} {
		got := f.grepWithLimits(t, limits, q)
		if out := got.Flatten(); got.IsError || !strings.Contains(out, "glob work budget") || strings.Contains(out, "offset=") {
			t.Errorf("filter %s: %q", q, out)
		}
	}
	g, err := compileGlob(strings.Repeat("**/", 320) + "docs/**/**/a.txt")
	if err != nil || len(g.full) != 1 || !reflect.DeepEqual(g.full[0], []string{"**", "docs", "**", "a.txt"}) {
		t.Errorf("consecutive recursive globs not collapsed: %v", err)
	}
}
