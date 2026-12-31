package codegraph

import (
	"context"
	"fmt"
	"path"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
)

// batchFiles is how many files are read at once. The limits for the whole tree are
// checked between batches, so that the result does not depend on who is first.
const batchFiles = 16

// Build indexes the files of src. It opens no file. When the context ends or the
// deadline passes, it returns what it has and says so in Truncated.
func Build(ctx context.Context, src *Source, lim Limits) *Index {
	lim = lim.withDefaults()
	ix := &Index{byPath: map[string]*FileInfo{}, roots: src.Roots}
	var stopped atomic.Bool
	stop := func() bool {
		if !stopped.Load() && lim.late(ctx) {
			stopped.Store(true)
		}
		return stopped.Load()
	}
	files := slices.Clone(src.Files)
	slices.SortStableFunc(files, func(a, b File) int { return strings.Compare(a.Path, b.Path) })
	files = slices.CompactFunc(files, func(a, b File) bool { return a.Path == b.Path })
	modules := map[string]string{} // directory of a go.mod -> its module
	files = slices.DeleteFunc(files, func(f File) bool {
		if path.Base(f.Path) == goModFile {
			modules[path.Dir(f.Path)] = moduleOf(f.Content)
			return true
		}
		return !Wanted(f.Path)
	})

	notes := map[string][]string{} // what is missing -> files
	var all []*parsed
	symbols, calls, raw, unread := 0, 0, 0, 0
	for start := 0; start < len(files); start += batchFiles {
		// Names and references that lead nowhere take memory too, until all calls are looked up.
		if stop() || symbols > lim.MaxSymbols || calls > lim.MaxCalls || raw > 3*lim.MaxCalls {
			unread = len(files) - start
			break
		}
		batch := files[start:min(start+batchFiles, len(files))]
		infos, found := make([]*FileInfo, len(batch)), make([]*parsed, len(batch))
		for _, i := range parallel(len(batch), func(i int) {
			infos[i], found[i] = newFile(batch[i].Path, batch[i].Content), &parsed{}
			if !stop() {
				found[i] = readFile(infos[i], stop)
			}
			infos[i].place(modules)
		}) {
			infos[i], found[i] = newFile(batch[i].Path, ""), &parsed{notes: []string{readerFailed}}
			infos[i].place(modules)
		}
		for i, f := range infos {
			for _, n := range found[i].notes {
				notes[n] = append(notes[n], f.Path)
			}
			if f.Scan.Partial {
				notes["routes and sinks of a part only"] = append(notes["routes and sinks of a part only"], f.Path)
			}
			ix.byPath[f.Path] = f
			ix.Files = append(ix.Files, f)
			all = append(all, found[i])
			symbols += len(found[i].syms)
			raw += len(found[i].calls) + found[i].numVars
			for _, c := range found[i].calls {
				if c.kind == KindCall && !c.bare {
					calls++
				}
			}
		}
	}

	for i, p := range all {
		f := ix.Files[i]
		if room := lim.MaxSymbols - len(ix.Symbols); len(p.syms) > room {
			p.syms = p.syms[:room]
		}
		f.first = int32(len(ix.Symbols))
		for _, s := range p.syms {
			s.ID, s.Package = len(ix.Symbols), f.Package
			if s.parent >= 0 {
				s.parent += f.first
			}
			ix.Symbols = append(ix.Symbols, s)
		}
		f.last = int32(len(ix.Symbols))
	}
	if src.Truncated {
		ix.Truncated = append(ix.Truncated, "the tree has more files than were read")
	}
	if unread > 0 {
		ix.Truncated = append(ix.Truncated, fmt.Sprintf("%d of %d files were not read", unread, len(files)))
	}
	if symbols > lim.MaxSymbols {
		ix.Truncated = append(ix.Truncated, fmt.Sprintf("limit of %d functions and classes", lim.MaxSymbols))
	}

	ix.tables = newTables(ix, all, stop)
	for _, i := range ix.tables.failed {
		notes[readerFailed] = append(notes[readerFailed], ix.Files[i].Path)
	}
	for _, i := range ix.tables.cut {
		notes[fmt.Sprintf("limit of %d ancestors", maxAbove)] = append(notes[fmt.Sprintf("limit of %d ancestors", maxAbove)], ix.Files[i].Path)
	}
	resolved := make([][]Call, len(all))
	for _, i := range parallel(len(all), func(i int) { resolved[i] = resolveCalls(ix, all, i, stop) }) {
		notes[readerFailed] = append(notes[readerFailed], ix.Files[i].Path)
	}
	for n, in := range notes {
		slices.Sort(in)
		in = slices.Compact(in)
		ix.Truncated = append(ix.Truncated, fmt.Sprintf("%s: %d files, the first is %s", n, len(in), clip(in[0], maxNameBytes)))
	}
	ix.tables.parsed = nil
	ix.collect(resolved, lim.MaxCalls)
	if stopped.Load() {
		ix.Truncated = append(ix.Truncated, "time: stopped before the end")
	}
	slices.Sort(ix.Truncated)
	return ix
}

// parallel calls f for 0 to n-1, and returns those for which it failed: what a source file
// holds must cost that file and not end the server.
func parallel(n int, f func(i int)) []int {
	var next atomic.Int64
	var wg sync.WaitGroup
	failed := make([]bool, n)
	one := func(i int) {
		defer func() { failed[i] = recover() != nil }()
		f(i)
	}
	for range min(runtime.GOMAXPROCS(0), 8, n) {
		wg.Go(func() {
			for i := int(next.Add(1)) - 1; i < n; i = int(next.Add(1)) - 1 {
				one(i)
			}
		})
	}
	wg.Wait()
	var out []int
	for i, bad := range failed {
		if bad {
			out = append(out, i)
		}
	}
	return out
}

// collect puts the calls into one list and notes who calls whom.
func (ix *Index) collect(resolved [][]Call, limit int) {
	total := 0
	for _, calls := range resolved {
		total += len(calls)
	}
	ix.Calls = make([]Call, 0, min(total, limit))
	for i, calls := range resolved {
		ix.Calls = append(ix.Calls, calls[:min(len(calls), limit-len(ix.Calls))]...)
		resolved[i] = nil
	}
	if total > limit {
		ix.Truncated = append(ix.Truncated, fmt.Sprintf("limit of %d calls", limit))
	}
	ix.from, ix.to = make([][]int32, len(ix.Symbols)), make([][]int32, len(ix.Symbols))
	for n := range ix.Calls {
		c := &ix.Calls[n]
		if c.Caller >= 0 {
			ix.from[c.Caller] = append(ix.from[c.Caller], int32(n))
		}
		for _, t := range c.Targets {
			ix.to[t] = append(ix.to[t], int32(n))
		}
	}
}

func moduleOf(gomod string) string {
	for line := range strings.Lines(gomod) {
		if name, ok := strings.CutPrefix(strings.TrimSpace(line), "module "); ok {
			name, _, _ = strings.Cut(name, "//")
			return strings.Trim(strings.TrimSpace(name), "\"`")
		}
	}
	return ""
}

// family is the language as far as names are shared: C and C++ call each other, and so
// do JavaScript and TypeScript.
func family(lang string) string {
	switch lang {
	case "typescript":
		return "javascript"
	case "cpp":
		return "c"
	}
	return lang
}

// place sets the package of a file, and where its names are visible.
func (f *FileInfo) place(modules map[string]string) {
	f.dir = path.Dir(f.Path)
	lang := family(f.Lang)
	f.complete = lang == "go" || lang == "python" || lang == "java" || lang == "rust" ||
		lang == "javascript" && (len(f.Imports) > 0 || strings.Contains(f.Masked, "export") || strings.Contains(f.Masked, "require"))
	switch lang {
	case "go":
		name := f.Package
		f.Package = strings.TrimPrefix(f.dir, ".")
		for dir := f.dir; ; dir = path.Dir(dir) {
			if module := modules[dir]; module != "" {
				f.Package = path.Join(module, strings.TrimPrefix(strings.TrimPrefix(f.dir, strings.TrimSuffix(dir, ".")), "/"))
				break
			}
			if dir == "." || dir == "/" {
				break
			}
		}
		if strings.HasSuffix(name, "_test") && f.Test {
			f.Package += "_test"
		}
		f.scope, f.module = lang+":"+f.Package, name
	case "java", "csharp", "php":
		f.scope = lang + ":" + f.Package
		if f.Package == "" {
			f.Package = f.dir
		}
	case "ruby", "c":
		f.scope, f.Package = lang+":", f.dir
	default:
		f.scope, f.Package = lang+":"+f.Path, f.dir
	}
}
