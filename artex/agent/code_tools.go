package agent

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/codegraph"
	"github.com/Autumn-27/artex/sourceintel"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// The source tools answer questions about a source tree in the working directory. They
// read files and never run, build or fetch anything.

const (
	codeCallTime    = 90 * time.Second // of one call, the wait for another one included
	codeIndexTime   = 60 * time.Second // of that for the index, so that a question is left time
	codeAnswerBytes = 28_000           // of the whole result. The harness cuts at 30,000

	maxCodeIndexes    = 4
	maxCodeIndexBytes = 256 << 20
	codeIndexRest     = 15 * time.Minute // without a question, all of them are let go
)

// codeStaticNote stands in front of every answer.
const codeStaticNote = "Static reading of the source: places to read and to test. Nothing here is a finding, and what is missing here can still exist."

func codeSymbols(t *ToolSet) actool.CoreTool {
	type input struct {
		Dir   string `json:"dir"`
		Query string `json:"query"`
		Lang  string `json:"lang"`
		Kind  string `json:"kind"`
		Limit int    `json:"limit"`
	}
	return codeTool(t, "code_symbols",
		"Find functions, methods and classes in a source tree of your working directory, without reading the files. Languages: Go, Python, JavaScript, TypeScript, Java, PHP, Ruby, C#, Rust, C, C++. "+
			"Returns name, file and lines, parameters, the number of callers, and for a request handler its method and path. Start here to learn where a name is, then use code_callgraph or read the lines.",
		obj(map[string]any{
			"dir":   codeDirField(),
			"query": str("part of a name, or file:line for the function there; empty: entry points and route handlers"),
			"lang":  str("go, python, javascript, typescript, java, php, ruby, csharp, rust, c or cpp"),
			"kind":  str("function, method, class, struct, interface, trait, enum or module"),
			"limit": intp("default 50, at most 200"),
		}, "dir"), true,
		func(ctx context.Context, dir string, in input) (codeAnswer, error) {
			ix, err := t.codeIndex(ctx, dir, in.Dir)
			if err != nil {
				return codeAnswer{}, err
			}
			res := ix.FindSymbols(codegraph.SymbolQuery{Query: belowCodeDir(ix, in.Dir, in.Query), Lang: in.Lang, Kind: in.Kind, Limit: in.Limit})
			return codeAnswer{data: &res, less: "Ask with a longer query, lang or kind.",
				lists: []codeList{listOf("symbols", &res.Symbols), listOf("truncated", &res.Truncated)}}, nil
		})
}

func codeCallgraph(t *ToolSet) actool.CoreTool {
	type input struct {
		Dir       string `json:"dir"`
		Symbol    string `json:"symbol"`
		Direction string `json:"direction"`
		MaxDepth  int    `json:"max_depth"`
	}
	return codeTool(t, "code_callgraph",
		"Who calls a function (callers), or what it calls (callees), in a source tree of your working directory. Use it to see which routes reach a function or the line of a dangerous call, or what a handler does. "+
			"certainty exact: an import, a type or the class it is in points to this function; name: only the name fits, or it is one of several: check it. A missing edge proves nothing: calls through interfaces, reflection or frameworks can be unseen. When a name fits several functions, the answer lists them: ask again with file:line.",
		obj(map[string]any{
			"dir":       codeDirField(),
			"symbol":    str("function of this tree: whole name such as Load or Store.Load, or file:line in it. For one of a library: file:line of a call to it"),
			"direction": map[string]any{"type": "string", "enum": []any{"callers", "callees"}, "description": "default callers"},
			"max_depth": intp("calls to follow, 1 to 4, default 2"),
		}, "dir", "symbol"), true,
		func(ctx context.Context, dir string, in input) (codeAnswer, error) {
			ix, err := t.codeIndex(ctx, dir, in.Dir)
			if err != nil {
				return codeAnswer{}, err
			}
			res, err := ix.Graph(codegraph.GraphQuery{Symbol: belowCodeDir(ix, in.Dir, in.Symbol), Direction: in.Direction, MaxDepth: in.MaxDepth})
			if err != nil {
				return codeAnswer{}, err
			}
			nodes := listOf("nodes", &res.Nodes)
			cut := nodes.cut
			nodes.cut = func(n int) {
				cut(n)
				kept := map[int]bool{-1: true} // code outside of functions, or outside of the tree
				if res.Symbol != nil {
					kept[res.Symbol.ID] = true
				}
				for _, s := range res.Nodes {
					kept[s.ID] = true
				}
				res.Edges = slices.DeleteFunc(res.Edges, func(e codegraph.GraphEdge) bool { return !kept[e.From] || !kept[e.To] })
			}
			return codeAnswer{data: &res, less: "Ask with a smaller max_depth, or for one of the functions shown.",
				lists: []codeList{nodes, listOf("edges", &res.Edges), listOf("candidates", &res.Candidates), listOf("truncated", &res.Truncated)}}, nil
		})
}

func codeTaintSlice(t *ToolSet) actool.CoreTool {
	type input struct {
		Dir        string   `json:"dir"`
		Sources    []string `json:"sources"`
		Sinks      []string `json:"sinks"`
		Sanitizers []string `json:"sanitizers"`
		MaxDepth   int      `json:"max_depth"`
		Under      string   `json:"under"`
		Limit      int      `json:"limit"`
	}
	patterns := func(desc string) map[string]any {
		return map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": desc}
	}
	return codeTool(t, "code_taint_slice",
		"Follow a value from where input enters (sources) to a dangerous call (sinks) through the functions of a source tree in your working directory. Each path lists its steps with file:line, and the checks passed on the way. "+
			"A path is a way to test, not a vulnerability: without sinks it ends at every risky statement known, also SQL with bound parameters. sanitizers sorts out paths through functions you know to be safe. unmatched names patterns found nowhere there. No path proves nothing.",
		obj(map[string]any{
			"dir":        codeDirField(),
			"sources":    patterns("whole names of calls or accesses, such as r.FormValue, request.args, req.body, getParameter, $_GET; or re: and a regular expression for a statement"),
			"sinks":      patterns("same form; empty: the known dangerous calls"),
			"sanitizers": patterns("same form"),
			"max_depth":  intp("calls inside of each other, 1 to 5, default 3"),
			"under":      str("only sources in files below this path in dir"),
			"limit":      intp("paths, default 20, at most 50"),
		}, "dir", "sources"), true,
		func(ctx context.Context, dir string, in input) (codeAnswer, error) {
			ix, err := t.codeIndex(ctx, dir, in.Dir)
			if err != nil {
				return codeAnswer{}, err
			}
			if in.Under = belowCodeDir(ix, in.Dir, in.Under); in.Under == "." {
				in.Under = ""
			}
			if !slices.ContainsFunc(ix.Files, func(f *codegraph.FileInfo) bool { return strings.HasPrefix(f.Path, in.Under) }) {
				return codeAnswer{}, fmt.Errorf("no source file of dir is below %q", in.Under)
			}
			res, err := ix.Slice(ctx, codegraph.SliceQuery{Sources: in.Sources, Sinks: in.Sinks, Sanitizers: in.Sanitizers, MaxDepth: in.MaxDepth, Limit: in.Limit, Under: in.Under})
			if err != nil {
				return codeAnswer{}, err
			}
			return codeAnswer{data: &res, less: "Ask with under, a smaller limit or fewer sources and sinks.",
				lists: []codeList{listOf("paths", &res.Paths), listOf("blocked", &res.Blocked), listOf("sources", &res.Sources), listOf("sinks", &res.Sinks),
					listOf("sanitizers", &res.Sanitizers), listOf("unmatched", &res.Unmatched), listOf("truncated", &res.Truncated)}}, nil
		})
}

func codeDirField() map[string]any {
	return str("source directory, relative to your working directory (. for itself), or ../shared/...")
}

// belowCodeDir takes dir off the name of a file that the index has only without it. Leads
// and facts name a file as it is seen from the working directory, the index from dir.
func belowCodeDir(ix *codegraph.Index, dir, name string) string {
	name = strings.TrimPrefix(name, "./")
	file, _, _ := strings.Cut(name, ":")
	if slices.ContainsFunc(ix.Files, func(f *codegraph.FileInfo) bool { return strings.HasPrefix(f.Path, file) }) {
		return name
	}
	return strings.TrimPrefix(name, filepath.ToSlash(filepath.Clean(dir))+"/")
}

// codeTool builds one of the source tools. run gets the working directory of the call.
func codeTool[In any](t *ToolSet, name, description string, schema map[string]any, readOnly bool, run func(ctx context.Context, dir string, in In) (codeAnswer, error)) actool.CoreTool {
	flag := func(json.RawMessage) bool { return readOnly }
	return actool.Build(actool.Spec{
		Name: name, Description: description, Schema: schema, ReadOnly: flag, Concurrent: flag,
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (res actool.Result, err error) {
			defer func() {
				// A source file that breaks a reader must not end the server.
				if p := recover(); p != nil {
					slog.Warn("source tool panicked", "tool", name, "panic", p, "stack", string(debug.Stack()))
					res, err = actool.Errorf(name+": internal error, the source could not be read this way. Read the files yourself"), nil
				}
			}()
			if t.taskID <= 0 || tc == nil {
				return actool.Errorf(name + " works only inside a task"), nil
			}
			var in In
			if err := json.Unmarshal(input, &in); err != nil {
				return actool.Errorf(name + ": invalid input: " + err.Error()), nil
			}
			ctx, cancel := context.WithTimeout(ctx, codeCallTime)
			defer cancel()
			answer, err := run(ctx, tc.WorkingDir, in)
			if err != nil {
				// An error can quote the repository.
				return actool.Errorf(name + ": " + sourceintel.BoundSnippet(err.Error(), 500)), nil
			}
			text, err := answer.text(name)
			if err != nil {
				return actool.Errorf(name + ": " + err.Error()), nil
			}
			return actool.Text(text), nil
		},
	})
}

// codeAnswer is what a source tool found. lists are the lists in data that can be cut
// to make it fit, and less tells how to ask for less.
type codeAnswer struct {
	data  any
	lists []codeList
	less  string
}

type codeList struct {
	name string
	size func() (entries, bytes int)
	cut  func(entries int)
}

func listOf[T any](name string, list *[]T) codeList {
	return codeList{name,
		func() (int, int) {
			b, _ := json.Marshal(*list)
			return len(*list), len(b)
		},
		func(n int) { *list = (*list)[:n] }}
}

// text writes the answer. While it is too long, the largest list loses its last quarter.
func (a *codeAnswer) text(name string) (string, error) {
	found := make([]int, len(a.lists))
	for i, l := range a.lists {
		found[i], _ = l.size()
	}
	env := newDataEnvelope()
	for {
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(a.data); err != nil {
			return "", errors.New("the answer could not be encoded")
		}
		var short []string
		largest, entries, most := -1, 0, 0
		for i, l := range a.lists {
			n, size := l.size()
			if n < found[i] {
				short = append(short, fmt.Sprintf("%s (%d of %d)", l.name, n, found[i]))
			}
			if n > 0 && size > most {
				largest, entries, most = i, n, size
			}
		}
		note := codeStaticNote
		if len(short) > 0 {
			note += " To keep the answer short, the last entries of these lists are left out: " + strings.Join(short, ", ") + ". " + a.less
		}
		if b.Len() <= codeAnswerBytes {
			out := note + env.intro() + "\n\n" + env.wrap(name, redactJSONStrings(strings.TrimSpace(b.String())))
			if len(out) <= codeAnswerBytes {
				return out, nil
			}
		}
		if largest < 0 {
			return "", errors.New("the answer is too long to show. " + a.less)
		}
		a.lists[largest].cut(entries * 3 / 4)
	}
}

// redactJSONStrings takes secrets out of the strings of a JSON text, so that it stays one.
func redactJSONStrings(text string) string {
	var b strings.Builder
	for {
		start := strings.IndexByte(text, '"')
		if start < 0 {
			return b.String() + text
		}
		end := start + 1
		for text[end] != '"' {
			if text[end] == '\\' {
				end++
			}
			end++
		}
		quoted := text[start : end+1]
		var s string
		if json.Unmarshal([]byte(quoted), &s) == nil {
			if clean := sourceintel.RedactSecrets(s); clean != s {
				raw, _ := json.Marshal(clean)
				quoted = string(raw)
			}
		}
		b.WriteString(text[:start])
		b.WriteString(quoted)
		text = text[end+1:]
	}
}

// codePlace finds the directory that a path of a call is read below: the working
// directory, or the shared one of the task. field is the name of the parameter.
func (t *ToolSet) codePlace(workingDir, field, path string) (dir, rel string, err error) {
	switch {
	case strings.TrimSpace(path) == "":
		return "", "", errors.New(field + " is required")
	case strings.TrimSpace(t.workBase) == "" || strings.TrimSpace(workingDir) == "":
		return "", "", errors.New("no working directory for this run")
	case strings.ContainsRune(path, 0) || filepath.IsAbs(path):
		return "", "", errors.New(field + " must be relative to the working directory")
	case !slices.Contains(strings.Split(filepath.ToSlash(path), "/"), ".."):
		return workingDir, filepath.Clean(path), nil
	}
	in, _ := json.Marshal(map[string]string{"path": path})
	if shared, in, ok := sharedDirCall(t.workBase, workingDir, in); ok {
		var call struct{ Path string }
		if json.Unmarshal(in, &call) == nil {
			if rel, err := filepath.Rel(shared, call.Path); err == nil {
				return shared, rel, nil
			}
		}
	}
	return "", "", errors.New(field + " is outside the working directory. ../shared of this task is the only other place")
}

// inCodeDir runs read on a directory that a call names, with the identity of the file
// tools. It returns the absolute path of that directory. No part of the path below the
// working directory may be a symlink.
func (t *ToolSet) inCodeDir(ctx context.Context, workingDir, field, path string, read func(root *os.Root) error) (string, error) {
	dir, rel, err := t.codePlace(workingDir, field, path)
	if err != nil {
		return "", err
	}
	idErr := RunAsRunIdentity(ctx, func() {
		var w *workRoot
		if w, err = openWorkRoot(t.workBase, dir); err != nil {
			return
		}
		defer w.Close()
		at := "."
		for part := range strings.SplitSeq(rel, string(filepath.Separator)) {
			at = filepath.Join(at, part)
			fi, serr := w.Lstat(at)
			switch {
			case serr != nil:
				err = fmt.Errorf("%s: %w", field, serr)
			case fi.Mode()&os.ModeSymlink != 0:
				err = errors.New(field + ": symlinks are not followed")
			case !fi.IsDir():
				err = errors.New(field + " must be a directory")
			}
			if err != nil {
				return
			}
		}
		// With the dot behind it only a directory can be opened. A pipe that took its place
		// since would wait for a writer.
		root, oerr := w.OpenRoot(rel + string(filepath.Separator) + ".")
		if oerr != nil {
			err = fmt.Errorf("%s: %w", field, oerr)
			return
		}
		defer root.Close()
		err = read(root)
	})
	return filepath.Join(dir, rel), cmp.Or(idErr, err)
}

// codeIndex returns the index of a source tree, from the cache when nothing in it changed.
func (t *ToolSet) codeIndex(ctx context.Context, workingDir, path string) (*codegraph.Index, error) {
	ctx, cancel := context.WithTimeout(ctx, codeIndexTime)
	defer cancel()
	deadline, _ := ctx.Deadline()
	lim := codegraph.Limits{Deadline: deadline}

	key := codeIndexKey{task: t.taskID}
	var err error
	key.dir, err = t.inCodeDir(ctx, workingDir, "dir", path, func(root *os.Root) (err error) {
		key.state, err = codegraph.Fingerprint(ctx, root, lim)
		return err
	})
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return nil, errors.New("there was no time to list the files: name a directory deeper in the tree as dir")
	}
	if err != nil {
		return nil, err
	}
	return codeIndexes.get(ctx, key, func() (*codegraph.Index, bool, error) {
		var src *codegraph.Source
		_, err := t.inCodeDir(ctx, workingDir, "dir", path, func(root *os.Root) (err error) {
			src, err = codegraph.Load(ctx, root, lim)
			return err
		})
		if err != nil {
			return nil, false, err
		}
		ix := codegraph.Build(ctx, src, lim)
		whole := !timeOver(ctx)
		if len(ix.Files) == 0 {
			if whole {
				return nil, false, errors.New("dir holds no source file of a known language")
			}
			return nil, false, errors.New("the time was over before a file was read: name a directory deeper in the tree as dir")
		}
		ix.Truncated = append(ix.Truncated, skippedFiles(src)...)
		return ix, whole, nil
	})
}

// timeOver reports whether a call has no time left, so that what it found can be a part.
func timeOver(ctx context.Context) bool {
	deadline, ok := ctx.Deadline()
	return ctx.Err() != nil || ok && !time.Now().Before(deadline)
}

// skippedFiles says which files of a tree were not read.
func skippedFiles(src *codegraph.Source) (notes []string) {
	for _, why := range slices.Sorted(maps.Keys(src.Skipped)) {
		notes = append(notes, fmt.Sprintf("%d files are left out: %s", src.Skipped[why], why))
	}
	return notes
}

// codeIndexKey names the state of a source tree. A task never gets the index of another.
type codeIndexKey struct {
	task       int64
	dir, state string
}

type codeIndexEntry struct {
	key codeIndexKey
	ix  *codegraph.Index
}

// codeIndexCache keeps the indexes used last. Building one takes much memory and every
// core, so the whole server builds one at a time.
type codeIndexCache struct {
	slot chan struct{}
	mu   sync.Mutex
	kept []codeIndexEntry // the one used last at the end
	idle *time.Timer
}

func newCodeIndexCache() *codeIndexCache { return &codeIndexCache{slot: make(chan struct{}, 1)} }

var codeIndexes = newCodeIndexCache()

// get returns the index for key, or builds it. build also says whether to keep it.
func (c *codeIndexCache) get(ctx context.Context, key codeIndexKey, build func() (*codegraph.Index, bool, error)) (*codegraph.Index, error) {
	if ix := c.find(key); ix != nil {
		return ix, nil
	}
	release, err := c.hold(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	if ix := c.find(key); ix != nil { // the call that this one waited for built it
		return ix, nil
	}
	ix, keep, err := build()
	if err == nil && keep {
		c.keep(key, ix)
	}
	return ix, err
}

// hold waits until no other source tree is read.
func (c *codeIndexCache) hold(ctx context.Context) (release func(), err error) {
	select {
	case c.slot <- struct{}{}:
		return func() { <-c.slot }, nil
	case <-ctx.Done():
		return nil, errors.New("another source tree is being read, and the time of this call is over: call again")
	}
}

func (c *codeIndexCache) find(key codeIndexKey) *codegraph.Index {
	c.mu.Lock()
	defer c.mu.Unlock()
	i := slices.IndexFunc(c.kept, func(e codeIndexEntry) bool { return e.key == key })
	if i < 0 {
		return nil
	}
	e := c.kept[i]
	c.kept = append(slices.Delete(c.kept, i, i+1), e)
	c.used()
	return e.ix
}

// used starts the time anew after which the indexes are let go. The caller holds mu.
func (c *codeIndexCache) used() {
	if c.idle != nil {
		c.idle.Stop()
	}
	c.idle = time.AfterFunc(codeIndexRest, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.kept = nil
	})
}

// keep adds an index in place of an older one of the same directory, and lets those go
// that were not used for longest. The new one stays even when it is too large.
func (c *codeIndexCache) keep(key codeIndexKey, ix *codegraph.Index) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.kept = slices.DeleteFunc(c.kept, func(e codeIndexEntry) bool { return e.key.task == key.task && e.key.dir == key.dir })
	c.kept = append(c.kept, codeIndexEntry{key, ix})
	size := int64(0)
	for _, e := range c.kept {
		size += e.ix.Bytes()
	}
	for len(c.kept) > 1 && (len(c.kept) > maxCodeIndexes || size > maxCodeIndexBytes) {
		size -= c.kept[0].ix.Bytes()
		c.kept = slices.Delete(c.kept, 0, 1)
	}
	c.used()
}
