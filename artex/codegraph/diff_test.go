package codegraph

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/codegraph/gitobj"
	"github.com/Autumn-27/artex/sourceintel"
)

// diffStore writes a repository with loose objects.
type diffStore struct {
	t    testing.TB
	dir  string
	date int
}

func newDiffStore(t testing.TB) *diffStore {
	s := &diffStore{t: t, dir: t.TempDir()}
	s.write("HEAD", "ref: refs/heads/main\n")
	return s
}

func (s *diffStore) write(name, content string) {
	s.t.Helper()
	name = filepath.Join(s.dir, ".git", name)
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		s.t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(content), 0o644); err != nil {
		s.t.Fatal(err)
	}
}

func (s *diffStore) object(kind, data string) string {
	full := fmt.Sprintf("%s %d\x00%s", kind, len(data), data)
	id := fmt.Sprintf("%x", sha1.Sum([]byte(full)))
	var b bytes.Buffer
	w, _ := zlib.NewWriterLevel(&b, zlib.BestSpeed)
	w.Write([]byte(full))
	w.Close()
	s.write("objects/"+id[:2]+"/"+id[2:], b.String())
	return id
}

// tree stores files whose paths start with prefix. A content that starts with "link:" is
// a symbolic link.
func (s *diffStore) tree(files map[string]string, prefix string) string {
	entries := map[string]string{}
	for path, content := range files {
		rest, ok := strings.CutPrefix(path, prefix)
		if !ok {
			continue
		}
		dir, _, isDir := strings.Cut(rest, "/")
		mode, id := "100644", ""
		if isDir {
			mode = "40000"
			if entries[dir] != "" {
				continue
			}
			id = s.tree(files, prefix+dir+"/")
		} else {
			if strings.HasPrefix(content, "link:") {
				mode = "120000"
			}
			id = s.object("blob", content)
		}
		raw, _ := hex.DecodeString(id)
		entries[dir] = mode + " " + dir + "\x00" + string(raw)
	}
	text := ""
	for _, name := range slices.Sorted(maps.Keys(entries)) {
		text += entries[name]
	}
	return s.object("tree", text)
}

func (s *diffStore) commit(branch string, files map[string]string, parents ...string) string {
	s.date++
	text := "tree " + s.tree(files, "") + "\n"
	for _, p := range parents {
		text += "parent " + p + "\n"
	}
	id := s.object("commit", text+fmt.Sprintf("author A <a@example.test> %d +0000\ncommitter A <a@example.test> %d +0000\n\nm\n", s.date, s.date))
	s.write("refs/heads/"+branch, id+"\n")
	return id
}

func (s *diffStore) open(lim gitobj.Limits) *gitobj.Repo {
	s.t.Helper()
	root, err := os.OpenRoot(s.dir)
	if err != nil {
		s.t.Fatal(err)
	}
	s.t.Cleanup(func() { root.Close() })
	r, err := gitobj.Open(root, lim)
	if err != nil {
		s.t.Fatal(err)
	}
	s.t.Cleanup(func() { r.Close() })
	return r
}

func diffFiles(text string) map[string]string {
	files := map[string]string{}
	for _, f := range tree(text).Files {
		files[f.Path] = f.Content
	}
	return files
}

func commitSurface(ctx context.Context, repo *gitobj.Repo, q DiffQuery, lim Limits) (*DiffResult, error) {
	finish, err := DiffSurface(ctx, repo, q, lim)
	if err != nil {
		return nil, err
	}
	return finish(), nil
}

func diffSource(files map[string]string) *Source {
	src := &Source{}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		if Wanted(name) {
			src.Files = append(src.Files, File{name, files[name]})
		}
	}
	return src
}

// diffPatch writes each changed file as one hunk with all of its lines, or with no lines
// around the changed ones.
func diffPatch(old, now map[string]string, bare bool) string {
	var b strings.Builder
	split := func(s string) []string { return strings.Split(strings.TrimSuffix(s, "\n"), "\n") }
	for _, name := range slices.Sorted(maps.Keys(now)) {
		if _, ok := old[name]; !ok {
			lines := split(now[name])
			fmt.Fprintf(&b, "diff --git a/%s b/%s\nnew file mode 100644\n--- /dev/null\n+++ b/%s\n@@ -0,0 +1,%d @@\n+%s\n", name, name, name, len(lines), strings.Join(lines, "\n+"))
		}
	}
	for _, name := range slices.Sorted(maps.Keys(old)) {
		text, ok := now[name]
		if text == old[name] {
			continue
		}
		before := split(old[name])
		if !ok {
			fmt.Fprintf(&b, "diff --git a/%s b/%s\ndeleted file mode 100644\n--- a/%s\n+++ /dev/null\n@@ -1,%d +0,0 @@\n-%s\n", name, name, name, len(before), strings.Join(before, "\n-"))
			continue
		}
		after := split(text)
		fmt.Fprintf(&b, "diff --git a/%s b/%s\n--- a/%s\n+++ b/%s\n", name, name, name, name)
		if !bare {
			fmt.Fprintf(&b, "@@ -1,%d +1,%d @@\n", len(before), len(after))
		}
		at := 0
		context := func(to int) {
			for ; at < to; at++ {
				if !bare {
					b.WriteString(" " + before[at] + "\n")
				}
			}
		}
		for _, h := range gitobj.DiffLines([]byte(old[name]), []byte(text)) {
			from, to := h.OldStart-1, h.NewStart-1
			if h.OldLines == 0 {
				from++
			}
			if h.NewLines == 0 {
				to++
			}
			context(from)
			if bare {
				fmt.Fprintf(&b, "@@ -%d,%d +%d,%d @@\n", h.OldStart, h.OldLines, h.NewStart, h.NewLines)
			}
			for ; at < from+h.OldLines; at++ {
				b.WriteString("-" + before[at] + "\n")
			}
			for n := range h.NewLines {
				b.WriteString("+" + after[to+n] + "\n")
			}
		}
		context(len(before))
	}
	return b.String()
}

// diffShow writes an answer as lines.
func diffShow(res *DiffResult) []string {
	var out []string
	add := func(format string, args ...any) {
		line := strings.TrimSpace(fmt.Sprintf(format, args...))
		out = append(out, strings.Join(strings.Fields(line), " "))
	}
	flag := func(on bool, name string) string {
		if on {
			return name
		}
		return ""
	}
	for _, f := range res.Files {
		add("file %s %s %s +%d -%d %s", f.Status, f.OldPath, f.Path, f.Added, f.Removed, f.Note)
	}
	for _, g := range res.GuardChanges {
		add("guard %s %s in %s %s:%d old %d [%s] [%s]", g.Change, strings.Join(g.Names, ","), g.Function, g.File, g.Line, g.OldLine, g.Was, g.Now)
	}
	for _, e := range res.EntryPoints {
		steps := ""
		for _, s := range e.Steps {
			steps += " > " + s.At + " " + s.In
		}
		add("entry %s %s %s %s %s:%d %s %s %d %s%s", e.Kind, e.Method, e.Path, e.Handler, e.File, e.Line, flag(e.New, "new"), flag(e.Guard, "guard"), e.Distance, e.Certainty, steps)
	}
	for _, f := range res.Functions {
		add("func %s %s %s:%d +%d -%d %s %s %s", f.Status, f.Name, f.File, f.Line, f.Added, f.Removed, flag(f.Guard, "guard"), f.MovedFrom, strings.Join(f.StillCalled, ","))
	}
	for _, s := range res.Sinks {
		add("sink %s %s %s:%d", s.Kind, s.Function, s.File, s.Line)
	}
	for _, c := range res.Config {
		add("config %s %s %s", c.Status, c.Kind, c.Path)
	}
	for _, p := range res.Unmapped {
		add("outside %s:%d +%d -%d [%s]", p.File, p.Line, p.Added, p.Removed, p.Snippet)
	}
	for _, m := range res.Middleware {
		add("middleware %s %s:%d %d", m.Function, m.File, m.Line, m.Routes)
	}
	if res.CommentsOnly+res.InTests > 0 {
		add("left out: comments %d tests %d", res.CommentsOnly, res.InTests)
	}
	for _, n := range res.Truncated {
		add("note %s", n)
	}
	return out
}

// diffBoth asks about a change as two commits and as a patch, and checks that the answers
// are the same.
func diffBoth(t *testing.T, old, now map[string]string, q DiffQuery) *DiffResult {
	t.Helper()
	s := newDiffStore(t)
	first := s.commit("base", old)
	s.commit("main", now, first)
	q.Base = "base"
	res, err := commitSurface(context.Background(), s.open(gitobj.Limits{}), q, Limits{})
	if err != nil {
		t.Fatal(err)
	}
	for _, bare := range []bool{false, true} {
		patch, err := PatchSurface(context.Background(), diffSource(now), []byte(diffPatch(old, now, bare)), q, Limits{})
		if err != nil {
			t.Fatal(err)
		}
		patch.Base, patch.Head, patch.MergeBase = res.Base, res.Head, res.MergeBase
		for i := range patch.Files {
			if f := &patch.Files[i]; f.Note == diffOutput {
				f.Added, f.Removed = 0, 0 // only the patch knows them
			}
		}
		a, _ := json.Marshal(res)
		b, _ := json.Marshal(patch)
		if !bytes.Equal(a, b) {
			t.Errorf("the commits and the patch give different answers:\n%s\n%s", a, b)
		}
	}
	surface, _ := json.Marshal(res.Surface)
	if parsed, err := sourceintel.ParseSurfaceJSON(surface); err != nil || parsed.SurfaceHash() != res.Surface.SurfaceHash() {
		t.Errorf("the surface is not the one that was written: %v\n%s", err, surface)
	}
	return res
}

// diffApply returns the files after a change. A file with the content DELETED is gone.
func diffApply(old map[string]string, change string) map[string]string {
	now := maps.Clone(old)
	for name, content := range diffFiles(change) {
		if now[name] = content; content == "DELETED\n" {
			delete(now, name)
		}
	}
	return now
}

func diffWant(t *testing.T, res *DiffResult, want string) {
	t.Helper()
	if got := strings.Join(diffShow(res), "\n"); got != strings.TrimSpace(want) {
		t.Errorf("got:\n%s\nwant:\n%s", got, strings.TrimSpace(want))
	}
}

func TestDiffCases(t *testing.T) {
	for _, c := range diffCases {
		t.Run(c.name, func(t *testing.T) {
			old := diffFiles(c.files)
			diffWant(t, diffBoth(t, old, diffApply(old, c.change), DiffQuery{}), c.want)
		})
	}
}

const diffSmall = `
-- a.go --
package a

func routes(mux *http.ServeMux) { mux.HandleFunc("GET /a", serve) }

func serve(w http.ResponseWriter, r *http.Request) { help(1) }

func help(n int) {}
`

func diffAsk(t *testing.T, repo *gitobj.Repo, q DiffQuery, lim Limits) *DiffResult {
	t.Helper()
	res, err := commitSurface(context.Background(), repo, q, lim)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestDiffRevisions(t *testing.T) {
	s := newDiffStore(t)
	start := diffFiles(diffSmall)
	first := s.commit("main", start)
	newer := maps.Clone(start)
	newer["b.go"] = "package a\n\nfunc onlyOnTheBase() {}\n"
	base := s.commit("base", newer, first)
	changed := maps.Clone(start)
	changed["a.go"] = strings.Replace(start["a.go"], "help(n int) {}", "help(n int) { n++ }", 1)
	head := s.commit("main", changed, first)
	repo := s.open(gitobj.Limits{})

	const want = `
file modified a.go +1 -1
entry route GET /a serve a.go:3 1 exact > a.go:5 serve > a.go:7 help
func modified help a.go:7 +1 -1`
	res := diffAsk(t, repo, DiffQuery{Base: "base"}, Limits{})
	diffWant(t, res, want)
	if res.Base != base[:12] || res.Head != head[:12] || res.MergeBase != first[:12] || res.Partial {
		t.Errorf("commits %s %s %s, partial %v", res.Base, res.Head, res.MergeBase, res.Partial)
	}
	diffWant(t, diffAsk(t, repo, DiffQuery{Base: "base", Head: "refs/heads/main"}, Limits{}), want)

	same := diffAsk(t, repo, DiffQuery{Base: "main"}, Limits{})
	diffWant(t, same, "")
	if text, _ := json.Marshal(same); bytes.Contains(text, []byte("null")) || same.FilesTotal != 0 {
		t.Errorf("the empty answer: %s", text)
	}

	for _, q := range []DiffQuery{{}, {Base: " "}, {Base: "nowhere"}, {Base: "main", Head: "nowhere"}, {Base: "main:a.go"}, {Base: strings.Repeat("0", 40)}} {
		if res, err := commitSurface(context.Background(), repo, q, Limits{}); err == nil {
			t.Errorf("%+v: no error but %v", q, diffShow(res))
		}
	}
	if _, err := commitSurface(context.Background(), repo, DiffQuery{Base: "nowhere"}, Limits{}); !errors.Is(err, gitobj.ErrUnknownRevision) {
		t.Errorf("an unknown revision: %v", err)
	}
	for _, q := range []DiffQuery{{Base: "main", Head: first}, {Base: "base", Head: first}} {
		if _, err := commitSurface(context.Background(), repo, q, Limits{}); err == nil || !strings.Contains(err.Error(), "head is older than base") {
			t.Errorf("the wrong way round: %v", err)
		}
	}
}

func TestDiffUnrelatedAndShallow(t *testing.T) {
	s := newDiffStore(t)
	start := diffFiles(diffSmall)
	s.commit("base", start)
	changed := maps.Clone(start)
	changed["a.go"] = strings.Replace(start["a.go"], "help(n int) {}", "help(n int) { n++ }", 1)
	// The parent is not in the repository, as at the end of a shallow clone.
	head := s.commit("main", changed, strings.Repeat("ab", 20))
	s.write("shallow", head+"\n")
	res := diffAsk(t, s.open(gitobj.Limits{}), DiffQuery{Base: "base"}, Limits{})
	if !res.Partial || res.MergeBase != "" || len(res.Truncated) != 1 || !strings.HasPrefix(res.Truncated[0], "no common commit was found") {
		t.Errorf("partial %v, merge base %q, %q", res.Partial, res.MergeBase, res.Truncated)
	}
	if len(res.Functions) != 1 || len(res.EntryPoints) != 1 {
		t.Errorf("got %q", diffShow(res))
	}
}

func TestDiffMissingBlob(t *testing.T) {
	s := newDiffStore(t)
	start := diffFiles(diffSmall)
	start["gone.go"] = "package a\n\nfunc gone() {}\n"
	start["far.go"] = "package a\n\nfunc far() {}\n"
	first := s.commit("base", start)
	changed := maps.Clone(start)
	changed["gone.go"] = "package a\n\nfunc gone() { help(1) }\n"
	s.commit("main", changed, first)
	for _, name := range []string{"gone.go", "far.go"} {
		id := s.object("blob", start[name])
		if err := os.Remove(filepath.Join(s.dir, ".git/objects", id[:2], id[2:])); err != nil {
			t.Fatal(err)
		}
	}
	res := diffAsk(t, s.open(gitobj.Limits{}), DiffQuery{Base: "base"}, Limits{})
	diffWant(t, res, `
file modified gone.go +0 -0 `+diffNotStored+`
note 1 changed source files are left out, the first is gone.go: `+diffNotStored+`
note 1 unchanged source files are `+diffNotStored)
	if !res.Partial {
		t.Error("the answer is not marked as partial")
	}
}

func TestDiffContents(t *testing.T) {
	const code = "package a\n\nfunc one() {\n\ttwo(1)\n}\n"
	long := "package a\n\nfunc one() {\n" + strings.Repeat("\ttwo(1)\n", 200) + "}\n"
	const symlink = "link:../../etc/passwd"
	for name, c := range map[string]struct {
		file, old, now string
		want           string
		partial        bool
	}{
		"binary":              {"a.go", code, "\x00\x01\x02", "file modified a.go +0 -0 binary", false},
		"only the line ends":  {"a.go", code, strings.ReplaceAll(code, "\n", "\r\n"), "file modified a.go +0 -0 " + diffLineEnds, false},
		"only the last one":   {"a.go", code, strings.TrimSpace(code), "file modified a.go +0 -0 " + diffLineEnds, false},
		"with new line ends":  {"a.go", code, strings.ReplaceAll(strings.Replace(code, "1", "2", 1), "\n", "\r\n"), "file modified a.go +1 -1\nfunc modified one a.go:3 +1 -1", false},
		"with CRLF":           {"a.go", strings.ReplaceAll(code, "\n", "\r\n"), strings.ReplaceAll(strings.Replace(code, "1", "2", 1), "\n", "\r\n"), "file modified a.go +1 -1\nfunc modified one a.go:3 +1 -1", false},
		"too large":           {"a.go", code, long, "file modified a.go +0 -0 too large\nnote 1 changed source files are left out, the first is a.go: too large", true},
		"emptied":             {"a.go", code, "", "file modified a.go +0 -5\nfunc removed one a.go:3 +0 -3", false},
		"filled":              {"a.go", "", code, "file modified a.go +5 -0\nfunc added one a.go:3 +3 -0", false},
		"now a symbolic link": {"a.go", code, symlink, "file deleted a.go +0 -5\nfunc removed one a.go:3 +0 -3", false},
		"does not parse":      {"a.go", code, strings.Replace(code, "}", "if {{{ (", 1), "file modified a.go +1 -1\nfunc modified one a.go:3 +1 -1\nnote syntax error, read as far as possible: 1 files, the first is a.go", true},
		"no UTF-8":            {"a.go", code, strings.Replace(code, "1", "\"\xff\xfe\"", 1), "file modified a.go +1 -1\nfunc modified one a.go:3 +1 -1\nnote syntax error, read as far as possible: 1 files, the first is a.go", true},
	} {
		t.Run(name, func(t *testing.T) {
			s := newDiffStore(t)
			first := s.commit("base", map[string]string{c.file: c.old, "z.go": "package a\n"})
			s.commit("main", map[string]string{c.file: c.now, "z.go": "package a\n"}, first)
			res := diffAsk(t, s.open(gitobj.Limits{}), DiffQuery{Base: "base"}, Limits{MaxFileBytes: 1000})
			diffWant(t, res, c.want)
			if res.Partial != c.partial {
				t.Errorf("partial is %v", res.Partial)
			}
		})
	}
}

func TestDiffNames(t *testing.T) {
	long := strings.Repeat("d", 250) + "/" + strings.Repeat("e", 250) + ".go"
	code := "package a\n\nfunc f() {\n\trequireAuth(1)\n}\n"
	old := map[string]string{"a\nb.go": code, "../up.go": code, "\x1b[31m.go": code, long: code, "\xff.go": code}
	now := map[string]string{}
	for name := range old {
		now[name] = strings.Replace(code, "requireAuth(1)", "f()", 1)
	}
	s := newDiffStore(t)
	first := s.commit("base", old)
	s.commit("main", now, first)
	res := diffAsk(t, s.open(gitobj.Limits{}), DiffQuery{Base: "base"}, Limits{})
	if len(res.Functions) != 2 || !res.Partial {
		t.Errorf("partial %v, %+q", res.Partial, diffShow(res))
	}
	text, _ := json.Marshal(res)
	for _, bad := range []string{"up.go", long} {
		if bytes.Contains(text, []byte(bad)) {
			t.Errorf("%.20q is in the answer", bad)
		}
	}
}

func TestDiffSecretsAndSnippets(t *testing.T) {
	secret := "hunter2" + "hunter2hunter2"
	var before, after strings.Builder
	before.WriteString("package a\n")
	after.WriteString("package a\n")
	for i := range 60 {
		fmt.Fprintf(&before, "\nfunc f%d() {\n\trequireAuth(\"password=%s\")\n}\n", i, secret)
		fmt.Fprintf(&after, "\nfunc f%d() {\n\trequireAuth(\"password=%s\", %d)\n\texec.Command(\"sh\", \"-c\", x%d).Run()\n}\n\nvar password%d = %q\n", i, secret, i, i, i, secret)
	}
	fmt.Fprintf(&after, "\nvar long = \"%s\"\n", strings.Repeat("x", 5000))
	res := diffBoth(t, map[string]string{"a.go": before.String()}, map[string]string{"a.go": after.String()}, DiffQuery{})
	text, _ := json.Marshal(res)
	if bytes.Contains(text, []byte(secret)) {
		t.Error("a secret is in the answer")
	}
	snippets := 0
	count := func(list ...string) {
		for _, s := range list {
			if s != "" {
				snippets++
			}
			if len(s) > 600 {
				t.Errorf("a line of %d bytes", len(s))
			}
		}
	}
	for _, g := range res.GuardChanges {
		count(g.Was, g.Now)
	}
	for _, s := range res.Sinks {
		count(s.Snippet)
	}
	for _, p := range res.Unmapped {
		count(p.Snippet)
	}
	if snippets != maxDiffSnippets {
		t.Errorf("%d lines of source", snippets)
	}
	if len(res.GuardChanges) != maxDiffGuards || res.GuardsTotal != 60 || len(res.Sinks) != maxDiffPlaces || res.SinksTotal != 120 ||
		len(res.Unmapped) != maxDiffPlaces || res.UnmappedTotal != 60 || len(res.Functions) != 60 {
		t.Errorf("guards %d of %d, sinks %d of %d, outside %d of %d, functions %d", len(res.GuardChanges), res.GuardsTotal, len(res.Sinks), res.SinksTotal,
			len(res.Unmapped), res.UnmappedTotal, len(res.Functions))
	}
	if !slices.Contains(res.Truncated, "only the first 40 lines of source are in the answer") {
		t.Errorf("notes: %q", res.Truncated)
	}
	// A line elsewhere that names a check which is gone is shown in the same way.
	res = diffBoth(t, map[string]string{"a.js": "f(\"/a\", requireAuth\u00c4(1));\nf();\n"}, map[string]string{"a.js": "f();\nf(\"/b\", requireAuth\u00c4(\"password=" + secret + "\"));\n"}, DiffQuery{})
	if g := res.GuardChanges[0]; g.Change != DiffGuardRemoved || !strings.Contains(g.Now, "REDACTED") || strings.Contains(g.Now, secret) {
		t.Errorf("%+v", g)
	}
}

func TestDiffLimits(t *testing.T) {
	old, now := map[string]string{}, map[string]string{}
	for i := range 100 {
		name := fmt.Sprintf("d%03d/a.go", i)
		old[name] = fmt.Sprintf("package a%d\n\nfunc routes(mux *http.ServeMux) { mux.HandleFunc(\"GET /r%d\", serve) }\n\nfunc serve(w http.ResponseWriter, r *http.Request) {}\n", i, i)
		now[name] = strings.Replace(old[name], "Request) {}", "Request) { other() }", 1)
		old[name[:4]+"/Dockerfile"], now[name[:4]+"/Dockerfile"] = "a\n", "b\n"
	}
	res := diffBoth(t, old, now, DiffQuery{})
	if len(res.Files) != maxDiffFiles || res.FilesTotal != 200 || len(res.Functions) != maxDiffFunctions || res.FunctionsTotal != 100 ||
		len(res.EntryPoints) != maxDiffEntries || res.EntriesTotal != 100 || len(res.Config) != maxDiffPlaces || res.ConfigTotal != 100 || len(res.Surface.Routes) != 100 {
		t.Errorf("files %d of %d, functions %d of %d, entries %d of %d, config %d of %d, surface %d", len(res.Files), res.FilesTotal, len(res.Functions), res.FunctionsTotal,
			len(res.EntryPoints), res.EntriesTotal, len(res.Config), res.ConfigTotal, len(res.Surface.Routes))
	}
	if res.FilesByStatus["modified"] != 200 {
		t.Errorf("%v", res.FilesByStatus)
	}

	s := newDiffStore(t)
	first := s.commit("base", old)
	s.commit("main", now, first)
	for name, lim := range map[string]Limits{"files": {MaxFiles: 10}, "bytes": {MaxTreeBytes: 5000}, "symbols": {MaxSymbols: 20}} {
		if res := diffAsk(t, s.open(gitobj.Limits{}), DiffQuery{Base: "base"}, lim); !res.Partial || len(res.Truncated) == 0 {
			t.Errorf("limit of %s: partial %v, %q", name, res.Partial, res.Truncated)
		}
	}
	// The old side of the files does not take room away from the tree.
	size := 0
	for _, content := range now {
		size += len(content)
	}
	if res := diffAsk(t, s.open(gitobj.Limits{}), DiffQuery{Base: "base"}, Limits{MaxTreeBytes: int64(size + 1)}); res.Partial {
		t.Errorf("notes: %q", res.Truncated)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if d := newDiffRun(ctx, DiffQuery{}, Limits{}); !d.stop() || !d.stop() || len(d.res.Truncated) != 1 {
		t.Errorf("the walk goes on: %q", d.res.Truncated)
	}
	if res, err := commitSurface(ctx, s.open(gitobj.Limits{}), DiffQuery{Base: "base"}, Limits{}); err == nil && !res.Partial {
		t.Error("a query that was given up is not partial")
	}
}

func TestDiffDepth(t *testing.T) {
	code := "package a\n\nfunc routes(mux *http.ServeMux) { mux.HandleFunc(\"GET /a\", f0) }\n"
	for i := range 9 {
		code += fmt.Sprintf("\nfunc f%d() { f%d() }\n", i, i+1)
	}
	for _, c := range []struct{ last, depth, routes int }{{1, 1, 1}, {2, 1, 0}, {4, 0, 1}, {5, 0, 0}, {6, 6, 1}, {7, 6, 0}, {7, 100, 0}, {4, -1, 1}} {
		old := map[string]string{"a.go": code + fmt.Sprintf("\nfunc g() {}\n\nfunc f%d() {}\n", 100)}
		now := map[string]string{"a.go": strings.Replace(old["a.go"], fmt.Sprintf("func f%d() {", c.last), fmt.Sprintf("func f%d() { x := 1;", c.last), 1)}
		res := diffBoth(t, old, now, DiffQuery{MaxDepth: c.depth})
		if len(res.EntryPoints) != c.routes || (len(res.Truncated) == 1) != (c.routes == 0) {
			t.Errorf("f%d with depth %d: %q", c.last, c.depth, diffShow(res))
		}
		if c.routes == 1 && (res.EntryPoints[0].Distance != c.last || len(res.EntryPoints[0].Steps) != c.last+1) {
			t.Errorf("f%d: %+v", c.last, res.EntryPoints[0])
		}
	}
}

func TestDiffPatchErrors(t *testing.T) {
	tree := diffSource(diffFiles(diffSmall))
	good := "--- a/a.go\n+++ b/a.go\n@@ -7 +7 @@\n-func help(n int) { n-- }\n+func help(n int) {}\n"
	for name, c := range map[string]struct{ patch, want string }{
		"nothing":         {"", "the patch holds no regular file"},
		"no patch":        {"hello\nworld\n", "the patch holds no regular file"},
		"of another tree": {strings.Replace(good, "+func help(n int) {}", "+func help(n int64) {}", 1), "the patch does not lead to this tree"},
		"the old tree":    {strings.NewReplacer("\n-", "\n+", "\n+f", "\n-f").Replace(good), "the patch does not lead to this tree"},
		"unknown files":   {strings.ReplaceAll(good, "a.go", "b.go"), "the patch does not lead to this tree"},
		"a series":        {good + good, "twice"},
		"cut":             {good[:len(good)-25], "the patch:"},
	} {
		if _, err := PatchSurface(context.Background(), tree, []byte(c.patch), DiffQuery{}, Limits{}); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, patch := range map[string]string{"lone": good, "with CRLF": strings.ReplaceAll(good, "\n", "\r\n"), "from a mail": "From: A\nSubject: x\n\n---\n a.go | 2 +-\n\n" + good + "-- \n2.40\n"} {
		res, err := PatchSurface(context.Background(), tree, []byte(patch), DiffQuery{}, Limits{})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		diffWant(t, res, `
file modified a.go +1 -1
entry route GET /a serve a.go:3 1 exact > a.go:5 serve > a.go:7 help
func modified help a.go:7 +1 -1`)
	}
	// The tree of the caller stays as it is.
	const code = "package a\r\n\r\nfunc one() {}\r\n"
	theirs := &Source{Files: []File{{"a.go", code}}}
	if _, err := PatchSurface(context.Background(), theirs, []byte("--- a/a.go\n+++ b/a.go\n@@ -3 +3 @@\n-func two() {}\n+func one() {}\n"), DiffQuery{}, Limits{}); err != nil || theirs.Files[0].Content != code {
		t.Errorf("%v, the tree holds %q", err, theirs.Files[0].Content)
	}
	// One file fits and one does not: the first is answered, the second noted.
	res, err := PatchSurface(context.Background(), tree, []byte(good+strings.ReplaceAll(good, "a.go", "b.go")), DiffQuery{}, Limits{})
	if err != nil || !res.Partial || len(res.Functions) != 1 || res.Files[1].Note != diffNotInTree {
		t.Errorf("%v %+v", err, res)
	}
	if _, err := PatchSurface(context.Background(), tree, []byte(good), DiffQuery{}, Limits{MaxTreeBytes: 10}); !errors.Is(err, gitobj.ErrTooLarge) {
		t.Errorf("a large patch: %v", err)
	}
}

// git writes a file that became a link as two entries of the same path.
func TestDiffPatchLinks(t *testing.T) {
	now := diffFiles(diffSmall)
	res, err := PatchSurface(context.Background(), diffSource(now), []byte(`diff --git a/a.go b/a.go
deleted file mode 120000
index 1111111..0000000
--- a/a.go
+++ /dev/null
@@ -1 +0,0 @@
-../b.go
\ No newline at end of file
`+diffPatch(nil, now, false)), DiffQuery{}, Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Files) != 1 || res.Files[0].Status != gitobj.Added || res.FunctionsTotal != 3 || res.Partial {
		t.Errorf("%q", diffShow(res))
	}
}

// Without time the lines of the files are not compared, and the answer says so.
func TestDiffLate(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := newDiffStore(t)
	first := s.commit("base", diffFiles(diffSmall))
	now := diffApply(diffFiles(diffSmall), "\n-- a.go --\npackage b\n")
	s.commit("main", now, first)
	patch := []byte(diffPatch(diffFiles(diffSmall), now, false))
	for name, c := range map[string]struct {
		ctx context.Context
		lim Limits
	}{"deadline": {context.Background(), Limits{Deadline: time.Now().Add(-time.Second)}}, "given up": {ctx, Limits{}}} {
		a, err := commitSurface(c.ctx, s.open(gitobj.Limits{}), DiffQuery{Base: "base"}, c.lim)
		b, err2 := PatchSurface(c.ctx, diffSource(now), patch, DiffQuery{}, c.lim)
		if err != nil || err2 != nil {
			t.Fatal(name, err, err2)
		}
		for _, res := range []*DiffResult{a, b} {
			if !res.Partial || res.Files[0].Note != diffUnread {
				t.Errorf("%s: %q", name, diffShow(res))
			}
		}
	}
}

func TestDiffLongGuardName(t *testing.T) {
	res := diffBoth(t, map[string]string{"a.js": "b();\n"}, map[string]string{"a.js": "b(noauth" + strings.Repeat("A", 100_000/slowdown) + ");\n"}, DiffQuery{})
	if len(res.GuardChanges) != 1 || len(res.GuardChanges[0].Names[0]) != maxDiffWord+3 {
		t.Errorf("%d changes, a name of %d bytes", len(res.GuardChanges), len(res.GuardChanges[0].Names[0]))
	}
}

// The order of the files in the source does not matter, and nothing depends on the order
// of a map.
func TestDiffOrder(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	for _, c := range diffCases {
		old := diffFiles(c.files)
		now := diffApply(old, c.change)
		patch := []byte(diffPatch(old, now, false))
		want := ""
		for range 5 {
			src := diffSource(now)
			r.Shuffle(len(src.Files), func(i, j int) { src.Files[i], src.Files[j] = src.Files[j], src.Files[i] })
			res, err := PatchSurface(context.Background(), src, patch, DiffQuery{}, Limits{})
			if err != nil {
				t.Fatal(err)
			}
			text, _ := json.Marshal(res)
			if want == "" {
				want = string(text)
			} else if string(text) != want {
				t.Fatalf("%s:\n%s\n%s", c.name, text, want)
			}
		}
	}
}

// Whatever changes, the lines, the functions and the two ways to ask agree.
func TestDiffRandomChanges(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	count := 60
	if slowdown > 1 {
		count = 20
	}
	for range count {
		old, now := map[string]string{}, map[string]string{}
		want := map[string]bool{}
		for f := range 1 + r.IntN(3) {
			name := fmt.Sprintf("p%d/a.go", f)
			a, b := "package a\n", "package a\n"
			for i := range 1 + r.IntN(12) {
				lines := []string{}
				for range r.IntN(5) {
					lines = append(lines, fmt.Sprintf("\tcall%d(%d)\n", r.IntN(4), r.IntN(3)))
				}
				write := func(lines []string) string {
					return fmt.Sprintf("\nfunc f%d() {\n\tstart%d()\n%s}\n", i, f, strings.Join(lines, ""))
				}
				id := fmt.Sprintf("p%d.f%d p%d/a.go", f, i, f)
				switch r.IntN(6) {
				case 0:
					a += write(lines)
					want["removed "+id] = true
				case 1:
					b += write(lines)
					want["added "+id] = true
				case 2:
					a += write(lines)
					b += write(append(lines, "\tnew()\n"))
					want["modified "+id] = true
				case 3:
					a += write(append(lines, "\told()\n"))
					b += write(lines)
					want["modified "+id] = true
				default:
					a, b = a+write(lines), b+write(lines)
				}
			}
			old[name], now[name] = a, b
		}
		if maps.Equal(old, now) {
			continue
		}
		res := diffBoth(t, old, now, DiffQuery{})
		got := map[string]bool{}
		for _, f := range res.Functions {
			got[f.Status+" "+f.Name+" "+f.File] = true
		}
		if !maps.Equal(got, want) {
			t.Fatalf("got %v\nwant %v", got, want)
		}
	}
}

// The head lines of git say more than the lines of the files.
func TestDiffPatchRenames(t *testing.T) {
	const code = "package a\n\nfunc one() {}\n\nfunc two() {}\n"
	src := &Source{Files: []File{{"b.go", strings.Replace(code, "one() {}", "one() { two() }", 1)}, {"c.go", code}, {"d.go", code}}}
	res, err := PatchSurface(context.Background(), src, []byte(`diff --git a/a.go b/b.go
similarity index 80%
rename from a.go
rename to b.go
--- a/a.go
+++ b/b.go
@@ -3 +3 @@
-func one() {}
+func one() { two() }
diff --git a/x.go b/c.go
similarity index 100%
rename from x.go
rename to c.go
diff --git a/c.go b/d.go
similarity index 100%
copy from c.go
copy to d.go
`), DiffQuery{}, Limits{})
	if err != nil {
		t.Fatal(err)
	}
	diffWant(t, res, `
file renamed a.go b.go +1 -1
file renamed x.go c.go +0 -0
file added d.go +5 -0
func modified one b.go:3 +1 -1
func added one d.go:3 +1 -0
func added two d.go:5 +1 -0`)
}

func TestDiffPatchBlocks(t *testing.T) {
	files, text, err := gitobj.ParsePatchText([]byte("--- a/x\n+++ b/x\n@@ -2,2 +2,1 @@ f\n a\n-b\n\\ No newline at end of file\n@@ -9,0 +8,2 @@\n+c\n+d\n--- a/y\n+++ /dev/null\n@@ -1 +0,0 @@\n-e\n"))
	if err != nil || len(files) != 2 {
		t.Fatal(files, err)
	}
	want := [][]gitobj.PatchBlock{{{Before: 1, Old: "a\nb\n", New: "a\n"}, {Before: 7, New: "c\nd\n"}}, {{Old: "e\n"}}}
	if !reflect.DeepEqual(text, want) {
		t.Errorf("got %+v\nwant %+v", text, want)
	}
}

func TestDiffGuardNames(t *testing.T) {
	for name, want := range map[string]bool{"requireAuth": true, "is_admin": true, "PreAuthorize": true, "rateLimit": true, "authenticate": true, "auth": true,
		"checkOwner": true, "hasRole": true, "verifyCsrfToken": true, "HTTPAuthRequired": true, "validateInput": true, "protect": true, "can": true, "ensure_logged_in": true,
		"auth$": true, strings.Repeat("a_", 60) + "auth": false, "author": false, "list": false, "tokenize": false, "checkout": false, "newUser": false, "canvas": false, "requireModule": false, "loadAccount": false, "canRead": false, "": false} {
		if got := diffIsGuardName(name, true); got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
	if !diffIsCheck(&Symbol{Name: "handle", Owner: "AdminMiddleware"}) || diffIsCheck(&Symbol{Name: "handle", Owner: "Orders"}) {
		t.Error("a method is a check by the name of its class")
	}
	for name, want := range map[string]string{"requireAuth": "require auth", "HTTPServer": "http server", "a__b": "a b", "x1Y": "x1 y", "A": "a", "": ""} {
		if got := strings.Join(diffNameParts(name), " "); got != want {
			t.Errorf("%s: %q", name, got)
		}
	}
}

func TestDiffHostile(t *testing.T) {
	size := func(n int) int {
		if slowdown > 1 {
			n /= 8
		}
		return n
	}
	many := func(n int, format string) string {
		var b strings.Builder
		n = size(n)
		for i := range n {
			b.WriteString(strings.ReplaceAll(format, "#", fmt.Sprint(i)))
		}
		return b.String()
	}
	for name, c := range map[string]struct{ file, old, now string }{
		"one long line":    {"a.js", "x", strings.Repeat("requireAuth(", size(hostileSize/12))},
		"many functions":   {"a.go", "package a\n", "package a\n" + many(hostileSize/60, "func f#() { f0(); f1(); g# = 1 }\n")},
		"many middlewares": {"a.js", many(3000, "app.use(m#);\n"), many(3000, "app.use(n#);\n") + many(3000, "app.get('/r#', h);\n") + "function h() {}\n"},
		"nested groups":    {"a.js", "", strings.Repeat("r.group(() => { r.use(requireAuth);\n", size(2000)) + "r.get('/x', h);"},
		"rails blocks":     {"a.rb", "", many(5000, "get '/r#' do\n")},
		"many classes": {"a.py", many(2000, "class C#:\n    def f(self):\n        return 1\n"),
			many(2000, "class C#:\n    def f(self):\n        return 2\n")},
		"many equal lines": {"a.go", strings.Repeat("{\n", size(100_000)), strings.Repeat("}\n", size(100_000))},
	} {
		t.Run(name, func(t *testing.T) {
			s := newDiffStore(t)
			first := s.commit("base", map[string]string{c.file: c.old})
			s.commit("main", map[string]string{c.file: c.now}, first)
			start := time.Now()
			res := diffAsk(t, s.open(gitobj.Limits{}), DiffQuery{Base: "base"}, Limits{})
			if took := time.Since(start); took > 10*time.Second*slowdown {
				t.Errorf("took %v", took)
			}
			if text, _ := json.Marshal(res); len(text) > 400_000 {
				t.Errorf("the answer has %d bytes", len(text))
			}
			t.Log(time.Since(start), res.EntriesTotal, res.FunctionsTotal, res.Truncated)
		})
	}
}

type cancelAfterContext struct {
	context.Context
	left atomic.Int64
}

func (c *cancelAfterContext) Err() error {
	if c.left.Add(-1) < 0 {
		return context.Canceled
	}
	return nil
}

func TestDiffLargeFileDeletionAndCancel(t *testing.T) {
	// Verify innerFuncs matches brute-force strict containment across edge-case spans.
	spans := []*Symbol{
		{ID: 0, from: 0, to: 100},
		{ID: 1, from: 10, to: 50},  // strictly inside 0
		{ID: 2, from: 10, to: 120}, // shares from with 1, not inside 0
		{ID: 3, from: 20, to: 40},  // inside 0, 1, 2
		{ID: 4, from: 50, to: 100}, // shares to with 0, inside 2
		{ID: 5, from: 50, to: 120}, // shares to with 2, not strictly inside any
		{ID: 6, from: 120, to: 150},
	}
	gotInner := innerFuncs(spans)
	for _, old := range spans {
		want := slices.ContainsFunc(spans, func(s *Symbol) bool { return s.from < old.from && old.to < s.to })
		if gotInner[old.ID] != want {
			t.Errorf("innerFuncs(%d) = %v, want %v", old.ID, gotInner[old.ID], want)
		}
	}

	// Delete a file with 2,500 top-level functions plus nested functions while another file
	// calls both a removed top-level function and a removed nested function.
	const topCount = 2500
	var deleted strings.Builder
	deleted.WriteString("function top0() {\n  function nested0() { return 1; }\n  return nested0();\n}\n")
	for i := 1; i < topCount; i++ {
		fmt.Fprintf(&deleted, "function top%d() { return %d; }\n", i, i)
	}
	const caller = "function run() {\n  top0();\n  nested0();\n}\n"
	oldFiles := map[string]string{"big.js": deleted.String(), "caller.js": caller}
	nowFiles := map[string]string{"caller.js": caller}
	patch := []byte(diffPatch(oldFiles, nowFiles, false))

	var before, after runtime.MemStats
	start := time.Now()
	runtime.ReadMemStats(&before)
	res, err := PatchSurface(context.Background(), diffSource(nowFiles), patch, DiffQuery{}, Limits{})
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 5*time.Second*slowdown {
		t.Errorf("deleting %d functions took %v", topCount+1, took)
	}
	// Buggy O(N^2) removal allocated hundreds of MBs / GBs; linear sweep stays bounded.
	// Under -race, Go intentionally drops sync.Pool entries (regexp bitState in file scanning),
	// so scale the full PatchSurface memory bound by slowdown and assert a tight bound on compare().
	if alloc := after.TotalAlloc - before.TotalAlloc; slowdown == 1 && alloc > 32<<20 {
		t.Errorf("deleting %d functions allocated %d bytes", topCount+1, alloc)
	}
	if res.FunctionsTotal != topCount+1 {
		t.Errorf("FunctionsTotal = %d, want %d", res.FunctionsTotal, topCount+1)
	}
	var top0, nested0 *DiffFunction
	for i := range res.Functions {
		switch res.Functions[i].Name {
		case "top0":
			top0 = &res.Functions[i]
		case "top0.nested0", "nested0":
			nested0 = &res.Functions[i]
		}
	}
	if top0 == nil || !slices.Equal(top0.StillCalled, []string{"caller.js:2"}) {
		t.Errorf("top0 = %+v, want StillCalled [caller.js:2]", top0)
	}
	if nested0 != nil && len(nested0.StillCalled) != 0 {
		t.Errorf("nested0 should not match cross-file caller: %+v", nested0)
	}

	// Verify compare() aborts promptly when context is already cancelled or cancels mid-loop.
	headIx := Build(context.Background(), diffSource(nowFiles), Limits{})
	baseIx := Build(context.Background(), diffSource(map[string]string{"big.js": deleted.String()}), Limits{})
	makeRun := func(ctx context.Context) *diffRun {
		d := newDiffRun(ctx, DiffQuery{}, Limits{})
		d.head = newDiffGraph(headIx, true, d.late)
		d.base = newDiffGraph(baseIx, false, d.late)
		d.files = []*diffChange{{
			DiffFile: DiffFile{Status: gitobj.Deleted, Path: "big.js", OldPath: "big.js"},
			oldPath:  "big.js",
			old:      deleted.String(),
			code:     true,
			hunks:    []gitobj.Hunk{{OldStart: 1, OldLines: topCount + 3, NewStart: 1, NewLines: 0}},
		}}
		return d
	}

	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	dCanceled := makeRun(cancelledCtx)
	dCanceled.compare()
	if !dCanceled.halted || !dCanceled.res.Partial || len(dCanceled.touched) != 0 {
		t.Errorf("already-cancelled compare: halted=%v partial=%v touched=%d", dCanceled.halted, dCanceled.res.Partial, len(dCanceled.touched))
	}

	midCtx := &cancelAfterContext{Context: context.Background()}
	midCtx.left.Store(1) // allow first stop check, cancel on the next check (at step 1025)
	dMid := makeRun(midCtx)
	dMid.compare()
	if !dMid.halted || !dMid.res.Partial || len(dMid.touched) >= topCount {
		t.Errorf("mid-loop cancelled compare: halted=%v partial=%v touched=%d", dMid.halted, dMid.res.Partial, len(dMid.touched))
	}
}
