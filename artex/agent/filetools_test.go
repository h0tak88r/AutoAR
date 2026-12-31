package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

const confinedSecret = "TOPSECRET-confined-tools"

type confinedFixture struct {
	base, work, secret string
	tools              map[string]actool.CoreTool
	tc                 *actool.ToolContext
}

// Grep fixtures start empty so directory budgets count exactly the test data.
// Only the confinement tests require permission to create symlinks.
func newGrepFixture(t *testing.T) *confinedFixture {
	t.Helper()
	base := t.TempDir()
	work := filepath.Join(base, "sessions", "s1")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	tools := map[string]actool.CoreTool{}
	for _, tl := range defaultTools(base) {
		tools[tl.Name()] = tl
	}
	return &confinedFixture{base: base, work: work, tools: tools, tc: &actool.ToolContext{WorkingDir: work}}
}

func (f *confinedFixture) write(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(f.work, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// newConfinedFixture lays out a data directory like the server's: the run's
// working directory under sessions/, and a key file outside it, plus symlinks in
// the working directory that lead to the key (absolute, relative, through a dir).
func newConfinedFixture(t *testing.T) *confinedFixture {
	t.Helper()
	f := newGrepFixture(t)
	f.write(t, "in.txt", "hello\nworld\n")
	keys := filepath.Join(f.base, "keys")
	if err := os.Mkdir(keys, 0o755); err != nil {
		t.Fatal(err)
	}
	f.secret = filepath.Join(keys, "jwt.key")
	if err := os.WriteFile(f.secret, []byte(confinedSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	links := map[string]string{
		"lnabs": f.secret,
		"lnrel": filepath.Join("..", "..", "keys", "jwt.key"),
		"lndir": filepath.Join("..", "..", "keys"),
		"lnin":  "in.txt",
	}
	for name, target := range links {
		if err := os.Symlink(target, filepath.Join(f.work, name)); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("symlinks unavailable: %v", err)
			}
			t.Fatal(err)
		}
	}
	return f
}

func (f *confinedFixture) call(t *testing.T, tool string, in map[string]any) actool.Result {
	t.Helper()
	raw, _ := json.Marshal(in)
	res, err := f.tools[tool].Call(context.Background(), raw, f.tc)
	if err != nil {
		t.Fatalf("%s(%s): %v", tool, raw, err)
	}
	return res
}

func (f *confinedFixture) secretUnchanged(t *testing.T) {
	t.Helper()
	b, err := os.ReadFile(f.secret)
	if err != nil || string(b) != confinedSecret+"\n" {
		t.Fatalf("key file changed: %q %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(f.secret), "new.txt")); err == nil {
		t.Fatal("a file was created next to the key")
	}
}

// outsidePaths reach the key file or another file outside the working directory.
func (f *confinedFixture) outsidePaths() []string {
	sep := string(filepath.Separator)
	return []string{
		f.secret,
		filepath.Join("..", "..", "keys", "jwt.key"),
		f.work + sep + ".." + sep + ".." + sep + "keys" + sep + "jwt.key", // unclean on purpose
		"lnabs",
		"lnrel",
		filepath.Join("lndir", "jwt.key"),
		"/proc/self/environ",
		"/etc/passwd",
	}
}

func refused(res actool.Result) bool { return res.IsError }

// checkRefusals runs every confined tool against every outside path. Nothing may
// succeed, nothing may print the key, and the key must stay unchanged.
func checkRefusals(t *testing.T, f *confinedFixture) {
	t.Helper()
	for _, p := range f.outsidePaths() {
		cases := []struct {
			tool string
			in   map[string]any
		}{
			{"Read", map[string]any{"file_path": p}},
			{"Write", map[string]any{"file_path": p, "content": "pwned"}},
			{"Edit", map[string]any{"file_path": p, "old_string": confinedSecret, "new_string": "pwned"}},
			{"MultiEdit", map[string]any{"file_path": p, "edits": []any{map[string]any{"old_string": confinedSecret, "new_string": "pwned"}}}},
			{"LS", map[string]any{"path": filepath.Dir(p)}},
			{"Glob", map[string]any{"pattern": "*", "path": filepath.Dir(p)}},
			{"Grep", map[string]any{"pattern": "TOPSECRET", "path": p, "output_mode": "content"}},
			{"Grep", map[string]any{"pattern": "TOPSECRET", "path": filepath.Dir(p), "output_mode": "content"}},
		}
		for _, c := range cases {
			res := f.call(t, c.tool, c.in)
			out := res.Flatten()
			if strings.Contains(out, confinedSecret) {
				t.Errorf("%s %v leaked the key: %s", c.tool, c.in, out)
			}
			// Listing or searching "." (the working directory, the parent of the links)
			// is allowed, and Glob skips a symlinked directory without an error;
			// everything else must fail.
			dir, _ := c.in["path"].(string)
			mayPass := dir == "." && (c.tool == "LS" || c.tool == "Glob" || c.tool == "Grep") ||
				dir == "lndir" && c.tool == "Glob"
			if !refused(res) && !mayPass {
				t.Errorf("%s %v was not refused: %s", c.tool, c.in, out)
			}
		}
		f.secretUnchanged(t)
	}
	// Searching the working directory itself must not follow the links out of it.
	for _, in := range []map[string]any{
		{"pattern": "TOPSECRET", "output_mode": "content"},
		{"pattern": "TOPSECRET", "path": "lndir", "output_mode": "content"},
	} {
		if out := f.call(t, "Grep", in).Flatten(); strings.Contains(out, confinedSecret) {
			t.Errorf("Grep %v leaked the key: %s", in, out)
		}
	}
	if res := f.call(t, "LS", map[string]any{"path": "lndir"}); !refused(res) || strings.Contains(res.Flatten(), "jwt.key") {
		t.Errorf("LS through a symlinked directory was not refused: %s", res.Flatten())
	}
	if res := f.call(t, "Glob", map[string]any{"pattern": "*", "path": "lndir"}); strings.Contains(res.Flatten(), "jwt.key") {
		t.Errorf("Glob through a symlinked directory listed the key: %s", res.Flatten())
	}
}

// The refusal does not depend on privilege: the test user can read the key file
// itself, and the tools still refuse every path that leads to it.
func TestConfinedFileToolsRefuseOutsidePaths(t *testing.T) {
	t.Parallel()
	f := newConfinedFixture(t)
	if _, err := os.ReadFile(f.secret); err != nil {
		t.Fatalf("the process must be able to read the key itself: %v", err)
	}
	checkRefusals(t, f)
}

// As root the server can read any file; the tools must still refuse a root-only file
// outside the working directory and the server's own environment.
func TestConfinedFileToolsAsRoot(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" || os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	f := newConfinedFixture(t)
	if fi, err := os.Stat(f.secret); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file must be 0600: %v %v", fi, err)
	}
	if _, err := os.ReadFile("/proc/1/environ"); err != nil {
		t.Fatalf("root must be able to read /proc/1/environ itself: %v", err)
	}
	checkRefusals(t, f)
	for _, p := range []string{"/proc/1/environ", "/proc/self/root/etc/shadow"} {
		if res := f.call(t, "Read", map[string]any{"file_path": p}); !refused(res) {
			t.Errorf("Read %s was not refused: %s", p, res.Flatten())
		}
	}
}

func TestConfinedFileToolsWorkInside(t *testing.T) {
	t.Parallel()
	f := newConfinedFixture(t)
	ok := func(tool string, in map[string]any, want string) {
		t.Helper()
		res := f.call(t, tool, in)
		if res.IsError || !strings.Contains(res.Flatten(), want) {
			t.Fatalf("%s %v = %q (error %v), want %q", tool, in, res.Flatten(), res.IsError, want)
		}
	}
	ok("Read", map[string]any{"file_path": "in.txt"}, "     2\tworld")
	ok("Read", map[string]any{"file_path": filepath.Join(f.work, "in.txt")}, "hello")
	ok("Read", map[string]any{"file_path": "lnin"}, "hello") // a symlink that stays inside
	ok("Write", map[string]any{"file_path": "sub/dir/new.txt", "content": "alpha beta\n"}, "Created")
	ok("Write", map[string]any{"file_path": filepath.Join(f.work, "sub", "dir", "new.txt"), "content": "alpha beta\n"}, "Overwrote")
	ok("Edit", map[string]any{"file_path": "sub/dir/new.txt", "old_string": "alpha", "new_string": "gamma"}, "1 replacement")
	ok("MultiEdit", map[string]any{"file_path": "sub/dir/new.txt", "edits": []any{
		map[string]any{"old_string": "gamma", "new_string": "delta"},
		map[string]any{"old_string": "beta", "new_string": "epsilon"},
	}}, "Applied 2 edits")
	ok("Read", map[string]any{"file_path": "sub/dir/new.txt"}, "delta epsilon")
	ok("LS", map[string]any{}, "in.txt")
	ok("LS", map[string]any{"path": "sub"}, "dir/")
	ok("Glob", map[string]any{"pattern": "**/*.txt"}, filepath.Join(f.work, "sub", "dir", "new.txt"))
	ok("Grep", map[string]any{"pattern": "wor.d", "output_mode": "content"}, "in.txt:2:world")
	ok("Grep", map[string]any{"pattern": "epsilon", "path": "sub"}, filepath.Join("dir", "new.txt"))
	ok("Grep", map[string]any{"pattern": "hello", "path": "in.txt", "output_mode": "count"}, "in.txt: 1")
}

// A hard link in the working directory to a file outside it is a second name for
// that file: reading or writing through it is refused.
func TestConfinedFileToolsRefuseHardLinks(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("link counts are unix-only")
	}
	f := newConfinedFixture(t)
	if err := os.Link(f.secret, filepath.Join(f.work, "hl")); err != nil {
		t.Skipf("cannot create a hard link here: %v", err)
	}
	for _, c := range []struct {
		tool string
		in   map[string]any
	}{
		{"Read", map[string]any{"file_path": "hl"}},
		{"Grep", map[string]any{"path": "hl", "pattern": "TOPSECRET"}},
		{"Write", map[string]any{"file_path": "hl", "content": "pwned"}},
		{"Edit", map[string]any{"file_path": "hl", "old_string": confinedSecret, "new_string": "pwned"}},
	} {
		res := f.call(t, c.tool, c.in)
		if !res.IsError || strings.Contains(res.Flatten(), confinedSecret) {
			t.Errorf("%s through a hard link was not refused: %s", c.tool, res.Flatten())
		}
	}
	if out := f.call(t, "Grep", map[string]any{"pattern": "TOPSECRET", "output_mode": "content"}).Flatten(); strings.Contains(out, confinedSecret) || !strings.Contains(out, "skipped 1 hard link") {
		t.Errorf("Grep must skip the hard link and report incomplete coverage: %s", out)
	}
	f.write(t, "next.txt", "hello\n")
	q := map[string]any{"pattern": "hello", "output_mode": "count", "head_limit": 1}
	if got := f.call(t, "Grep", q).Flatten(); !strings.HasPrefix(got, "in.txt: 1\n") || !strings.Contains(got, "offset=1") {
		t.Errorf("hard link blocked paging: %q", got)
	}
	q["offset"] = 1
	if got := f.call(t, "Grep", q).Flatten(); !strings.HasPrefix(got, "next.txt: 1\n") || strings.Contains(got, "offset=") {
		t.Errorf("second page: %q", got)
	}
	f.secretUnchanged(t)
}

// The agent's shell can replace its own run directory with a symlink. The root is
// opened component by component, so the swapped directory cannot lead to / or to
// the rest of the data directory.
func TestConfinedFileToolsRunDirSymlinkSwap(t *testing.T) {
	t.Parallel()
	for _, target := range []string{"/", filepath.Join("..", "keys"), filepath.Join("..", "..", "keys")} {
		f := newConfinedFixture(t)
		if err := os.RemoveAll(f.work); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, f.work); err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct {
			tool string
			in   map[string]any
		}{
			{"Read", map[string]any{"file_path": "jwt.key"}},
			{"Read", map[string]any{"file_path": "keys/jwt.key"}},
			{"Read", map[string]any{"file_path": "etc/passwd"}},
			{"LS", map[string]any{}},
			{"Write", map[string]any{"file_path": "new.txt", "content": "pwned"}},
		} {
			res := f.call(t, c.tool, c.in)
			if !res.IsError || strings.Contains(res.Flatten(), confinedSecret) || strings.Contains(res.Flatten(), "jwt.key") {
				t.Errorf("run dir -> %s: %s %v was not refused: %s", target, c.tool, c.in, res.Flatten())
			}
		}
		f.secretUnchanged(t)
	}
}

// A relative symlink that stays inside the data directory is still a symlink in the
// run directory path: os.Root would follow it, so the run directory is refused
// instead. Here it points at a root-only file's directory (the MITM CA's).
func TestConfinedFileToolsRunDirRelativeSymlinkInside(t *testing.T) {
	t.Parallel()
	f := newConfinedFixture(t)
	ca := filepath.Join(f.base, "traffic", "_ca")
	if err := os.MkdirAll(ca, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ca, "mitmproxy-ca.pem"), []byte(confinedSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(f.work); err != nil {
		t.Fatal(err)
	}
	// The link sits in sessions/, so ../traffic/_ca is <base>/traffic/_ca: the in-base CA case.
	if err := os.Symlink(filepath.Join("..", "traffic", "_ca"), f.work); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		tool string
		in   map[string]any
	}{
		{"Read", map[string]any{"file_path": "mitmproxy-ca.pem"}},
		{"Read", map[string]any{"file_path": "in.txt"}},
		{"LS", map[string]any{}},
	} {
		res := f.call(t, c.tool, c.in)
		if !res.IsError || strings.Contains(res.Flatten(), confinedSecret) {
			t.Errorf("relative run dir symlink: %s %v was not refused: %s", c.tool, c.in, res.Flatten())
		}
	}
	f.secretUnchanged(t)
}

// The refusal tells the model how to recover without relaxing the root.
func TestConfinedFileToolsRefusalNamesRelativePath(t *testing.T) {
	t.Parallel()
	f := newConfinedFixture(t)
	f.work = filepath.Join(f.base, "sessions", "persisted-output-fixture")
	if err := os.Mkdir(f.work, 0o755); err != nil {
		t.Fatal(err)
	}
	f.tc.WorkingDir = f.work
	res := f.call(t, "Grep", map[string]any{"pattern": "TOPSECRET", "path": f.secret, "output_mode": "content"})
	if !refused(res) {
		t.Fatalf("outside path was not refused: %s", res.Flatten())
	}
	out := res.Flatten()
	for _, named := range []string{"Bash", "Read", "Grep", "LS", "The task root", f.work, f.secret, "persisted-output", "Saved output is read-only"} {
		if strings.Contains(out, named) {
			t.Errorf("unexpected refusal text: %q", named)
		}
	}
	for _, want := range []string{"outside the working directory", `relative path or "."`, "other intent directories", "../shared", "Treat saved output as read-only", "parent directory", "/workspace/.artex-mcp-output"} {
		if !strings.Contains(out, want) {
			t.Errorf("refusal %q missing %q", out, want)
		}
	}
	shared := 0
	hooks := spillHooks{share: func(string) error { shared++; return nil }}
	for _, path := range []string{"../outside", "../persisted-output"} {
		r := f.call(t, "LS", map[string]any{"path": path})
		if !r.IsError {
			t.Fatal("outside directory accepted")
		}
		hooks.PostToolUse(t.Context(), "LS", nil, []byte(r.Flatten()), true)
	}
	if shared != 0 {
		t.Errorf("refusals triggered %d spill shares", shared)
	}
	hooks.PostToolUse(t.Context(), "Read", nil, []byte("<persisted-output>result.txt</persisted-output>"), false)
	if shared != 1 {
		t.Errorf("expected exactly one share after a real spill, got %d", shared)
	}
}

// Missing or misplaced working directories fail closed.
func TestConfinedFileToolsNeedWorkDirUnderBase(t *testing.T) {
	t.Parallel()
	f := newConfinedFixture(t)
	for _, dir := range []string{"", f.base, filepath.Dir(f.base)} {
		f.tc = &actool.ToolContext{WorkingDir: dir}
		if res := f.call(t, "Read", map[string]any{"file_path": f.secret}); !res.IsError {
			t.Errorf("working dir %q: Read was not refused: %s", dir, res.Flatten())
		}
	}
}

// The model sees the SDK tools unchanged: same names, descriptions, prompts, schemas
// and read-only flags. Only Read has one more, optional, parameter.
func TestConfinedFileToolsKeepSDKContract(t *testing.T) {
	t.Parallel()
	sdk := map[string]actool.CoreTool{}
	for _, tl := range actool.DefaultTools() {
		sdk[tl.Name()] = tl
	}
	got := defaultTools(t.TempDir())
	if len(got) != len(sdk) {
		t.Fatalf("defaultTools has %d tools, the SDK %d", len(got), len(sdk))
	}
	for _, tl := range got {
		want := sdk[tl.Name()]
		if want == nil {
			t.Fatalf("unexpected tool %s", tl.Name())
		}
		_, confined := tl.(*confinedFileTool)
		if _, replace := confinedFileToolNames[tl.Name()]; replace != confined {
			t.Errorf("%s: confined=%v, want %v", tl.Name(), confined, replace)
		}
		schema := want.InputSchema()
		if tl.Name() == "Read" {
			props := schema["properties"].(map[string]any)
			props["col_offset"] = tl.InputSchema()["properties"].(map[string]any)["col_offset"]
			if col, _ := props["col_offset"].(map[string]any); col["type"] != "integer" || col["default"] != nil {
				t.Errorf("Read: col_offset = %v", col)
			}
		}
		if tl.Description() != want.Description() || tl.Prompt() != want.Prompt() ||
			!reflect.DeepEqual(tl.InputSchema(), schema) ||
			tl.IsReadOnly(json.RawMessage(`{}`)) != want.IsReadOnly(json.RawMessage(`{}`)) {
			t.Errorf("%s: metadata differs from the SDK tool", tl.Name())
		}
	}
}

func (f *confinedFixture) openRoot(t *testing.T) *workRoot {
	t.Helper()
	w, err := openWorkRoot(f.base, f.work)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	return w
}

func (f *confinedFixture) grepWithLimits(t *testing.T, limits confinedGrepLimits, query string) actool.Result {
	t.Helper()
	res, err := runConfinedGrepWithLimits(f.openRoot(t), json.RawMessage(query), f.tc, limits)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestConfinedGrepStreamsLargeLiterals(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	// Four files exceed both the old 16 MiB file and 64 MiB search limits.
	// The first needle crosses a block boundary, the second ends at EOF.
	const tail = "\nbefore\nneedle"
	data := bytes.Repeat([]byte{'x'}, (16<<20)+len(tail))
	copy(data[(64<<10)-3:], "needle")
	copy(data[16<<20:], tail)
	for _, name := range []string{"a", "b", "c", "d"} {
		if err := os.WriteFile(filepath.Join(f.work, name), data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	if got := f.call(t, "Grep", map[string]any{"pattern": "needle", "output_mode": "count"}).Flatten(); got != "a: 2\nb: 2\nc: 2\nd: 2\n" {
		t.Fatalf("large literal counts: %q", got)
	}
	if got := f.call(t, "Grep", map[string]any{"pattern": "needle", "path": "a", "output_mode": "content", "-B": 1}).Flatten(); got != "a:1:[Omitted long matching line: 16777216 bytes, first match at col_offset=65533]\na-2-before\na:3:needle\n" {
		t.Fatalf("streamed context: %q", got)
	}
}

func TestConfinedGrepBlockBoundaries(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	// The newline fills the block. The following read must preserve context.
	f.write(t, "a", strings.Repeat("x", (64<<10)-8)+"\nbefore\nneedle\nnearneedle\nnee\ndle")
	for _, tc := range []struct{ pattern, want string }{
		{"needle", "a-2-before\na:3:needle\na:4:nearneedle\n"},
		{"^needle$", "a-2-before\na:3:needle\n"},
		{"nee\ndle", "No matches found"},
	} {
		got := f.call(t, "Grep", map[string]any{"pattern": tc.pattern, "output_mode": "content", "-B": 1}).Flatten()
		if got != tc.want {
			t.Errorf("%q got %q, want %q", tc.pattern, got, tc.want)
		}
	}
	// The filename-only fast path must also find a split literal at EOF.
	f.write(t, "b", strings.Repeat("y", (64<<10)-3)+"needle")
	if got := f.call(t, "Grep", map[string]any{"pattern": "needle", "path": "b"}).Flatten(); got != "b\n" {
		t.Fatalf("split literal: %q", got)
	}
}

func TestConfinedGrepCandidateLines(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	// The first literal straddles 64 KiB. Only the second passes the regex.
	text := strings.Repeat("x\n", 32766) + "needle?\nneedle42\nNEEDLE77\n"
	f.write(t, "a", text)
	for _, tc := range []struct{ pattern, want string }{
		{"needle", "a:32767:needle?\na:32768:needle42\n"},
		{"^needle[0-9]+$", "a:32768:needle42\n"},
	} {
		s := grepSearch{root: f.openRoot(t), limits: defaultConfinedGrepLimits,
			in: grepInput{Pattern: tc.pattern, OutputMode: "content", LineNums: true}}
		if err := s.prepare(); err != nil {
			t.Fatal(err)
		}
		// Count matcher calls instead of asserting a wall-clock speedup.
		checks, match := 0, s.matchLine
		s.matchLine = func(line []byte) bool { checks++; return match(line) }
		s.page.maxBytes = 2048
		s.scan("a", "a", int64(len(text)))
		if got := s.result(); got != tc.want || checks >= 100 {
			t.Errorf("%q: %q with %d line checks", tc.pattern, got, checks)
		}
	}
	for _, tc := range []struct{ query, want string }{
		{`{"pattern":"(?i)^needle[0-9]+$","output_mode":"content","offset":1}`, "a:32769:NEEDLE77\n"},
		{`{"pattern":"^needle[0-9]+$","output_mode":"content","-B":2}`, "a-32766-x\na-32767-needle?\na:32768:needle42\n"},
		{`{"pattern":"(?:optional)?NEEDLE77|needle42","output_mode":"count"}`, "a: 2\n"},
	} {
		if got := f.grepWithLimits(t, defaultConfinedGrepLimits, tc.query).Flatten(); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.query, got, tc.want)
		}
	}
}

func TestConfinedGrepCountsLiteralLinesAcrossBlocks(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	// Split one match, then repeat it on the same line across a second
	// block. Empty lines and a partial match before a newline do not count.
	f.write(t, "a", strings.Repeat("x\n", (64<<10)/2-1)+"needle"+strings.Repeat("x", 64<<10)+"needle\n\nnee\ndle\nneedle needle\nneedle")
	if got := f.call(t, "Grep", map[string]any{"pattern": "needle", "output_mode": "count"}).Flatten(); got != "a: 3\n" {
		t.Fatalf("matching lines: %q", got)
	}
}

func TestConfinedGrepSkipsHugeFilesAndLongLines(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	// A sparse file over the size limit must be skipped before being read.
	huge := f.write(t, "huge.txt", "MATCH huge\n")
	if err := os.Truncate(huge, confinedGrepMaxFileSize+1); err != nil {
		t.Fatal(err)
	}
	res := f.call(t, "Grep", map[string]any{"pattern": "MATCH", "glob": "*.txt", "output_mode": "content"})
	out := res.Flatten()
	if !strings.Contains(out, "skipped 1 file(s) larger than") || !strings.Contains(out, "No matches in scanned files") {
		t.Fatalf("huge file result = %q, want skipped notice and no matches", out)
	}

	// A matching line over the column limit is omitted instead of copied into the
	// result/context.
	longLine := "prefix-" + strings.Repeat("x", confinedGrepMaxColumns+200) + "-MATCH"
	f.write(t, "bundle.js", longLine+"\n")
	res = f.call(t, "Grep", map[string]any{"pattern": "MATCH", "glob": "*.js", "output_mode": "content"})
	out = res.Flatten()
	if !strings.Contains(out, "[Omitted long matching line:") {
		t.Fatalf("long matching line not omitted: %q", out)
	}
	if len(out) > 2000 {
		t.Fatalf("long matching line leaked into output (%d bytes)", len(out))
	}

	longCtx := strings.Repeat("y", confinedGrepMaxColumns+200)
	f.write(t, "ctx.txt", longCtx+"\nMATCH\n")
	res = f.call(t, "Grep", map[string]any{"pattern": "MATCH", "glob": "ctx.txt", "output_mode": "content", "-C": 1})
	out = res.Flatten()
	if !strings.Contains(out, "[Omitted long context line:") {
		t.Fatalf("long context line not omitted: %q", out)
	}
}

func TestConfinedGrepContextMatchesSDKFormatting(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	f.write(t, "ctx.txt", "before\nmatch\nafter\n")
	out := f.call(t, "Grep", map[string]any{"pattern": "match", "path": "ctx.txt", "output_mode": "content", "-C": 1}).Flatten()
	want := "ctx.txt-1-before\nctx.txt:2:match\nctx.txt-3-after\n"
	if out != want {
		t.Fatalf("context output = %q, want %q", out, want)
	}
}

func TestConfinedGrepMtimeOrder(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	for i, file := range []string{"old.txt", "sub/new.txt"} {
		name := f.write(t, file, "needle\n")
		stamp := time.Unix(1700000000+int64(i), 0)
		if err := os.Chtimes(name, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	out := f.call(t, "Grep", map[string]any{"pattern": "needle"}).Flatten()
	if !strings.HasPrefix(out, filepath.Join("sub", "new.txt")+"\nold.txt\n") {
		t.Fatalf("files_with_matches not ordered mtime newest first: %q", out)
	}
}

func TestConfinedGrepMtimeBeyondUnixNano(t *testing.T) {
	t.Parallel()
	page := grepCollector{limit: 1}
	page.addFile("a", time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), 0)
	page.addFile("z", time.Date(2300, 1, 1, 0, 0, 0, 0, time.UTC), 0)
	if len(page.files) != 1 || page.files[0].path != "z" {
		t.Fatalf("newest page = %v", page.files)
	}
}

func TestConfinedGrepPaginationAndValidation(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	for _, name := range []string{"a.txt", "b.txt", "c.txt"} {
		f.write(t, name, "hit hit\n")
	}
	out := f.call(t, "Grep", map[string]any{"pattern": "hit", "glob": "*.txt", "output_mode": "files_with_matches", "head_limit": 2}).Flatten()
	if strings.Count(out, ".txt\n") != 2 || !strings.Contains(out, "1 more result(s)") {
		t.Fatalf("head_limit result = %q", out)
	}
	out = f.call(t, "Grep", map[string]any{"pattern": "hit", "path": "a.txt", "output_mode": "count"}).Flatten()
	if out != "a.txt: 1\n" {
		t.Fatalf("count result = %q", out)
	}
	for name, in := range map[string]map[string]any{
		"bad mode":        {"pattern": "hit", "output_mode": "bogus"},
		"negative limit":  {"pattern": "hit", "head_limit": -1},
		"negative offset": {"pattern": "hit", "offset": -1},
		"negative ctx":    {"pattern": "hit", "-C": -1},
		"bad regex":       {"pattern": "("},
		"long regex":      {"pattern": strings.Repeat("a", 4097)},
		"expanded regex":  {"pattern": strings.Repeat("a{1000}", 5)},
	} {
		res := f.call(t, "Grep", in)
		if !res.IsError {
			t.Errorf("%s: expected error, got %q", name, res.Flatten())
		}
	}
}

func TestConfinedGrepPageDefaults(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	f.write(t, "a.txt", strings.Repeat("hit\n", 251))
	out := f.call(t, "Grep", map[string]any{"pattern": "hit", "output_mode": "content"}).Flatten()
	if !strings.HasPrefix(out, "a.txt:1:hit\n") || strings.Count(out, ":hit\n") != 250 || !strings.Contains(out, "offset=250") {
		t.Fatal("expected numbered lines and a 250-row default page")
	}
	out = f.call(t, "Grep", map[string]any{"pattern": "hit", "output_mode": "content", "head_limit": 0, "-n": false}).Flatten()
	if out != strings.Repeat("a.txt:hit\n", 251) {
		t.Fatal("explicit zero limit or disabled line numbers ignored")
	}
}

func TestConfinedGrepScanBudget(t *testing.T) {
	t.Parallel()
	// With only two slots, the filesystem decides which two entries we see.
	// Sorting that subset does not make repeated scans safe for pagination.
	f := newGrepFixture(t)
	for _, name := range []string{"a.txt", "b.txt", "c.txt"} {
		f.write(t, name, "needle\n")
	}
	limits := defaultConfinedGrepLimits
	limits.MaxEntries = 2
	res := f.grepWithLimits(t, limits, `{"pattern":"needle","glob":"*.txt","output_mode":"files_with_matches"}`)
	out := res.Flatten()
	if !strings.Contains(out, "search budget reached") || !strings.Contains(out, "visited 2 entries") || !strings.Contains(out, "scanned 2 files") || strings.Count(out, ".txt") != 2 || !strings.Contains(out, "filesystem order") {
		t.Fatalf("budget result = %q", out)
	}

	res = f.grepWithLimits(t, limits, `{"pattern":"needle","head_limit":1}`)
	if out := res.Flatten(); strings.Contains(out, "offset=") || !strings.Contains(out, "exact path") || strings.Contains(out, "or glob") {
		t.Fatalf("partial directory offered unstable paging: %q", out)
	}
	// Two seven-byte files fit. A page of one must not promise the rest
	// of the search when the third file was never scanned.
	for _, limit := range []struct {
		bytes, regex int64
		notice       string
	}{
		{14, 0, "search budget reached"},
		{0, 14, "regex work budget reached"},
	} {
		limits = defaultConfinedGrepLimits
		limits.MaxScanBytes, limits.MaxRegexWork = limit.bytes, limit.regex
		res = f.grepWithLimits(t, limits, `{"pattern":"needle","head_limit":1}`)
		if out := res.Flatten(); !strings.Contains(out, ".txt\n") || !strings.Contains(out, limit.notice) || strings.Contains(out, "offset=") || strings.Contains(out, "more result") {
			t.Errorf("interrupted search: %q", out)
		}
	}
	limits = defaultConfinedGrepLimits
	limits.MaxPathBytes = 5 // room for only one filename, even with a larger offset
	res = f.grepWithLimits(t, limits, `{"pattern":"needle","offset":1,"head_limit":1}`)
	if out := res.Flatten(); !strings.Contains(out, "path budget") || !strings.Contains(out, "narrow") || strings.Contains(out, "offset") || strings.Contains(out, "No entries") {
		t.Fatalf("unreachable page: %q", out)
	}

	limits = defaultConfinedGrepLimits
	limits.MaxOutput = 20
	res = f.grepWithLimits(t, limits, `{"pattern":"needle","glob":"*.txt","output_mode":"content"}`)
	if out := res.Flatten(); len(out) > 20 || !strings.Contains(out, "output truncated") {
		t.Fatalf("output cap result = %q", out)
	}
}

func TestConfinedGrepExplicitHugeFileIsRefused(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	huge := f.write(t, "huge.txt", "needle\n")
	if err := os.Truncate(huge, confinedGrepMaxFileSize+1); err != nil {
		t.Fatal(err)
	}
	res := f.call(t, "Grep", map[string]any{"pattern": "needle", "path": "huge.txt", "output_mode": "content"})
	if !res.IsError || !strings.Contains(res.Flatten(), "too large to search") {
		t.Fatalf("explicit huge file result = %q", res.Flatten())
	}
}

func TestConfinedGrepMultilineDenseAndZeroWidth(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	f.write(t, "dense.txt", strings.Repeat("a\n", 5000))
	limits := defaultConfinedGrepLimits
	limits.MaxMultilineMatch = 10
	res := f.grepWithLimits(t, limits, `{"pattern":"a\n","path":"dense.txt","output_mode":"count","multiline":true}`)
	if out := res.Flatten(); !strings.Contains(out, "multiline match cap reached") {
		t.Fatalf("dense multiline result = %q, want match cap notice", out)
	}
	// files_with_matches only needs existence and must not enumerate matches.
	res = f.grepWithLimits(t, limits, `{"pattern":"a\n","path":"dense.txt","output_mode":"files_with_matches","multiline":true}`)
	if out := res.Flatten(); !strings.Contains(out, "dense.txt") || strings.Contains(out, "match cap reached") {
		t.Fatalf("multiline files_with_matches = %q", out)
	}
	// Zero-width matches must terminate with the cap and never hang.
	res = f.grepWithLimits(t, limits, `{"pattern":"x*","path":"dense.txt","output_mode":"content","multiline":true,"head_limit":1}`)
	if out := res.Flatten(); !strings.Contains(out, "multiline match cap reached") || strings.Contains(out, "offset=") {
		t.Fatalf("zero-width multiline result = %q", out)
	}
}

func TestConfinedGrepRejectsExcessiveContext(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	tooMany := confinedGrepMaxContext + 1
	for _, key := range []string{"-A", "-B", "-C"} {
		res := f.call(t, "Grep", map[string]any{"pattern": "x", key: tooMany})
		if !res.IsError || !strings.Contains(res.Flatten(), "between 0 and") {
			t.Errorf("%s=%d result = %q, want limit error", key, tooMany, res.Flatten())
		}
	}
}

func TestConfinedGrepNoticesStayVisibleUnderCaptureLimit(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	f.write(t, "many.txt", strings.Repeat("needle line\n", 200))
	for _, cap := range []int{512, 1201, 2000} {
		f.tc = &actool.ToolContext{WorkingDir: f.work, MaxOutputChars: cap, OutputDir: t.TempDir()}
		out := f.call(t, "Grep", map[string]any{"pattern": "needle", "path": "many.txt", "output_mode": "content"}).Flatten()
		if !strings.Contains(out, "output truncated") {
			t.Fatalf("cap %d: capture limit hid truncation notice: %q", cap, out)
		}
		if strings.Contains(out, "<persisted-output>") || len(out) > cap {
			t.Fatalf("cap %d: output exceeded visible capture budget (%d bytes): %q", cap, len(out), out)
		}
	}
}

func TestConfinedGrepByteBudgetAndCounters(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	for _, name := range []string{"a.txt", "b.txt"} {
		f.write(t, name, "needle\n")
	}
	limits := defaultConfinedGrepLimits
	limits.MaxScanBytes = 10
	res := f.grepWithLimits(t, limits, `{"pattern":"needle","glob":"*.txt","output_mode":"files_with_matches"}`)
	out := res.Flatten()
	if !strings.Contains(out, "search budget reached") || !strings.Contains(out, "visited 2 entries") || !strings.Contains(out, "scanned 1 files") {
		t.Fatalf("byte budget result = %q", out)
	}
	if !strings.Contains(out, "a.txt") || strings.Contains(out, "b.txt") {
		t.Fatalf("byte budget should stop before b.txt: %q", out)
	}
}

func TestConfinedGrepCountsDirectoriesInEntryBudget(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	for _, name := range []string{"d1", "d2", "d3"} {
		f.write(t, filepath.Join("dirs", name, "x.txt"), "needle\n")
	}
	limits := defaultConfinedGrepLimits
	limits.MaxEntries = 3
	res := f.grepWithLimits(t, limits, `{"path":"dirs","pattern":"needle","glob":"*.txt","output_mode":"files_with_matches"}`)
	if out := res.Flatten(); !strings.Contains(out, "search budget reached (visited 3 entries, scanned 0 files") || strings.Contains(out, "x.txt") {
		t.Fatalf("directory entry budget result = %q", out)
	}
}

func TestConfinedGrepZeroWidthMultilineConsistentModes(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	f.write(t, "zw.txt", "a\nb\n")
	cases := []struct {
		mode string
		want string
	}{
		{"files_with_matches", "zw.txt"},
		{"count", "zw.txt: 2"},
		{"content", "zw.txt:1:a\nzw.txt:2:b"},
	}
	for _, c := range cases {
		out := f.call(t, "Grep", map[string]any{"pattern": "(?m)^", "path": "zw.txt", "output_mode": c.mode, "multiline": true}).Flatten()
		if !strings.Contains(out, c.want) {
			t.Errorf("mode %s zero-width value = %q, want %q", c.mode, out, c.want)
		}
	}
}

func TestConfinedGrepMultilineFileLimit(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	f.write(t, "small.txt", "a\nb\n")
	limits := defaultConfinedGrepLimits
	limits.MaxMultilineFileSize = 3
	res := f.grepWithLimits(t, limits, `{"pattern":"a\\nb","glob":"*.txt","output_mode":"content","multiline":true}`)
	if out := res.Flatten(); !strings.Contains(out, "multiline search") || !strings.Contains(out, "No matches in scanned files") {
		t.Fatalf("multiline size skip result = %q", out)
	}
	res = f.grepWithLimits(t, limits, `{"pattern":"a\\nb","path":"small.txt","output_mode":"content","multiline":true}`)
	if out := res.Flatten(); !res.IsError || !strings.Contains(out, "too large for multiline search") {
		t.Fatalf("explicit large multiline result = %q (err=%v)", out, res.IsError)
	}
}

func TestConfinedGrepPathOrderAcrossPages(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	// Previous versions sorted by the complete displayed path before paging.
	for _, name := range []string{"a/b.txt", "aa.txt", "a.txt"} {
		f.write(t, filepath.Join("docs", name), "hit\n")
	}
	for mode, suffix := range map[string]string{"content": ":1:hit\n", "count": ": 1\n"} {
		for offset, name := range []string{"a.txt", filepath.Join("a", "b.txt"), "aa.txt"} {
			out := f.call(t, "Grep", map[string]any{
				"pattern": "hit", "path": "docs", "output_mode": mode, "head_limit": 1, "offset": offset,
			}).Flatten()
			if !strings.HasPrefix(out, name+suffix) || strings.Contains(out, "offset=") != (offset < 2) {
				t.Errorf("%s offset %d: got %q, want %q", mode, offset, out, name+suffix)
			}
		}
	}
}

func TestConfinedGrepLargeDirectoryDeterministicOrder(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	// Create in reverse order so traversal order cannot accidentally equal lexical
	// order, and use count mode (files_with_matches sorts by mtime independently).
	for i := 199; i >= 0; i-- {
		f.write(t, fmt.Sprintf("wide/f%03d.txt", i), "needle\n")
	}
	out := f.call(t, "Grep", map[string]any{"pattern": "needle", "path": "wide", "glob": "*.txt", "output_mode": "count", "head_limit": 0}).Flatten()
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 200 {
		t.Fatalf("wide directory results = %d lines: %q", len(lines), out)
	}
	for i, line := range lines {
		want := fmt.Sprintf("f%03d.txt: 1", i)
		if line != want {
			t.Fatalf("wide directory traversal order at %d = %q, want %q", i, line, want)
		}
	}
}

func TestConfinedGrepRegexWorkBudget(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	f.write(t, "dense.txt", strings.Repeat("a\n", 100))
	limits := defaultConfinedGrepLimits
	limits.MaxRegexWork = 400 // two matches fit, well below the 500-match cap
	res := f.grepWithLimits(t, limits, `{"pattern":"a","path":"dense.txt","output_mode":"count","multiline":true}`)
	if out := res.Flatten(); !strings.Contains(out, "regex work budget reached") || !strings.Contains(out, "dense.txt: 2") || strings.Contains(out, "multiline match cap") {
		t.Fatalf("regex budget result = %q", out)
	}
}

func TestConfinedGrepBinaryAfterRegexBudget(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	f.write(t, "a", "hit\n")
	f.write(t, "b", "hit\n")
	f.write(t, "c", "\x00hit")
	limits := defaultConfinedGrepLimits
	limits.MaxRegexWork = 32 // enough for the two text files
	got := f.grepWithLimits(t, limits, `{"pattern":"h.t","output_mode":"count","head_limit":1}`).Flatten()
	if !strings.HasPrefix(got, "a: 1\n") || !strings.Contains(got, "offset=1") || !strings.Contains(got, "skipped 1 binary") {
		t.Fatalf("binary blocked paging: %q", got)
	}
}

func TestConfinedGrepDepthLimitReportsIncomplete(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	f.write(t, "a/b/c/deep.txt", "needle\n")
	limits := defaultConfinedGrepLimits
	limits.MaxDirDepth = 1
	res := f.grepWithLimits(t, limits, `{"pattern":"needle","glob":"*.txt","output_mode":"files_with_matches"}`)
	if out := res.Flatten(); !strings.Contains(out, "incomplete scan") || strings.Contains(out, "deep.txt") {
		t.Fatalf("depth limit result = %q", out)
	}
}

func TestConfinedGrepZeroWidthEOFPolicy(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	f.write(t, "eofnl.txt", "a\n")
	f.write(t, "eof.txt", "a")
	for _, mode := range []string{"files_with_matches", "count", "content"} {
		out := f.call(t, "Grep", map[string]any{"pattern": `\z`, "path": "eofnl.txt", "output_mode": mode, "multiline": true}).Flatten()
		if !strings.Contains(out, "No matches found") {
			t.Errorf("trailing-newline EOF zero-width mode %s = %q, want no matches", mode, out)
		}
	}
	wants := map[string]string{
		"files_with_matches": "eof.txt",
		"count":              "eof.txt: 1",
		"content":            "eof.txt:1:a",
	}
	for mode, want := range wants {
		out := f.call(t, "Grep", map[string]any{"pattern": `\z`, "path": "eof.txt", "output_mode": mode, "multiline": true}).Flatten()
		if !strings.Contains(out, want) {
			t.Errorf("EOF zero-width mode %s = %q, want %q", mode, out, want)
		}
	}
}

func TestConfinedGrepMultilineEOFAtMatchCap(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	lines := strings.Repeat("a\n", 500)
	f.write(t, "a.txt", lines)
	page := func(pattern string, offset int) string {
		return f.call(t, "Grep", map[string]any{
			"path": "a.txt", "pattern": pattern, "multiline": true,
			"output_mode": "content", "head_limit": 250, "offset": offset,
		}).Flatten()
	}
	if out := page("(?m)^", 0); !strings.Contains(out, "offset=250") || strings.Contains(out, "match cap") {
		t.Errorf("EOF suppressed continuation: %q", out[max(0, len(out)-120):])
	}
	if out := page("(?m)^", 250); !strings.HasPrefix(out, "a.txt:251:a\n") || !strings.HasSuffix(out, "a.txt:500:a\n") || strings.Count(out, "\n") != 250 {
		t.Error("second page did not cover lines 251–500")
	}
	// Without a trailing newline, even a zero-width $ at EOF belongs to line 501.
	f.write(t, "a.txt", lines+"b")
	for _, pattern := range []string{"(?m)^", "(?m)$"} {
		if out := page(pattern, 0); !strings.Contains(out, "multiline match cap reached") || strings.Contains(out, "offset=") {
			t.Errorf("a real 501st match for %q must still stop paging", pattern)
		}
	}
	// Preserve real after-context, but never label the first omitted hit as context.
	f.write(t, "a.txt", lines+"skip\na\n")
	out := f.call(t, "Grep", map[string]any{
		"path": "a.txt", "pattern": "a", "multiline": true,
		"output_mode": "content", "offset": 499, "-A": 2,
	}).Flatten()
	if !strings.HasPrefix(out, "a.txt:500:a\na.txt-501-skip\n... [multiline match cap") || strings.Contains(out, "502") {
		t.Errorf("context crossed the match cap: %q", out)
	}
}

func TestConfinedGrepMixedWorkspace(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	for name, data := range map[string]string{
		"a.bin": "needle\x00" + strings.Repeat("x", 2<<20),
		"b.txt": "needle",
		"c.js":  strings.Repeat("x", 1<<20) + "needle",
	} {
		f.write(t, filepath.Join("mixed", name), data)
	}
	if err := os.Truncate(filepath.Join(f.work, "mixed", "b.txt"), 5<<30); err != nil {
		t.Fatal(err)
	}
	limits := defaultConfinedGrepLimits
	limits.MaxScanBytes = (1 << 20) + 8192
	res := f.grepWithLimits(t, limits, `{"path":"mixed","pattern":"needle","output_mode":"content"}`)
	out := res.Flatten()
	if res.IsError || len(out) > 512 || !strings.Contains(out, "c.js:1:[Omitted long matching line: 1048582 bytes, first match at col_offset=1048576]") ||
		!strings.Contains(out, "skipped 1 binary") || !strings.Contains(out, "skipped 1 file(s) larger") || strings.Contains(out, "budget reached") {
		t.Fatalf("mixed scan = %.512q", out)
	}
}

func TestConfinedGrepCancelled(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	f.write(t, "in.txt", "hello\nworld\n")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	res, err := f.tools["Grep"].Call(ctx, json.RawMessage(`{"pattern":"hello","path":"in.txt"}`), f.tc)
	if !errors.Is(err, context.Canceled) || strings.Contains(res.Flatten(), "in.txt") {
		t.Fatalf("cancelled search returned %q, %v", res.Flatten(), err)
	}
}

func TestConfinedGrepWaitIsCancellable(t *testing.T) {
	f := newGrepFixture(t)
	f.write(t, "in.txt", "hello\nworld\n")
	in := json.RawMessage(`{"pattern":"hello","path":"in.txt"}`)
	t.Run("at capacity", func(t *testing.T) {
		for range cap(confinedGrepSlots) {
			select {
			case confinedGrepSlots <- struct{}{}:
				defer func() { <-confinedGrepSlots }()
			default:
				t.Fatal("previous Grep did not release its slot")
			}
		}
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		if _, err := f.tools["Grep"].Call(ctx, in, f.tc); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("waiting for a Grep slot: %v", err)
		}
	})
	got, err := f.tools["Grep"].Call(t.Context(), in, f.tc)
	if err != nil || got.Flatten() != "in.txt\n" || len(confinedGrepSlots) != 0 {
		t.Fatalf("Grep after cancellation: %q (%v)", got.Flatten(), err)
	}
}

func TestConfinedGrepSmallDisplayDoesNotSpillOrRepeatOffset(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	f.tc.MaxOutputChars, f.tc.OutputDir = 48, t.TempDir()
	f.write(t, "small.txt", strings.Repeat("hello", 50))
	out := f.call(t, "Grep", map[string]any{"path": "small.txt", "pattern": "hello", "output_mode": "content"}).Flatten()
	files, err := os.ReadDir(f.tc.OutputDir)
	if err != nil || len(files) != 0 || len(out) > 48 || strings.Contains(out, "offset=0") || !strings.Contains(out, "truncated") {
		t.Fatalf("unusable page = %.160q, spills=%d, err=%v", out, len(files), err)
	}
}

func TestConfinedGrepSingleLineRegexBudget(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	f.write(t, "in.txt", "hello\nworld\n")
	limits := defaultConfinedGrepLimits
	limits.MaxRegexWork = 32 // file fits, expanded pattern work does not
	res := f.grepWithLimits(t, limits, `{"pattern":"h.{3}o","path":"in.txt"}`)
	if !strings.Contains(res.Flatten(), "regex work budget reached") || strings.Contains(res.Flatten(), "No matches found") {
		t.Fatalf("single-line budget: %q", res.Flatten())
	}
}

func TestConfinedGrepMinifiedRegex(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	for name, text := range map[string]string{
		"a.js": strings.Repeat("x", 1<<19) + "needle" + strings.Repeat("y", 1<<19),
		"b.js": strings.Repeat("x", 256) + "needle" + strings.Repeat("界", 64),
		"c.js": strings.Repeat("界", 31) + "needle" + strings.Repeat("x", 256),
		"d.js": strings.Repeat("z", 64) + "needle" + strings.Repeat("界", 31),
	} {
		f.write(t, filepath.Join("scripts", name), text)
	}
	search := func(pattern string) string {
		return f.call(t, "Grep", map[string]any{
			"path": "scripts", "pattern": pattern, "output_mode": "count",
		}).Flatten()
	}
	for _, pattern := range []string{".{32}needle.{32}", ".{64}needle.{64}"} {
		if got := search(pattern); got != "a.js: 1\nb.js: 1\n" {
			t.Errorf("%s: %q", pattern, got)
		}
	}
	folded := f.call(t, "Grep", map[string]any{"path": "scripts/b.js", "pattern": ".{32}NEEDLE.{32}", "-i": true})
	if got := folded.Flatten(); got != "b.js\n" {
		t.Errorf("case-insensitive search: %q", got)
	}
	// The first file cannot fit even a fresh budget. Still scan the small files.
	if got := search("x.{200}needle"); !strings.HasPrefix(got, "b.js: 1\n") ||
		!strings.Contains(got, "regex work budget") || strings.Contains(got, "offset=") {
		t.Errorf("over-budget file blocked later matches: %q", got)
	}
}

func TestConfinedGrepSkippedDirectory(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	f.write(t, "deps/vendor/a.go", "needle")
	search := func(path string) string {
		return f.call(t, "Grep", map[string]any{"path": path, "glob": "*.go", "pattern": "needle"}).Flatten()
	}
	if got := search("deps"); !strings.Contains(got, "skipped 1 dir") || !strings.Contains(got, "path") {
		t.Errorf("silent exclusion: %q", got)
	}
	if got := search("deps/vendor"); got != "a.go\n" {
		t.Errorf("direct search: %q", got)
	}
}

func TestConfinedGrepNewestPageAndFilters(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	for i, name := range []string{"a.js", "b.js", "c.js", "d.js", "other.go"} {
		p := f.write(t, filepath.Join("docs", name), "needle")
		stamp := time.Unix(1700000000+int64(i/2), 0)
		if err := os.Chtimes(p, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	out := f.call(t, "Grep", map[string]any{"pattern": "needle", "path": "docs", "type": "js", "head_limit": 2, "offset": 1}).Flatten()
	if !strings.HasPrefix(out, "d.js\na.js\n") || !strings.Contains(out, "1 more result(s)") || !strings.Contains(out, "offset=3") {
		t.Fatalf("unexpected page: %q", out)
	}
	if !strings.Contains(out, "restart at 0") || !strings.Contains(out, "timestamps") {
		t.Fatalf("missing filename continuation warning: %q", out)
	}
}

func TestConfinedGrepContextWrap(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	f.write(t, "ctx.txt", "1\n2\n3\nhit\n5\nhit\n7\n8\n9\nhit\n")
	out := f.call(t, "Grep", map[string]any{"pattern": "hit", "path": "ctx.txt", "output_mode": "content", "-B": 2}).Flatten()
	if out != "ctx.txt-2-2\nctx.txt-3-3\nctx.txt:4:hit\nctx.txt-5-5\nctx.txt:6:hit\n--\nctx.txt-8-8\nctx.txt-9-9\nctx.txt:10:hit\n" {
		t.Fatalf("context after wrap: %q", out)
	}
}

func TestConfinedGrepPageDisplacedByFooter(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	f.tc.MaxOutputChars = 512
	f.write(t, "a.txt", strings.Repeat(strings.Repeat("a", 500)+"\n", 2))
	out := f.call(t, "Grep", map[string]any{"path": "a.txt", "pattern": "a", "output_mode": "content", "head_limit": 1}).Flatten()
	if len(out) > 512 || !strings.Contains(out, "a.txt:1:") || strings.Contains(out, "offset=") || !strings.Contains(out, "output truncated") {
		t.Fatalf("first page: %q", out)
	}
	out = f.call(t, "Grep", map[string]any{"path": "a.txt", "pattern": "a", "output_mode": "content", "head_limit": 1, "offset": 1}).Flatten()
	if len(out) > 512 || !strings.HasPrefix(out, "a.txt:2:") || strings.Contains(out, "offset=") {
		t.Fatalf("last page: %q", out)
	}
	f.tc.MaxOutputChars = 20
	out = f.call(t, "Grep", map[string]any{"pattern": "missing", "path": "a.txt", "multiline": true, "output_mode": "count"}).Flatten()
	if len(out) > 20 || out != "No matches found" {
		t.Fatalf("no match: %q", out)
	}
	f.write(t, "binary", "x\x00")
	out = f.call(t, "Grep", map[string]any{"pattern": "missing", "path": "binary"}).Flatten()
	if len(out) > 20 || !strings.Contains(out, "skipped 1") {
		t.Fatalf("skip notice: %q", out)
	}
}

func TestConfinedGrepUsesOpenedFileTime(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	w := f.openRoot(t)
	file := f.write(t, "hit.txt", "needle")
	fi, err := w.Lstat("hit.txt")
	if err != nil {
		t.Fatal(err)
	}
	// The size still matches the listing, but the timestamp used for paging changed.
	stamp := time.Unix(1700000000, 0)
	if err := os.Chtimes(file, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	s := grepSearch{root: w, in: grepInput{Pattern: "needle"}, limits: defaultConfinedGrepLimits}
	if err := s.prepare(); err != nil {
		t.Fatal(err)
	}
	s.scan("hit.txt", "hit.txt", fi.Size())
	if len(s.page.files) != 1 || !s.page.files[0].mod.Equal(stamp) {
		t.Fatalf("expected the opened file timestamp, got %v", s.page.files)
	}
}

func TestConfinedGrepFileGrowth(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	w := f.openRoot(t)
	// Pass stale file info without depending on a concurrent writer. A late
	// size change must discard even hits from blocks already processed.
	for _, size := range []int{0, 4, 9000, 100000} {
		text := strings.Repeat("x", size)
		f.write(t, "growing.txt", text)
		fi, err := w.Lstat("growing.txt")
		if err != nil {
			t.Fatal(err)
		}
		f.write(t, "growing.txt", text+"needle")
		s := grepSearch{root: w, in: grepInput{Pattern: "x", OutputMode: "content"}, limits: defaultConfinedGrepLimits}
		if err := s.prepare(); err != nil {
			t.Fatal(err)
		}
		s.scan("growing.txt", "growing.txt", fi.Size())
		if s.progress.changed != 1 || s.progress.bytesRead != int64(size) || s.page.total != 0 {
			t.Errorf("stale size %d: progress %+v, rows %d", size, s.progress, s.page.total)
		}
	}
}

func TestConfinedGrepSkippedSymlink(t *testing.T) {
	t.Parallel()
	f := newConfinedFixture(t)
	out := f.call(t, "Grep", map[string]any{"pattern": "hello", "glob": "lnin"}).Flatten()
	if !strings.Contains(out, "skipped 1 symlink") || strings.Contains(out, "lnin\n") {
		t.Fatalf("symlink coverage: %q", out)
	}
	res := f.call(t, "Grep", map[string]any{"pattern": "hello", "path": "lnin"})
	if !res.IsError || !strings.Contains(res.Flatten(), "symlink") {
		t.Fatalf("explicit symlink: %q", res.Flatten())
	}
}

func TestConfinedGrepRankedPathBudget(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	// A shorter but older path cannot fill the gap left by an evicted newer one.
	// A later, newer match can still join the prefix.
	for name, mtime := range map[string]int64{"aaaa": 3, "bbbb": 2, "c": 1, "d": 0, "e": 4} {
		p := f.write(t, name, "needle")
		stamp := time.Unix(1700000000+mtime, 0)
		if err := os.Chtimes(p, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	limits := defaultConfinedGrepLimits
	limits.MaxPathBytes = 6
	got := f.grepWithLimits(t, limits, `{"pattern":"needle","glob":"[a-e]*"}`)
	if out := got.Flatten(); !strings.HasPrefix(out, "e\naaaa\n... [file path budget") || strings.Contains(out, "offset=") {
		t.Fatalf("ranked prefix: %q", out)
	}
}

func TestConfinedGrepNoPartialFilePage(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	for _, name := range []string{strings.Repeat("a", 40), strings.Repeat("b", 40)} {
		f.write(t, name, "needle")
	}
	f.tc.MaxOutputChars = 48
	for _, mode := range []string{"files_with_matches", "count"} {
		got := f.call(t, "Grep", map[string]any{"pattern": "needle", "glob": "[ab]*", "head_limit": 1, "output_mode": mode}).Flatten()
		if len(got) > 48 || strings.Contains(got, "offset=") || strings.Contains(got, "...") || !strings.Contains(got, "display limit") {
			t.Errorf("partial %s page: %q", mode, got)
		}
	}
	f.tc.MaxOutputChars = 100
	got := f.call(t, "Grep", map[string]any{"pattern": "needle", "glob": "[ab]*", "head_limit": 1}).Flatten()
	if !strings.Contains(got, "offset=1") || strings.IndexByte(got, '\n') != 40 {
		t.Errorf("complete path page: %q", got)
	}
}

func TestConfinedGrepIncompleteScanNoOffset(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	for _, name := range []string{"a.txt", "b.txt"} {
		f.write(t, name, "needle")
	}
	if err := os.MkdirAll(filepath.Join(f.work, "sub", "nested"), 0755); err != nil {
		t.Fatal(err)
	}
	limits := defaultConfinedGrepLimits
	limits.MaxDirDepth = 1
	got := f.grepWithLimits(t, limits, `{"pattern":"needle","head_limit":1}`)
	if out := got.Flatten(); !strings.Contains(out, "incomplete scan") || !strings.Contains(out, "output truncated") || strings.Contains(out, "offset=") {
		t.Fatalf("partial scan: %q", out)
	}
}

func TestConfinedReadRejectsOversizedFile(t *testing.T) {
	t.Parallel()
	f := newGrepFixture(t)
	bigPath := filepath.Join(f.work, "oversized.txt")
	fh, err := os.Create(bigPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := fh.Truncate(confinedMaxReadBytes + 1); err != nil {
		fh.Close()
		t.Fatal(err)
	}
	if err := fh.Close(); err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct {
		tool string
		in   map[string]any
	}{
		{"Read", map[string]any{"file_path": "oversized.txt"}},
		{"Edit", map[string]any{"file_path": "oversized.txt", "old_string": "a", "new_string": "b"}},
		{"MultiEdit", map[string]any{"file_path": "oversized.txt", "edits": []any{map[string]any{"old_string": "a", "new_string": "b"}}}},
	} {
		res := f.call(t, c.tool, c.in)
		if !res.IsError || !strings.Contains(res.Flatten(), errFileTooLarge.Error()) {
			t.Errorf("%s on oversized file: isErr=%v out=%q, want error containing %q", c.tool, res.IsError, res.Flatten(), errFileTooLarge.Error())
		}
	}

	// Verify exact-limit acceptance and limit+1 refusal through readFileLimit.
	f.write(t, "exact.txt", "12345678")
	w := f.openRoot(t)
	if data, err := w.readFileLimit("exact.txt", 8); err != nil || string(data) != "12345678" {
		t.Fatalf("readFileLimit at exact cap: data=%q err=%v", data, err)
	}
	if _, err := w.readFileLimit("exact.txt", 7); !errors.Is(err, errFileTooLarge) {
		t.Fatalf("readFileLimit over cap: err=%v, want errFileTooLarge", err)
	}
}
