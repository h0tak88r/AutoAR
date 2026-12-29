package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// spillFixture is sharedFixture with spill directories outside the run directories,
// as they are when the server runs as root. Every spill file holds confinedSecret.
func spillFixture(t *testing.T) (base string, as func(dir string) *confinedFixture) {
	t.Helper()
	base, as = sharedFixture(t)
	for _, dir := range []string{"tasks/7", "tasks/8", "tasks/77", "tasks/0", "tasks/-7", "sessions/conv-3", "sessions/conv-33", "sessions"} {
		p := filepath.Join(base, "spill", filepath.FromSlash(dir))
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "output-1-1.txt"), []byte("first\n"+confinedSecret+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return base, as
}

func (f *confinedFixture) callAs(t *testing.T, run RunInfo, tool string, in map[string]any) actool.Result {
	t.Helper()
	raw, _ := json.Marshal(in)
	res, err := f.tools[tool].Call(WithRunInfo(context.Background(), run), raw, f.tc)
	if err != nil {
		t.Fatalf("%s(%s): %v", tool, raw, err)
	}
	return res
}

// spillDenied checks that no file tool reads or changes a path. A refusal may repeat
// the path, never the content.
func (f *confinedFixture) spillDenied(t *testing.T, run RunInfo, paths ...string) {
	t.Helper()
	for _, p := range paths {
		for tool, in := range map[string]map[string]any{
			"Read":      {"file_path": p},
			"LS":        {"path": p},
			"Grep":      {"pattern": "TOPSECRET", "path": p, "output_mode": "content"},
			"Glob":      {"pattern": "*", "path": p},
			"Write":     {"file_path": p, "content": "changed"},
			"Edit":      {"file_path": p, "old_string": "TOPSECRET", "new_string": "changed"},
			"MultiEdit": {"file_path": p, "edits": []any{map[string]any{"old_string": "TOPSECRET", "new_string": "changed"}}},
		} {
			if res := f.callAs(t, run, tool, in); !res.IsError || strings.Contains(res.Flatten(), confinedSecret) {
				t.Errorf("%s of %s as %+v is answered %q", tool, p, run, res.Flatten())
			}
		}
	}
}

// The agents of a task and a chat read, list and search their own spill files by the
// absolute path the persisted-output message shows.
func TestSpillDirReadable(t *testing.T) {
	t.Parallel()
	base, as := spillFixture(t)
	for _, c := range []struct {
		dir, spill string
		run        RunInfo
	}{
		{"7/i1", "tasks/7", RunInfo{TaskID: 7, IntentID: 1}},
		{"7/main", "tasks/7", RunInfo{TaskID: 7}}, // the planner
		{"../sessions/s1", "sessions/conv-3", RunInfo{SessionID: "conv-3"}},
		{"7/i2", "sessions/conv-3", RunInfo{SessionID: "conv-3"}}, // a chat that works below tasks/
	} {
		f := as(c.dir)
		dir := filepath.Join(base, "spill", filepath.FromSlash(c.spill))
		file := filepath.Join(dir, "output-1-1.txt")
		unclean := dir + string(filepath.Separator) + ".." + string(filepath.Separator) + filepath.Base(dir) + string(filepath.Separator) + "output-1-1.txt"
		for _, call := range []struct {
			tool, want string
			in         map[string]any
		}{
			{"Read", "2\t" + confinedSecret, map[string]any{"file_path": file}},
			{"Read", "2\t" + confinedSecret, map[string]any{"file_path": unclean}},
			{"Grep", "output-1-1.txt:2:" + confinedSecret, map[string]any{"pattern": "TOPSECRET", "path": file, "output_mode": "content"}},
			{"Grep", "output-1-1.txt:2:" + confinedSecret, map[string]any{"pattern": "TOPSECRET", "path": dir, "output_mode": "content"}},
			{"LS", "output-1-1.txt", map[string]any{"path": dir}},
		} {
			if res := f.callAs(t, c.run, call.tool, call.in); res.IsError || !strings.Contains(res.Flatten(), call.want) {
				t.Errorf("%s %v as %+v = %q, want %q", call.tool, call.in, c.run, res.Flatten(), call.want)
			}
		}
		// Calls that name no spill path keep to the working directory.
		if res := f.callAs(t, c.run, "LS", map[string]any{}); res.IsError || strings.Contains(res.Flatten(), "output-1-1.txt") {
			t.Errorf("LS without a path = %q", res.Flatten())
		}
		own := f.write(t, "mine.txt", "my own file")
		if res := f.callAs(t, c.run, "Read", map[string]any{"file_path": own}); res.IsError || !strings.Contains(res.Flatten(), "my own file") {
			t.Errorf("Read of %s = %q", own, res.Flatten())
		}
	}
}

// What a tool really spilled can be read back from the path in its result.
func TestSpillReadFromPersistedOutput(t *testing.T) {
	t.Parallel()
	base, as := spillFixture(t)
	f := as("7/i1")
	spilled := actool.Capture(&actool.ToolContext{OutputDir: TaskSpillDir(base, "7")}, strings.Repeat("filler\n", 6000)+"the last line")
	_, rest, _ := strings.Cut(spilled, "Full output saved to  ")
	file, _, ok := strings.Cut(rest, " </persisted-output>")
	if !ok {
		t.Fatalf("no spill: %.200q", rest)
	}
	res := f.callAs(t, RunInfo{TaskID: 7}, "Read", map[string]any{"file_path": file, "offset": 6001})
	if res.IsError || res.Flatten() != "  6001\tthe last line\n" {
		t.Fatalf("Read of the spill file = %q", res.Flatten())
	}
}

func TestSpillDirReadOnly(t *testing.T) {
	t.Parallel()
	base, as := spillFixture(t)
	f, run := as("7/i1"), RunInfo{TaskID: 7}
	dir := TaskSpillDir(base, "7")
	file := filepath.Join(dir, "output-1-1.txt")
	for tool, in := range map[string]map[string]any{
		"Write":     {"file_path": file, "content": "changed"},
		"Edit":      {"file_path": file, "old_string": "TOPSECRET", "new_string": "changed"},
		"MultiEdit": {"file_path": file, "edits": []any{map[string]any{"old_string": "TOPSECRET", "new_string": "changed"}}},
		"Glob":      {"pattern": "*", "path": dir},
	} {
		if res := f.callAs(t, run, tool, in); !res.IsError {
			t.Errorf("%s in the spill directory = %q", tool, res.Flatten())
		}
	}
	if res := f.callAs(t, run, "Write", map[string]any{"file_path": filepath.Join(dir, "new.txt"), "content": "x"}); !res.IsError {
		t.Errorf("a new file in the spill directory = %q", res.Flatten())
	}
	if b, err := os.ReadFile(file); err != nil || string(b) != "first\n"+confinedSecret+"\n" {
		t.Errorf("spill file changed: %q %v", b, err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
		t.Errorf("spill directory = %v %v", entries, err)
	}
}

// Nothing else opens: no other task or session, no parent, no run without an id.
func TestSpillDirStaysConfined(t *testing.T) {
	t.Parallel()
	base, as := spillFixture(t)
	f := as("7/i1")
	spill := filepath.Join(base, "spill")
	out := func(dir string) string { return filepath.Join(spill, filepath.FromSlash(dir), "output-1-1.txt") }
	sep := string(filepath.Separator)
	own := filepath.Join(spill, "tasks", "7") + sep
	task := RunInfo{TaskID: 7}

	f.spillDenied(t, task,
		out("tasks/8"), out("tasks/77"), out("sessions/conv-3"), out("sessions"),
		filepath.Join(spill, "tasks", "8"), filepath.Join(spill, "tasks"), spill,
		own+".."+sep+"8"+sep+"output-1-1.txt",
		own+".."+sep+".."+sep+".."+sep+"jwt.key",
		own+"..", filepath.Join(base, "jwt.key"),
		filepath.Join("..", "..", "..", "spill", "tasks", "8", "output-1-1.txt"))
	f.spillDenied(t, RunInfo{SessionID: "conv-3"},
		out("sessions/conv-33"), out("sessions"), out("tasks/7"),
		filepath.Join(spill, "sessions", "conv-3")+sep+".."+sep+"conv-33"+sep+"output-1-1.txt")
	// A run without a usable id has no spill directory.
	for _, run := range []RunInfo{{}, {TaskID: -7}, {SessionID: ".."}, {SessionID: "../tasks/7"}, {SessionID: "conv-3/."}} {
		f.spillDenied(t, run, out("tasks/7"), out("tasks/0"), out("tasks/-7"), out("sessions"), out("sessions/conv-3"))
	}
	// Nor has a call without a context.
	in, _ := json.Marshal(map[string]any{"file_path": out("tasks/7")})
	var none context.Context
	if res, err := f.tools["Read"].Call(none, in, f.tc); err != nil || !res.IsError {
		t.Errorf("Read without a context = %q, %v", res.Flatten(), err)
	}

	if runtime.GOOS == "windows" {
		return // no symlinks without a privilege
	}
	for name, target := range map[string]string{
		"abs": filepath.Join(base, "jwt.key"),
		"rel": filepath.Join("..", "8", "output-1-1.txt"),
		"dir": filepath.Join("..", "8"),
	} {
		if err := os.Symlink(target, own+name); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(filepath.Join(base, "jwt.key"), own+"hard"); err != nil {
		t.Fatal(err)
	}
	f.spillDenied(t, task, own+"abs", own+"rel", filepath.Join(own, "dir", "output-1-1.txt"), own+"hard")
	// A search of the directory does not follow the links either.
	if res := f.callAs(t, task, "Grep", map[string]any{"pattern": "TOPSECRET", "path": own, "output_mode": "content"}); strings.Count(res.Flatten(), confinedSecret) != 1 {
		t.Errorf("Grep of the directory = %q", res.Flatten())
	}
	// The spill directory itself replaced by a link that stays in the data directory.
	if err := os.RemoveAll(own); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("8", strings.TrimSuffix(own, sep)); err != nil {
		t.Fatal(err)
	}
	f.spillDenied(t, task, own+"output-1-1.txt", strings.TrimSuffix(own, sep))
	for _, p := range []string{out("tasks/8"), out("sessions/conv-3")} {
		if b, err := os.ReadFile(p); err != nil || string(b) != "first\n"+confinedSecret+"\n" {
			t.Errorf("%s changed: %q %v", p, b, err)
		}
	}
}
