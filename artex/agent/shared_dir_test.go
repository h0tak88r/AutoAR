package agent

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

// sharedFixture has the run directories of intents 1 and 2 and of the planner of
// task 7, those of task 8, and a key file, all below one data directory.
func sharedFixture(t *testing.T) (base string, as func(dir string) *confinedFixture) {
	t.Helper()
	f := newGrepFixture(t)
	for _, task := range []int64{7, 8} {
		for intent := range int64(3) {
			dir := ensureRunDir(f.base, task, intent)
			if err := os.WriteFile(filepath.Join(dir, "own.txt"), []byte(confinedSecret), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		ensureSharedDir(f.base, task)
	}
	if err := os.WriteFile(filepath.Join(f.base, "jwt.key"), []byte(confinedSecret), 0o600); err != nil {
		t.Fatal(err)
	}
	return f.base, func(dir string) *confinedFixture {
		run := filepath.Join(f.base, "tasks", filepath.FromSlash(dir))
		return &confinedFixture{base: f.base, work: run, tools: f.tools, tc: &actool.ToolContext{WorkingDir: run}}
	}
}

// What one worker leaves in the shared directory, the next one of the task reads,
// finds and changes with every file tool, by both forms of the path.
func TestSharedDirAcrossIntents(t *testing.T) {
	t.Parallel()
	base, as := sharedFixture(t)
	shared := filepath.Join(base, "tasks", "7", "shared")
	first, second := as("7/i1"), as("7/i2")
	ok := func(f *confinedFixture, want, tool string, in map[string]any) {
		t.Helper()
		if res := f.call(t, tool, in); res.IsError || !strings.Contains(res.Flatten(), want) {
			t.Fatalf("%s %v = %q, want %q", tool, in, res.Flatten(), want)
		}
	}
	ok(first, "", "Write", map[string]any{"file_path": "../shared/tools/login.py", "content": "token = 'alpha'\n"})
	ok(second, "alpha", "Read", map[string]any{"file_path": "../shared/tools/login.py"})
	ok(second, "alpha", "Read", map[string]any{"file_path": filepath.Join(shared, "tools", "login.py")})
	ok(second, "", "Edit", map[string]any{"file_path": "../shared/tools/login.py", "old_string": "alpha", "new_string": "bravo"})
	ok(first, "bravo", "Grep", map[string]any{"pattern": "token", "path": "../shared", "output_mode": "content"})
	ok(first, "login.py", "Glob", map[string]any{"pattern": "**/*.py", "path": "../shared"})
	ok(first, "tools", "LS", map[string]any{"path": "../shared"})
	b, err := os.ReadFile(filepath.Join(shared, "tools", "login.py"))
	if err != nil || string(b) != "token = 'bravo'\n" {
		t.Fatalf("shared file = %q, %v", b, err)
	}
	// A relative path without ../shared still means the own directory.
	ok(second, "", "Write", map[string]any{"file_path": "shared/x.txt", "content": "mine"})
	if _, err := os.Stat(filepath.Join(shared, "x.txt")); err == nil {
		t.Fatal("shared/x.txt of a run went to the shared directory")
	}
}

// The shared directory opens nothing else: no other run, task or file, not through
// a link either, and only workers get it.
func TestSharedDirStaysConfined(t *testing.T) {
	t.Parallel()
	base, as := sharedFixture(t)
	own := filepath.Join(base, "tasks", "7", "shared", "own.txt")
	for _, dir := range []string{"7", "8"} {
		if err := os.WriteFile(filepath.Join(base, "tasks", dir, "shared", "own.txt"), []byte(confinedSecret), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	denied := func(f *confinedFixture, paths ...string) {
		t.Helper()
		for _, p := range paths {
			for tool, in := range map[string]map[string]any{
				"Read":  {"file_path": p},
				"Write": {"file_path": p, "content": "changed"},
				"Edit":  {"file_path": p, "old_string": "TOPSECRET", "new_string": "changed"},
				"Grep":  {"pattern": "TOPSECRET", "path": p, "output_mode": "content"},
			} {
				if res := f.call(t, tool, in); !res.IsError || strings.Contains(res.Flatten(), confinedSecret) {
					t.Errorf("%s of %s from %s is answered %q", tool, p, f.work, res.Flatten())
				}
			}
		}
	}
	worker := as("7/i1")
	denied(worker, "../i2/own.txt", "../main/own.txt", "../shared/../i2/own.txt", "../shared/../../8/shared/own.txt",
		"../../8/shared/own.txt", filepath.Join(base, "tasks", "8", "shared", "own.txt"), "../shared/../../../jwt.key", "../sharedx/own.txt")
	// The planner keeps to its own directory, and so does a run that is no task's.
	denied(as("7/main"), "../shared/own.txt", own)
	denied(as("7/shared"), "../i1/own.txt")
	denied(as("../sessions/s1"), "../../tasks/7/shared/own.txt", own)
	// Only the directories below tasks/ have a shared one.
	for _, dir := range []string{"i1", "shared", "../../tasks/7/uploads"} {
		if err := os.MkdirAll(filepath.Join(base, "sessions", "7", dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(base, "sessions", "7", "shared", "own.txt"), []byte(confinedSecret), 0o644); err != nil {
		t.Fatal(err)
	}
	denied(as("../sessions/7/i1"), "../shared/own.txt")
	denied(as("7/uploads"), "../shared/own.txt")

	if runtime.GOOS == "windows" {
		return // no symlinks without a privilege
	}
	shared := filepath.Join(base, "tasks", "7", "shared")
	if err := os.Symlink(filepath.Join(base, "jwt.key"), filepath.Join(shared, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "i2"), filepath.Join(shared, "run")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(base, "jwt.key"), filepath.Join(shared, "hard")); err != nil {
		t.Fatal(err)
	}
	denied(worker, "../shared/link", "../shared/run/own.txt", "../shared/hard")
	// The shared directory itself replaced by a link.
	if err := os.RemoveAll(shared); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(base, "tasks", "8", "shared"), shared); err != nil {
		t.Fatal(err)
	}
	denied(worker, "../shared/own.txt")
	for _, f := range []string{"jwt.key", "tasks/7/i2/own.txt", "tasks/8/shared/own.txt"} {
		if b, err := os.ReadFile(filepath.Join(base, filepath.FromSlash(f))); err != nil || string(b) != confinedSecret {
			t.Errorf("%s changed: %q %v", f, b, err)
		}
	}
}

// Task uploads under tasks/<id>/main/uploads are readable (read-only) by the
// task's workers via ../main/uploads/<file>, the host path, and in required
// sandbox mode via /workspace/main/uploads/<file>. The planner can also read
// its own /workspace/main/... paths in sandbox mode. Writes to uploads and
// reads of private main files or other tasks' uploads stay refused.
func TestTaskUploadsReadOnlyForWorkersAndSandboxWorkspacePaths(t *testing.T) {
	base, as := sharedFixture(t)
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(nil) })

	for _, task := range []string{"7", "8"} {
		up := filepath.Join(base, "tasks", task, "main", "uploads")
		if err := os.MkdirAll(up, 0o755); err != nil {
			t.Fatal(err)
		}
		content := "Hello ARTEX task " + task + "\n"
		if err := os.WriteFile(filepath.Join(up, "test.txt"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	planner := as("7/main")
	worker := as("7/i1")
	if err := os.WriteFile(filepath.Join(base, "tasks", "7", "shared", "handoff.txt"), []byte("shared-ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "tasks", "7", "i1", "local.txt"), []byte("local-ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	ok := func(f *confinedFixture, want, tool string, in map[string]any) {
		t.Helper()
		if res := f.call(t, tool, in); res.IsError || !strings.Contains(res.Flatten(), want) {
			t.Fatalf("%s %v from %s = isErr=%v %q, want %q", tool, in, f.work, res.IsError, res.Flatten(), want)
		}
	}
	// Planner reads uploaded file by sandbox path and relative path.
	ok(planner, "Hello ARTEX task 7", "Read", map[string]any{"file_path": "/workspace/main/uploads/test.txt"})
	ok(planner, "Hello ARTEX task 7", "Read", map[string]any{"file_path": "uploads/test.txt"})
	ok(planner, "test.txt", "LS", map[string]any{"path": "/workspace/main/uploads"})

	// Worker reads uploaded file by sandbox path, relative path, and host path,
	// plus its own /workspace/i1 and /workspace/shared paths.
	hostUpload := filepath.Join(base, "tasks", "7", "main", "uploads", "test.txt")
	ok(worker, "Hello ARTEX task 7", "Read", map[string]any{"file_path": "/workspace/main/uploads/test.txt"})
	ok(worker, "Hello ARTEX task 7", "Read", map[string]any{"file_path": "../main/uploads/test.txt"})
	ok(worker, "Hello ARTEX task 7", "Read", map[string]any{"file_path": hostUpload})
	ok(worker, "Hello ARTEX task 7", "Grep", map[string]any{"pattern": "Hello ARTEX", "path": "/workspace/main/uploads", "output_mode": "content"})
	ok(worker, "test.txt", "LS", map[string]any{"path": "/workspace/main/uploads"})
	ok(worker, "test.txt", "Glob", map[string]any{"pattern": "*.txt", "path": "/workspace/main/uploads"})
	ok(worker, "shared-ok", "Read", map[string]any{"file_path": "/workspace/shared/handoff.txt"})
	ok(worker, "local-ok", "Read", map[string]any{"file_path": "/workspace/i1/local.txt"})

	// Workers cannot write/edit uploads, nor read private main files, sibling
	// workers, or other tasks' uploads.
	for _, tc := range []struct {
		f    *confinedFixture
		tool string
		in   map[string]any
	}{
		{worker, "Write", map[string]any{"file_path": "/workspace/main/uploads/test.txt", "content": "pwned"}},
		{worker, "Write", map[string]any{"file_path": "../main/uploads/new.txt", "content": "pwned"}},
		{worker, "Edit", map[string]any{"file_path": "/workspace/main/uploads/test.txt", "old_string": "Hello", "new_string": "Pwned"}},
		{worker, "Read", map[string]any{"file_path": "/workspace/main/own.txt"}},
		{worker, "Read", map[string]any{"file_path": "/workspace/main/uploads/../own.txt"}},
		{worker, "Read", map[string]any{"file_path": "../main/uploads/../own.txt"}},
		{worker, "Read", map[string]any{"file_path": "/workspace/i2/own.txt"}},
		{worker, "Read", map[string]any{"file_path": filepath.Join(base, "tasks", "8", "main", "uploads", "test.txt")}},
		{worker, "Read", map[string]any{"file_path": "/workspace/../../jwt.key"}},
		{planner, "Read", map[string]any{"file_path": "/workspace/shared/handoff.txt"}},
		{planner, "Read", map[string]any{"file_path": "/workspace/i1/local.txt"}},
	} {
		if res := tc.f.call(t, tc.tool, tc.in); !res.IsError || strings.Contains(res.Flatten(), confinedSecret) || strings.Contains(res.Flatten(), "Hello ARTEX task 8") {
			t.Errorf("%s %v from %s was not refused: %q", tc.tool, tc.in, tc.f.work, res.Flatten())
		}
	}

	if b, err := os.ReadFile(hostUpload); err != nil || string(b) != "Hello ARTEX task 7\n" {
		t.Fatalf("upload was modified: %q %v", b, err)
	}

	if runtime.GOOS == "windows" {
		return
	}
	up := filepath.Join(base, "tasks", "7", "main", "uploads")
	if err := os.Symlink(filepath.Join(base, "jwt.key"), filepath.Join(up, "link.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(base, "jwt.key"), filepath.Join(up, "hard.txt")); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/workspace/main/uploads/link.txt", "/workspace/main/uploads/hard.txt"} {
		if res := worker.call(t, "Read", map[string]any{"file_path": p}); !res.IsError || strings.Contains(res.Flatten(), confinedSecret) {
			t.Errorf("Read %s leaked secret: %q", p, res.Flatten())
		}
	}
}
