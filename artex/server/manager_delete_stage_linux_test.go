//go:build linux

package server

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// mountTmpfs mounts a private tmpfs on dir, or skips the test when this process
// may not mount (an unprivileged run outside a mount namespace).
func mountTmpfs(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mount("tmpfs", dir, "tmpfs", 0, "size=8m"); err != nil {
		t.Skipf("cannot mount a tmpfs to simulate separate mounts: %v", err)
	}
	t.Cleanup(func() { _ = syscall.Unmount(dir, syscall.MNT_DETACH) })
}

func writeStageFixture(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// stageFixtureFiles are the files task 78 (exploration 5) owns in every parent
// stageTaskFiles stages in.
var stageFixtureFiles = map[string]string{
	filepath.Join("tasks", "78", "main", "notes.txt"):                 "workspace",
	filepath.Join("spill", "tasks", "78", "output-1-1.txt"):           "spill",
	filepath.Join("transcripts", "exp5-main.jsonl"):                   "transcript",
	filepath.Join("transcripts", "exp5-worker-i2", "sidechain.jsonl"): "sidechain",
}

// The task workspace, spill and transcript parents can each be a separate mount.
// Staging, rollback and commit must stay on each source mount (no EXDEV).
func TestStageTaskFilesAcrossMounts(t *testing.T) {
	dataDir := t.TempDir()
	for _, sub := range []string{"tasks", filepath.Join("spill", "tasks"), "transcripts"} {
		mountTmpfs(t, filepath.Join(dataDir, sub))
	}
	for rel, body := range stageFixtureFiles {
		writeStageFixture(t, filepath.Join(dataDir, rel), body)
	}

	stage, err := stageTaskFiles(dataDir, "78", 5)
	if err != nil {
		t.Fatalf("stage across mounts: %v", err)
	}
	for rel := range stageFixtureFiles {
		assertPathMissing(t, filepath.Join(dataDir, rel))
	}
	if err := stage.rollback(); err != nil {
		t.Fatalf("rollback across mounts: %v", err)
	}
	for rel, body := range stageFixtureFiles {
		if got, err := os.ReadFile(filepath.Join(dataDir, rel)); err != nil || string(got) != body {
			t.Fatalf("%s after rollback = %q, %v; want %q", rel, got, err, body)
		}
	}

	deleted, err := deleteTaskFiles(dataDir, "78", 5)
	if err != nil || !deleted {
		t.Fatalf("delete across mounts: deleted=%v err=%v", deleted, err)
	}
	for rel := range stageFixtureFiles {
		assertPathMissing(t, filepath.Join(dataDir, rel))
	}
	for _, sub := range []string{"tasks", filepath.Join("spill", "tasks"), "transcripts"} {
		if left, _ := filepath.Glob(filepath.Join(dataDir, sub, ".delete-staging-*")); len(left) != 0 {
			t.Fatalf("staging left in %s: %v", sub, left)
		}
	}
}

// A deletion interrupted between staging and its commit leaves an owner-only
// staging directory in data/tasks. Preparing the executor drop at the next start
// must not share it with the executor group.
func TestShareRunDirsSkipsDeleteStagingAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	dataDir := t.TempDir()
	writeStageFixture(t, filepath.Join(dataDir, "tasks", "78", "main", "notes.txt"), "workspace")
	writeStageFixture(t, filepath.Join(dataDir, "tasks", "79", "main", "notes.txt"), "other task")
	if _, err := stageTaskFiles(dataDir, "78", 5); err != nil {
		t.Fatal(err)
	}
	stages, err := filepath.Glob(filepath.Join(dataDir, "tasks", ".delete-staging-78-*"))
	if err != nil || len(stages) != 1 {
		t.Fatalf("staging directories = %v (%v), want one", stages, err)
	}
	type snapshot struct {
		mode     os.FileMode
		uid, gid uint32
	}
	take := func() map[string]snapshot {
		out := map[string]snapshot{}
		err := filepath.Walk(stages[0], func(path string, fi os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			st := fi.Sys().(*syscall.Stat_t)
			out[path] = snapshot{fi.Mode(), st.Uid, st.Gid}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	before := take()
	if got := before[stages[0]].mode.Perm(); got != 0o700 {
		t.Fatalf("staging directory mode = %v, want 0700", got)
	}

	if err := shareRunDirs(dataDir, DefaultExecUID, os.Getgid()); err != nil {
		t.Fatalf("shareRunDirs: %v", err)
	}
	after := take()
	if len(after) != len(before) {
		t.Fatalf("staging entries changed: before %v, after %v", before, after)
	}
	for path, want := range before {
		if got := after[path]; got != want {
			t.Errorf("%s: %v uid %d gid %d after shareRunDirs, want %v uid %d gid %d", path, got.mode, got.uid, got.gid, want.mode, want.uid, want.gid)
		}
	}
	// A real task directory is still shared.
	checkDir(t, filepath.Join(dataDir, "tasks", "79", "main"), uint32(os.Getgid()), leafDirMode)
}
