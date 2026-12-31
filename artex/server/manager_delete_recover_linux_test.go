//go:build linux

package server

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// leaveTaskFileStage stages task 78 without committing or rolling back, as a crash
// between the two would, and returns the staging directories.
func leaveTaskFileStage(t *testing.T, dataDir string) []string {
	t.Helper()
	for rel, body := range stageFixtureFiles {
		writeStageFixture(t, filepath.Join(dataDir, rel), body)
	}
	stage, err := stageTaskFiles(dataDir, "78", 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(stage.stageDirs) != 3 {
		t.Fatalf("staging directories = %v, want one per parent", stage.stageDirs)
	}
	return stage.stageDirs
}

func taskAliveFunc(alive map[int64]bool) func(int64) (bool, error) {
	return func(id int64) (bool, error) { return alive[id], nil }
}

func TestRecoverTaskFileStagesRemovesStagingOfDeletedTask(t *testing.T) {
	t.Parallel()
	dataDir := t.TempDir()
	stages := leaveTaskFileStage(t, dataDir)
	if err := recoverTaskFileStages(dataDir, taskAliveFunc(nil)); err != nil {
		t.Fatal(err)
	}
	for _, dir := range stages {
		assertPathMissing(t, dir)
	}
	for rel := range stageFixtureFiles {
		assertPathMissing(t, filepath.Join(dataDir, rel))
	}
}

func TestRecoverTaskFileStagesRestoresLiveTask(t *testing.T) {
	t.Parallel()
	dataDir := t.TempDir()
	stages := leaveTaskFileStage(t, dataDir)
	if err := recoverTaskFileStages(dataDir, taskAliveFunc(map[int64]bool{78: true})); err != nil {
		t.Fatal(err)
	}
	for _, dir := range stages {
		assertPathMissing(t, dir)
	}
	for rel, body := range stageFixtureFiles {
		if got, err := os.ReadFile(filepath.Join(dataDir, rel)); err != nil || string(got) != body {
			t.Fatalf("%s after recovery = %q, %v; want %q", rel, got, err, body)
		}
	}
}

// A live task whose workspace exists again keeps the staged copy: nothing is
// overwritten, the other entries come back, and the staging directory stays
// owner-only and unshared at the next start.
func TestRecoverTaskFileStagesKeepsConflictUnsharedAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	dataDir := t.TempDir()
	stages := leaveTaskFileStage(t, dataDir)
	writeStageFixture(t, filepath.Join(dataDir, "tasks", "78", "main", "new.txt"), "new workspace")

	err := recoverTaskFileStages(dataDir, taskAliveFunc(map[int64]bool{78: true}))
	if err == nil || !strings.Contains(err.Error(), "restore destination already exists") {
		t.Fatalf("recovery err = %v, want the conflict reported", err)
	}
	if got, err := os.ReadFile(filepath.Join(dataDir, "tasks", "78", "main", "new.txt")); err != nil || string(got) != "new workspace" {
		t.Fatalf("existing workspace changed: %q, %v", got, err)
	}
	assertPathMissing(t, filepath.Join(dataDir, "tasks", "78", "main", "notes.txt"))
	var kept string
	for _, dir := range stages {
		if filepath.Dir(dir) == filepath.Join(dataDir, "tasks") {
			kept = dir
			continue
		}
		assertPathMissing(t, dir)
	}
	if got, err := os.ReadFile(filepath.Join(kept, "78", "main", "notes.txt")); err != nil || string(got) != "workspace" {
		t.Fatalf("staged workspace = %q, %v; want it kept", got, err)
	}
	for _, rel := range []string{filepath.Join("spill", "tasks", "78", "output-1-1.txt"), filepath.Join("transcripts", "exp5-main.jsonl")} {
		assertPathExists(t, filepath.Join(dataDir, rel))
	}

	if err := shareRunDirs(dataDir, DefaultExecUID, os.Getgid()); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{kept, filepath.Join(kept, "78"), filepath.Join(kept, "78", "main")} {
		fi, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode()&(os.ModeSetgid|0o020) != 0 || (path == kept && fi.Mode().Perm() != 0o700) {
			t.Errorf("%s shared after recovery and shareRunDirs: %v", path, fi.Mode())
		}
	}
}

// Only .delete-staging-<canonical task ID>-<digits> directories are recovered.
// Other names, symlinks and files are left alone, whatever the database says.
func TestRecoverTaskFileStagesIgnoresOtherNames(t *testing.T) {
	t.Parallel()
	dataDir := t.TempDir()
	tasks := filepath.Join(dataDir, "tasks")
	outside := t.TempDir()
	writeStageFixture(t, filepath.Join(outside, "78", "keep"), "outside")
	names := []string{
		".delete-staging-078-123",
		".delete-staging-+78-123",
		".delete-staging-0-123",
		".delete-staging--1-123",
		".delete-staging-78-",
		".delete-staging-78-12a",
		".delete-staging-78",
		".delete-staging-abc-123",
		"delete-staging-78-123",
		".delete-stagingx78-123",
	}
	for _, name := range names {
		writeStageFixture(t, filepath.Join(tasks, name, "78", "keep"), "x")
	}
	if err := os.Symlink(outside, filepath.Join(tasks, ".delete-staging-78-555")); err != nil {
		t.Fatal(err)
	}
	writeStageFixture(t, filepath.Join(tasks, ".delete-staging-78-556"), "a file")

	called := false
	err := recoverTaskFileStages(dataDir, func(int64) (bool, error) {
		called = true
		return false, nil
	})
	if err != nil || called {
		t.Fatalf("recovery err=%v, task lookup called=%v; want neither", err, called)
	}
	for _, name := range names {
		assertPathExists(t, filepath.Join(tasks, name, "78", "keep"))
	}
	assertPathExists(t, filepath.Join(tasks, ".delete-staging-78-555"))
	assertPathExists(t, filepath.Join(tasks, ".delete-staging-78-556"))
	assertPathExists(t, filepath.Join(outside, "78", "keep"))
	assertPathMissing(t, filepath.Join(tasks, "78"))
}

// An unexpected entry inside a staging directory is never moved into the parent,
// and a failed task lookup leaves the staging untouched.
func TestRecoverTaskFileStagesKeepsUnexpectedEntriesAndLookupErrors(t *testing.T) {
	t.Parallel()
	dataDir := t.TempDir()
	tasks := filepath.Join(dataDir, "tasks")
	writeStageFixture(t, filepath.Join(tasks, ".delete-staging-78-1", "79", "keep"), "other task")
	writeStageFixture(t, filepath.Join(dataDir, "transcripts", ".delete-staging-78-2", "notes.jsonl"), "not a transcript")
	writeStageFixture(t, filepath.Join(tasks, ".delete-staging-80-3", "80", "keep"), "lookup failed")

	lookupErr := errors.New("database unavailable")
	err := recoverTaskFileStages(dataDir, func(id int64) (bool, error) {
		if id == 80 {
			return false, lookupErr
		}
		return true, nil
	})
	if err == nil || !errors.Is(err, lookupErr) || !strings.Contains(err.Error(), "unexpected entry") {
		t.Fatalf("recovery err = %v, want the unexpected entries and the lookup error", err)
	}
	assertPathExists(t, filepath.Join(tasks, ".delete-staging-78-1", "79", "keep"))
	assertPathMissing(t, filepath.Join(tasks, "79"))
	assertPathExists(t, filepath.Join(dataDir, "transcripts", ".delete-staging-78-2", "notes.jsonl"))
	assertPathMissing(t, filepath.Join(dataDir, "transcripts", "notes.jsonl"))
	assertPathExists(t, filepath.Join(tasks, ".delete-staging-80-3", "80", "keep"))
	assertPathMissing(t, filepath.Join(tasks, "80"))
}
