package server

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestChaosTaskFileRecoveryAfterTransientDBOutage(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	files := []string{
		filepath.Join("tasks", "77", "notes.txt"),
		filepath.Join("spill", "tasks", "77", "output.txt"),
		filepath.Join("transcripts", "exp12-main.jsonl"),
	}
	for _, file := range files {
		createDeleteFixture(t, dir, file, false)
	}
	stage, err := stageTaskFiles(dir, "77", 12)
	if err != nil {
		t.Fatal(err)
	}
	if len(stage.moves) != len(files) {
		t.Fatalf("staged %d paths, want %d", len(stage.moves), len(files))
	}
	other := filepath.Join("tasks", "78", "notes.txt")
	createDeleteFixture(t, dir, other, false)
	if _, err := stageTaskFiles(dir, "78", 13); err != nil {
		t.Fatal(err)
	}

	// Lose only task 77's first DB lookup. A later successful lookup in the same
	// pass must not expose a partial set of this task's files.
	outage := errors.New("temporary database outage")
	lookups := make(map[int64]int)
	lookup := func(id int64) (bool, error) {
		lookups[id]++
		if id == 77 && lookups[id] == 1 {
			return false, outage
		}
		return true, nil
	}
	if err := recoverTaskFileStages(dir, lookup); !errors.Is(err, outage) {
		t.Fatalf("recovery error = %v, want %v", err, outage)
	}
	assertPathExists(t, filepath.Join(dir, other))
	for _, move := range stage.moves {
		assertPathMissing(t, move.source)
		assertPathExists(t, move.staged)
	}

	if err := recoverTaskFileStages(dir, lookup); err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if got, err := os.ReadFile(filepath.Join(dir, file)); err != nil || string(got) != "test" {
			t.Fatalf("restored %s = %q, err=%v", file, got, err)
		}
	}
	for _, path := range stage.stageDirs {
		assertPathMissing(t, path)
	}
	if lookups[77] != 2 || lookups[78] != 1 {
		t.Fatalf("DB lookups = %v, want one per staged task per pass", lookups)
	}
}
