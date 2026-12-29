package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// TestTaskArchiveStageJournalRejectsHostilePaths verifies GHSA-fqvh:
// a tampered .staging/<id>/journal.json with an absolute/out-of-dataDir Source,
// a "../" traversal Relative, or mismatched ArchiveID/TaskID must be rejected
// before any os.MkdirAll or os.Rename touches paths outside staging, while a
// legitimate journal applies cleanly and the workspace API denies "archives".
func TestTaskArchiveStageJournalRejectsHostilePaths(t *testing.T) {
	t.Parallel()
	t.Run("workspace_api_denies_archives", func(t *testing.T) {
		dir := t.TempDir()
		staging := filepath.Join(dir, "archives", "tasks", ".staging", "1")
		if err := os.MkdirAll(staging, 0o755); err != nil {
			t.Fatal(err)
		}
		s := &Server{m: &Manager{dir: dir}}
		for _, rel := range []string{
			"archives",
			"archives/tasks/.staging/1/journal.json",
			"ARCHIVES/tasks/.staging/1/journal.json",
			"archives./tasks/.staging/1/journal.json",
		} {
			if _, ok := s.wsResolveConfined(rel); ok {
				t.Fatalf("wsResolveConfined(%q) succeeded, want refusal", rel)
			}
		}
	})

	t.Run("hostile_absolute_source_rejected", func(t *testing.T) {
		dataDir := t.TempDir()
		outsideDir := t.TempDir()
		victim := filepath.Join(outsideDir, "victim.txt")
		if err := os.WriteFile(victim, []byte("DO_NOT_MOVE"), 0o644); err != nil {
			t.Fatal(err)
		}
		stageRoot := filepath.Join(taskArchiveRoot(dataDir), ".staging", "42")
		if err := os.MkdirAll(filepath.Join(stageRoot, "payload", "files"), 0o700); err != nil {
			t.Fatal(err)
		}
		journal := archiveStageJournal{
			ArchiveID: 42,
			TaskID:    "7",
			Moves: []archiveFileMove{
				{Source: victim, Relative: filepath.Join("files", "tasks", "7")},
			},
		}
		raw, _ := json.Marshal(journal)
		if err := os.WriteFile(filepath.Join(stageRoot, "journal.json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}

		if _, err := stageTaskArchiveFiles(dataDir, 42, "7", 9); err == nil {
			t.Fatal("stageTaskArchiveFiles accepted hostile absolute Source outside dataDir")
		}
		if _, err := os.Stat(victim); err != nil {
			t.Fatalf("victim file outside dataDir was moved or removed: %v", err)
		}
	})

	t.Run("hostile_relative_traversal_rejected", func(t *testing.T) {
		dataDir := t.TempDir()
		outsideDir := t.TempDir()
		taskDir := filepath.Join(dataDir, "tasks", "7")
		if err := os.MkdirAll(taskDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(taskDir, "a.txt"), []byte("DATA"), 0o644); err != nil {
			t.Fatal(err)
		}
		stageRoot := filepath.Join(taskArchiveRoot(dataDir), ".staging", "43")
		if err := os.MkdirAll(filepath.Join(stageRoot, "payload", "files"), 0o700); err != nil {
			t.Fatal(err)
		}
		escapeRel, err := filepath.Rel(filepath.Join(stageRoot, "payload"), filepath.Join(outsideDir, "escaped"))
		if err != nil {
			t.Fatal(err)
		}
		journal := archiveStageJournal{
			ArchiveID: 43,
			TaskID:    "7",
			Moves: []archiveFileMove{
				{Source: taskDir, Relative: escapeRel},
			},
		}
		raw, _ := json.Marshal(journal)
		if err := os.WriteFile(filepath.Join(stageRoot, "journal.json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}

		if _, err := stageTaskArchiveFiles(dataDir, 43, "7", 9); err == nil {
			t.Fatal("stageTaskArchiveFiles accepted hostile ../ Relative traversal")
		}
		entries, err := os.ReadDir(outsideDir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("hostile Relative moved files outside staging: %v", entries)
		}
		if _, err := os.Stat(filepath.Join(taskDir, "a.txt")); err != nil {
			t.Fatalf("taskDir was moved despite hostile journal: %v", err)
		}
	})

	t.Run("hostile_id_mismatch_rejected", func(t *testing.T) {
		dataDir := t.TempDir()
		taskDir := filepath.Join(dataDir, "tasks", "8")
		if err := os.MkdirAll(taskDir, 0o755); err != nil {
			t.Fatal(err)
		}
		stageRoot := filepath.Join(taskArchiveRoot(dataDir), ".staging", "44")
		if err := os.MkdirAll(filepath.Join(stageRoot, "payload", "files"), 0o700); err != nil {
			t.Fatal(err)
		}
		// Journal claims ArchiveID 999 / TaskID 8 when staging is for ArchiveID 44 / TaskID 7.
		journal := archiveStageJournal{
			ArchiveID: 999,
			TaskID:    "8",
			Moves: []archiveFileMove{
				{Source: taskDir, Relative: filepath.Join("files", "tasks", "8")},
			},
		}
		raw, _ := json.Marshal(journal)
		if err := os.WriteFile(filepath.Join(stageRoot, "journal.json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}

		if _, err := stageTaskArchiveFiles(dataDir, 44, "7", 9); err == nil {
			t.Fatal("stageTaskArchiveFiles accepted mismatched ArchiveID/TaskID journal")
		}
		if _, err := os.Stat(taskDir); err != nil {
			t.Fatalf("unrelated task 8 directory was moved: %v", err)
		}
	})

	t.Run("hostile_rollback_does_not_create_dirs_outside_datadir", func(t *testing.T) {
		dataDir := t.TempDir()
		outsideDir := t.TempDir()
		stageRoot := filepath.Join(taskArchiveRoot(dataDir), ".staging", "45")
		stagedPayload := filepath.Join(stageRoot, "payload", "files", "tasks", "7")
		if err := os.MkdirAll(stagedPayload, 0o700); err != nil {
			t.Fatal(err)
		}
		outsideTarget := filepath.Join(outsideDir, "created-by-rollback", "pwn")
		stage := &taskArchiveFileStage{
			dataDir: dataDir,
			root:    stageRoot,
			payload: filepath.Join(stageRoot, "payload"),
			journal: archiveStageJournal{
				ArchiveID: 45,
				TaskID:    "7",
				Moves: []archiveFileMove{
					{Source: outsideTarget, Relative: filepath.Join("files", "tasks", "7")},
				},
			},
		}
		if err := stage.rollbackFiles(); err == nil {
			t.Fatal("rollbackFiles accepted hostile Source outside dataDir")
		}
		entries, err := os.ReadDir(outsideDir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("rollbackFiles created/moved entries outside dataDir: %v", entries)
		}
	})

	t.Run("normal_journal_applies_cleanly", func(t *testing.T) {
		dataDir := t.TempDir()
		taskDir := filepath.Join(dataDir, "tasks", "7")
		if err := os.MkdirAll(taskDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(taskDir, "ok.txt"), []byte("VALID"), 0o644); err != nil {
			t.Fatal(err)
		}
		stageRoot := filepath.Join(taskArchiveRoot(dataDir), ".staging", "46")
		if err := os.MkdirAll(filepath.Join(stageRoot, "payload", "files"), 0o700); err != nil {
			t.Fatal(err)
		}
		journal := archiveStageJournal{
			ArchiveID: 46,
			TaskID:    "7",
			Moves: []archiveFileMove{
				{Source: taskDir, Relative: filepath.Join("files", "tasks", "7")},
			},
		}
		raw, _ := json.Marshal(journal)
		if err := os.WriteFile(filepath.Join(stageRoot, "journal.json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}

		stage, err := stageTaskArchiveFiles(dataDir, 46, "7", 9)
		if err != nil {
			t.Fatalf("valid journal rejected: %v", err)
		}
		stagedFile := filepath.Join(stage.payload, "files", "tasks", "7", "ok.txt")
		got, err := os.ReadFile(stagedFile)
		if err != nil || string(got) != "VALID" {
			t.Fatalf("staged file mismatch: got=%q err=%v", got, err)
		}
		if err := stage.rollback(); err != nil {
			t.Fatalf("rollback valid journal failed: %v", err)
		}
		restored, err := os.ReadFile(filepath.Join(taskDir, "ok.txt"))
		if err != nil || string(restored) != "VALID" {
			t.Fatalf("restored file mismatch: got=%q err=%v", restored, err)
		}
	})
}
