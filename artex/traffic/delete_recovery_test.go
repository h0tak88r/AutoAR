package traffic

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRecoverRejectsInvalidDeleteJournalBeforeChanges(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	const host = "archive.example"
	insertArchiveRecoveryExchange(t, tr, "kept", host)
	parent := filepath.Join(dir, hostDeleteStageParent)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*hostDeleteStageJournal)
	}{
		{"missing task", func(j *hostDeleteStageJournal) { j.TaskID = 0 }},
		{"duplicate host", func(j *hostDeleteStageJournal) { j.Hosts = append(j.Hosts, host) }},
		{"undeclared tree", func(j *hostDeleteStageJournal) { j.Hosts = []string{"other.example"} }},
		{"nested source", func(j *hostDeleteStageJournal) { j.Moves[0].Source = filepath.Join(dir, "child", host) }},
		{"nested stage", func(j *hostDeleteStageJournal) { j.Moves[0].Staged = filepath.Join(j.Moves[0].Staged, "child") }},
		{"duplicate tree", func(j *hostDeleteStageJournal) {
			j.Moves = append(j.Moves, hostDeleteStageMove{Source: j.Moves[0].Source, Staged: filepath.Join(filepath.Dir(j.Moves[0].Staged), "1-"+host)})
		}},
		{"private tree in later move", func(j *hostDeleteStageJournal) {
			j.Moves = append(j.Moves, hostDeleteStageMove{Source: filepath.Join(dir, "_index"), Staged: filepath.Join(filepath.Dir(j.Moves[0].Staged), "1-_index")})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stage, err := os.MkdirTemp(parent, "hosts-")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(stage)
			staged := filepath.Join(stage, "0-"+host)
			if err := os.Mkdir(staged, 0o700); err != nil {
				t.Fatal(err)
			}
			journal := hostDeleteStageJournal{
				Version: 1, ArchiveID: 1, TaskID: 2, Hosts: []string{host},
				Moves: []hostDeleteStageMove{{Source: filepath.Join(dir, host), Staged: staged}},
			}
			tc.change(&journal)
			if err := writeHostDeleteStageJournal(filepath.Join(stage, hostDeleteStageJournalName), journal); err != nil {
				t.Fatal(err)
			}
			err = tr.RecoverHostDeleteStages(func(int64, int64) (bool, error) {
				t.Fatal("consulted archive before rejecting the journal")
				return false, nil
			})
			if err == nil {
				t.Fatal("accepted invalid journal")
			}
			if _, err := os.Stat(staged); err != nil {
				t.Fatalf("staged tree missing: %v", err)
			}
			var count int
			if err := tr.DB().QueryRow("SELECT count(*) FROM exchanges WHERE host=?", host).Scan(&count); err != nil || count != 1 {
				t.Fatalf("exchange count=%d, err=%v", count, err)
			}
		})
	}
}

func TestRecoverDeleteStageWithoutLegacyTrees(t *testing.T) {
	t.Parallel()
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	const host = "sqlite-only.example"
	insertArchiveRecoveryExchange(t, tr, "sqlite-only", host)
	stage, err := tr.StageDeleteHostsExactForArchive([]string{host}, 10, 23)
	if err != nil {
		t.Fatal(err)
	}
	simulateTrafficStageProcessExit(t, stage)
	if err := tr.RecoverHostDeleteStages(func(id, taskID int64) (bool, error) {
		return id == 10 && taskID == 23, nil
	}); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := tr.DB().QueryRow("SELECT count(*) FROM exchanges WHERE host=?", host).Scan(&count); err != nil || count != 0 {
		t.Fatalf("exchange count=%d, err=%v", count, err)
	}
}

func TestRecoverDeleteStageRejectsSymlinks(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"parent", "journal", "tree"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			tr, err := Open(dir, "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer tr.Close()
			const host = "archive.example"
			if err := os.Mkdir(filepath.Join(dir, host), 0o700); err != nil {
				t.Fatal(err)
			}
			stage, err := tr.StageDeleteHostsExactForArchive([]string{host}, 2, 4)
			if err != nil {
				t.Fatal(err)
			}
			simulateTrafficStageProcessExit(t, stage)
			path := map[string]string{
				"parent":  filepath.Dir(stage.stageDir),
				"journal": filepath.Join(stage.stageDir, hostDeleteStageJournalName),
				"tree":    stage.moves[0].staged,
			}[kind]
			if err := os.Rename(path, path+".saved"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Base(path)+".saved", path); err != nil {
				t.Skipf("symlink unavailable: %v", err)
			}
			if err := tr.RecoverHostDeleteStages(func(int64, int64) (bool, error) {
				t.Fatal("consulted archive for a linked stage")
				return false, nil
			}); err == nil {
				t.Fatal("accepted linked stage")
			}
			if _, err := os.Stat(path + ".saved"); err != nil {
				t.Fatalf("original missing: %v", err)
			}
		})
	}
}
