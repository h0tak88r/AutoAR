package server

import (
	"os"
	"testing"
)

// A restore can consume an archive package and delete its row before startup
// runs, and the task can then be archived again under a new id. The old staging
// journal is stale then: rolling its copies back would refill the workspace the
// newer archive has to restore into.
func TestStartupRecoveryDiscardsAStaleStageOwnedByANewerArchive(t *testing.T) {
	s, task, id, source := newArchiveSandboxFixture(t)
	s.sandboxMode = ""
	first, err := s.m.pg.QueueTaskArchive(id)
	if err != nil {
		t.Fatal(err)
	}
	// Crash after the files were staged: the journal and payload are on disk and
	// the workspace is empty.
	if _, err := stageTaskArchiveFiles(s.m.dir, first.ID, task.ID, task.ExpID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(source); !os.IsNotExist(err) {
		t.Fatalf("the fixture workspace was not staged: %v", err)
	}
	// A restore consumed the package and its row, then the task was archived
	// again under a new id.
	if _, err := s.m.pg.Exec(`DELETE FROM task_archives WHERE id=$1`, first.ID); err != nil {
		t.Fatal(err)
	}
	second, err := s.m.pg.QueueTaskArchive(id)
	if err != nil {
		t.Fatal(err)
	}
	if second.ID == first.ID {
		t.Fatal("the second archive reused the first archive id")
	}
	if err := recoverTaskArchiveStages(s.m.dir, s.m.pg); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(source); !os.IsNotExist(err) {
		t.Fatalf("the stale stage refilled the workspace owned by archive %d: %v", second.ID, err)
	}
}
