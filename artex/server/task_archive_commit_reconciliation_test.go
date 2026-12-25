package server

import (
	"context"
	"errors"
	"io"
	"os"
	"testing"

	pgdb "github.com/Autumn-27/artex/db"
)

var errArchiveReplyLost = errors.New("lost archive commit reply")
var errArchiveProbeLost = errors.New("archive outcome probe failed")

// archiveMutationFault injects one failure at the database boundary of an
// archive job: a rolled-back mutation, a committed mutation whose reply was
// lost, or an unreadable outcome probe.
type archiveMutationFault struct {
	*pgdb.DB
	op       string
	commit   bool
	probeErr error
}

func (f archiveMutationFault) ReadTaskArchiveOutcome(ctx context.Context, id int64) (*pgdb.TaskArchiveOutcome, error) {
	if f.probeErr != nil {
		return nil, f.probeErr
	}
	return f.DB.ReadTaskArchiveOutcome(ctx, id)
}

func (f archiveMutationFault) CompleteTaskArchive(jobID int64, snapshot *pgdb.TaskArchiveSnapshot, path, checksum string, original, compressed int64) error {
	if f.op == "archive" {
		if !f.commit {
			return errArchiveReplyLost
		}
		if err := f.DB.CompleteTaskArchive(jobID, snapshot, path, checksum, original, compressed); err != nil {
			return err
		}
		return errArchiveReplyLost
	}
	return f.DB.CompleteTaskArchive(jobID, snapshot, path, checksum, original, compressed)
}

func (f archiveMutationFault) RestoreTaskArchiveWithLLMRecords(jobID int64, snapshot *pgdb.TaskArchiveSnapshot, remaining int64, r io.Reader) ([]string, error) {
	if f.op == "restore" {
		if !f.commit {
			return nil, errArchiveReplyLost
		}
		warnings, err := f.DB.RestoreTaskArchiveWithLLMRecords(jobID, snapshot, remaining, r)
		if err != nil {
			return warnings, err
		}
		return warnings, errArchiveReplyLost
	}
	return f.DB.RestoreTaskArchiveWithLLMRecords(jobID, snapshot, remaining, r)
}

func (f archiveMutationFault) DeleteTaskArchiveStub(jobID int64) error {
	if f.op == "delete" {
		if !f.commit {
			return errArchiveReplyLost
		}
		if err := f.DB.DeleteTaskArchiveStub(jobID); err != nil {
			return err
		}
		return errArchiveReplyLost
	}
	return f.DB.DeleteTaskArchiveStub(jobID)
}

func TestTaskArchiveLostCommitReplyKeepsAuthoritativeData(t *testing.T) {
	for _, operation := range []string{"archive", "restore", "delete"} {
		t.Run(operation, func(t *testing.T) {
			s, task, id, source := newArchiveSandboxFixture(t)
			s.sandboxMode = ""
			job, err := s.m.pg.QueueTaskArchive(id)
			if err != nil {
				t.Fatal(err)
			}
			path := taskArchivePath(s.m.dir, job.ID, task.ID)
			if operation == "archive" {
				s.archiveMutations = archiveMutationFault{DB: s.m.pg, op: operation, commit: true}
			}
			archiveErr := s.runOneTaskArchiveJob()
			if operation == "archive" {
				if _, err := os.Stat(path); err != nil {
					t.Errorf("committed archive package was not retained: %v", err)
				}
				if _, err := os.Stat(source); !os.IsNotExist(err) {
					t.Errorf("hot workspace reappeared after cold commit: %v", err)
				}
				if archiveErr != nil {
					t.Errorf("archive job did not finish after committed outcome: %v", archiveErr)
				}
				return
			}
			if archiveErr != nil {
				t.Fatal(archiveErr)
			}
			if operation == "restore" {
				_, err = s.m.pg.QueueTaskArchiveRestore(job.ID)
			} else {
				_, err = s.m.pg.QueueTaskArchiveDelete(job.ID)
			}
			if err != nil {
				t.Fatal(err)
			}
			s.archiveMutations = archiveMutationFault{DB: s.m.pg, op: operation, commit: true}
			operationErr := s.runOneTaskArchiveJob()
			if operation == "restore" {
				got, err := os.ReadFile(source)
				if err != nil || string(got) != "archive fixture" {
					t.Errorf("committed restore lost its workspace: %q, %v", got, err)
				}
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Errorf("package left after committed %s: %v", operation, err)
			}
			if operationErr != nil {
				t.Errorf("%s job did not finish after committed outcome: %v", operation, operationErr)
			}
		})
	}
}

// A rolled-back mutation must still release the staged files so the failed job
// can be retried without a second copy of the task data.
func TestTaskArchiveRolledBackMutationRestoresFiles(t *testing.T) {
	s, task, id, source := newArchiveSandboxFixture(t)
	s.sandboxMode = ""
	job, err := s.m.pg.QueueTaskArchive(id)
	if err != nil {
		t.Fatal(err)
	}
	s.archiveMutations = archiveMutationFault{DB: s.m.pg, op: "archive"}
	if err := s.runOneTaskArchiveJob(); err == nil {
		t.Fatal("a rolled-back archive mutation was reported as success")
	}
	if got, err := os.ReadFile(source); err != nil || string(got) != "archive fixture" {
		t.Fatalf("rolled-back archive did not restore the workspace: %q, %v", got, err)
	}
	if _, err := os.Stat(taskArchivePath(s.m.dir, job.ID, task.ID)); !os.IsNotExist(err) {
		t.Errorf("rolled-back archive kept a package: %v", err)
	}
	failed, err := s.m.pg.GetTaskArchive(job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if failed.State != pgdb.ArchiveFailed {
		t.Errorf("rolled-back job state = %q, want %q", failed.State, pgdb.ArchiveFailed)
	}
}

// An unreadable outcome leaves the job active for startup recovery instead of
// failing it, so neither copy of the data is discarded while it is unknown.
func TestTaskArchiveUnknownOutcomeDefersToStartupRecovery(t *testing.T) {
	s, task, id, source := newArchiveSandboxFixture(t)
	s.sandboxMode = ""
	job, err := s.m.pg.QueueTaskArchive(id)
	if err != nil {
		t.Fatal(err)
	}
	path := taskArchivePath(s.m.dir, job.ID, task.ID)
	s.archiveMutations = archiveMutationFault{DB: s.m.pg, op: "archive", commit: true, probeErr: errArchiveProbeLost}
	if err := s.runOneTaskArchiveJob(); err == nil {
		t.Fatal("an unresolved archive outcome was reported as success")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("unresolved archive discarded its package: %v", err)
	}
	if _, err := os.Stat(source); !os.IsNotExist(err) {
		t.Fatalf("unresolved archive kept the staged workspace: %v", err)
	}
	unresolved, err := s.m.pg.GetTaskArchive(job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if unresolved.State != pgdb.ArchiveReady {
		t.Errorf("unresolved job state = %q, want the committed %q", unresolved.State, pgdb.ArchiveReady)
	}
	// Startup recovery must accept the committed metadata and keep the package,
	// after which the task restores normally.
	s.archiveMutations = nil
	if err := recoverTaskArchiveStages(s.m.dir, s.m.pg); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("startup recovery removed the committed package: %v", err)
	}
	if _, err := s.m.pg.QueueTaskArchiveRestore(job.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.runOneTaskArchiveJob(); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(source); err != nil || string(got) != "archive fixture" {
		t.Fatalf("task did not restore after an unresolved archive: %q, %v", got, err)
	}
}
