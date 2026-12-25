package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"time"

	pgdb "github.com/Autumn-27/artex/db"
)

var errTaskArchiveOutcomeUnknown = errors.New("archive metadata outcome is unknown; retained files and journal")

// archiveMutations are the database changes that cross a filesystem boundary.
type archiveMutations interface {
	ReadTaskArchiveOutcome(context.Context, int64) (*pgdb.TaskArchiveOutcome, error)
	CompleteTaskArchive(int64, *pgdb.TaskArchiveSnapshot, string, string, int64, int64) error
	RestoreTaskArchiveWithLLMRecords(int64, *pgdb.TaskArchiveSnapshot, int64, io.Reader) ([]string, error)
	DeleteTaskArchiveStub(int64) error
}

func (s *Server) archiveMutationStore() archiveMutations {
	if s.archiveMutations != nil {
		return s.archiveMutations
	}
	return s.m.pg
}

// reconcileArchiveMutation distinguishes a rollback from a committed mutation
// whose reply was lost. If neither is proved, defer all destructive cleanup.
func (s *Server) reconcileArchiveMutation(job *pgdb.TaskArchive, path, checksum string, cause error) error {
	ctx, cancel := context.WithTimeout(s.ctx, 3*time.Second)
	defer cancel()
	out, err := s.archiveMutationStore().ReadTaskArchiveOutcome(ctx, job.ID)
	if err != nil {
		return errors.Join(errTaskArchiveOutcomeUnknown, cause, err)
	}
	committed, unchanged := false, false
	if out == nil {
		committed = job.State == pgdb.Deleting
	} else if out.TaskID == job.TaskID {
		matchesPackage := out.Path == path && out.Checksum == checksum
		switch job.State {
		case pgdb.Archiving:
			committed = out.Archived && matchesPackage
			unchanged = out.Live && out.State == job.State && out.Path == ""
		case pgdb.Restoring:
			committed = out.Live && matchesPackage
			unchanged = out.Archived && out.State == job.State && matchesPackage
		case pgdb.Deleting:
			unchanged = out.Archived && out.State == job.State && matchesPackage
		}
	}
	if committed {
		log.Printf("[task-archive] verified committed metadata after job %d returned %v", job.ID, cause)
		return nil
	}
	if unchanged {
		return cause
	}
	return errors.Join(errTaskArchiveOutcomeUnknown, cause, fmt.Errorf("archive job %d no longer matches the expected metadata", job.ID))
}
