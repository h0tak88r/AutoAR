package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

type archiveSandboxClient struct {
	stubSandboxClient
	deleteFn func(context.Context, string) error
}

func (c *archiveSandboxClient) Delete(ctx context.Context, id string) (sandbox.DeleteResponse, error) {
	c.deletes = append(c.deletes, id)
	return sandbox.DeleteResponse{Deleted: true}, c.deleteFn(ctx, id)
}

func newArchiveSandboxFixture(t *testing.T) (*Server, *Task, int64, string) {
	t.Helper()
	skipWithoutDSN(t)
	t.Setenv("ARTEX_CONFIG", filepath.Join(t.TempDir(), "absent.json"))
	t.Setenv("ARTEX_JWT_KEY_DIR", t.TempDir())
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{ctx: ctx, m: m, engine: NewEngine(m), sandboxMode: sandbox.ModeRequired}
	task, err := m.CreateTask("sandbox archive", "preserve workspace", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() {
		cancel()
		s.engine.StopTask(task.ID)
		_, _ = m.pg.Exec("DELETE FROM task_archives WHERE task_id=$1", id)
		_ = m.pg.DeleteTask(id)
	})
	if err := m.pg.SetPaused(id, true); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(m.dir, "tasks", task.ID, "i1", "result.txt")
	if err := os.MkdirAll(filepath.Dir(file), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("archive fixture"), 0644); err != nil {
		t.Fatal(err)
	}
	return s, task, id, file
}

func TestTaskArchiveSandboxLifecycle(t *testing.T) {
	for _, storage := range []string{"local", "s3"} {
		t.Run(storage, func(t *testing.T) {
			s, task, id, file := newArchiveSandboxFixture(t)
			if storage == "s3" {
				s.archiveStore, _ = newRecoveryObjectStore(t)
			}
			restoring := false
			client := &archiveSandboxClient{deleteFn: func(ctx context.Context, gotID string) error {
				if gotID != task.ID {
					t.Fatalf("Delete task = %s, want %s", gotID, task.ID)
				}
				if _, ok := ctx.Deadline(); !ok {
					t.Error("sandbox deletion must be bounded")
				}
				_, err := os.Stat(file)
				if !restoring && err != nil {
					t.Fatalf("workspace moved before sandbox deletion: %v", err)
				}
				if restoring && !os.IsNotExist(err) {
					t.Fatalf("workspace installed before stale sandbox deletion: %v", err)
				}
				return nil
			}}
			s.sandboxClient = client
			s.engine.SetSandbox(client, sandbox.ModeRequired, s.m.dir)
			job, err := s.m.pg.QueueTaskArchive(id)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.runOneTaskArchiveJob(); err != nil {
				t.Fatal(err)
			}
			if len(client.deletes) != 1 {
				t.Errorf("archive deleted sandbox %d times, want 1", len(client.deletes))
			}
			restoring = true
			if _, err := s.m.pg.QueueTaskArchiveRestore(job.ID); err != nil {
				t.Fatal(err)
			}
			if err := s.runOneTaskArchiveJob(); err != nil {
				t.Fatal(err)
			}
			if len(client.deletes) != 2 {
				t.Errorf("archive/restore deleted sandbox %d times, want 2", len(client.deletes))
			}
			if got, err := os.ReadFile(file); err != nil || string(got) != "archive fixture" {
				t.Fatalf("restored workspace: %q, %v", got, err)
			}
			if restored, err := s.m.pg.GetTask(id); err != nil || restored == nil || !restored.Paused {
				t.Fatalf("restored paused task: %+v, %v", restored, err)
			}
		})
	}
}

func TestTaskArchiveSandboxCleanupFailure(t *testing.T) {
	for _, phase := range []string{"archive", "restore"} {
		t.Run(phase, func(t *testing.T) {
			s, task, id, file := newArchiveSandboxFixture(t)
			client := &archiveSandboxClient{deleteFn: func(context.Context, string) error { return nil }}
			s.sandboxClient = client
			job, err := s.m.pg.QueueTaskArchive(id)
			if err != nil {
				t.Fatal(err)
			}
			queue := func() error { _, err := s.m.pg.QueueTaskArchive(id); return err }
			if phase == "restore" {
				if err := s.runOneTaskArchiveJob(); err != nil {
					t.Fatal(err)
				}
				queue = func() error { _, err := s.m.pg.QueueTaskArchiveRestore(job.ID); return err }
				if err := queue(); err != nil {
					t.Fatal(err)
				}
			}
			cleanupErr := errors.New("sandbox deletion failed")
			client.deleteFn = func(context.Context, string) error { return cleanupErr }
			if err := s.runOneTaskArchiveJob(); !errors.Is(err, cleanupErr) {
				t.Fatalf("cleanup failure was ignored: %v", err)
			}
			if s.engine.IsDeleting(task.ID) {
				t.Fatal("cleanup failure left the execution barrier locked")
			}
			if phase == "archive" {
				if got, err := os.ReadFile(file); err != nil || string(got) != "archive fixture" {
					t.Fatalf("cleanup failure changed workspace: %q, %v", got, err)
				}
				if task, err := s.m.pg.GetTask(id); err != nil || task == nil || !task.Paused {
					t.Fatalf("cleanup failure lost paused task: %+v, %v", task, err)
				}
			} else {
				if _, err := os.Stat(file); !os.IsNotExist(err) {
					t.Fatalf("cleanup failure installed workspace: %v", err)
				}
				if restored, err := s.m.pg.IsTaskArchiveRestored(job.ID); err != nil || restored {
					t.Fatalf("cleanup failure restored database: %v, %v", restored, err)
				}
				if _, err := os.Stat(taskArchivePath(s.m.dir, job.ID, task.ID)); err != nil {
					t.Fatalf("cleanup failure consumed the archive package: %v", err)
				}
			}
			// Already-removed resources are success on retry (including wrapped 404s).
			client.deleteFn = func(context.Context, string) error { return fmt.Errorf("gone: %w", sandbox.ErrNotFound) }
			if err := queue(); err != nil {
				t.Fatal(err)
			}
			if err := s.runOneTaskArchiveJob(); err != nil {
				t.Fatalf("retry: %v", err)
			}
			job, err = s.m.pg.GetTaskArchive(job.ID)
			if phase == "archive" && (err != nil || job.State != pgdb.ArchiveReady) {
				t.Fatalf("retry archive: %+v, %v", job, err)
			}
		})
	}
}

func TestTaskArchiveSandboxModes(t *testing.T) {
	t.Parallel()
	s := &Server{ctx: context.Background(), sandboxMode: sandbox.ModeRequired}
	if err := s.releaseTaskSandbox(s.ctx, "1"); !errors.Is(err, sandbox.ErrRunnerUnavailable) {
		t.Fatalf("required mode without runner: %v", err)
	}
	client := &archiveSandboxClient{deleteFn: func(context.Context, string) error {
		t.Fatal("off mode called the runner")
		return nil
	}}
	s.sandboxClient, s.sandboxMode = client, sandbox.ModeOff
	if err := s.releaseTaskSandbox(s.ctx, "1"); err != nil {
		t.Fatal(err)
	}
}
