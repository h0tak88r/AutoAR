package dbbackup

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/r2storage"
	"github.com/h0tak88r/AutoAR/internal/version"
)

// r2Store adapts an r2storage.Bucket to Store.
type r2Store struct{ b *r2storage.Bucket }

func (s r2Store) Put(ctx context.Context, key string, body io.Reader, size int64, ct string) error {
	return s.b.Put(ctx, key, body, size, ct)
}
func (s r2Store) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	return s.b.Get(ctx, key)
}
func (s r2Store) Delete(ctx context.Context, keys []string) error { return s.b.Delete(ctx, keys) }
func (s r2Store) List(ctx context.Context, prefix string) ([]Object, error) {
	objs, err := s.b.List(ctx, prefix)
	if err != nil {
		return nil, err
	}
	out := make([]Object, 0, len(objs))
	for _, o := range objs {
		out = append(out, Object{Key: o.Key, Size: o.Size, LastModified: o.LastModified})
	}
	return out, nil
}

// pgTools shells out to pg_dump / pg_restore against the configured database.
type pgTools struct{}

func (pgTools) Dump(ctx context.Context, outPath string) error {
	ci, err := db.PostgresConnInfo()
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, "pg_dump", db.PGDumpArgs(ci, outPath)...)
	cmd.Env = db.PGEnv(ci)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("pg_dump: %w: %s", err, db.TailString(string(out), 800))
	}
	return nil
}

func (pgTools) Restore(ctx context.Context, dumpPath string) error {
	ci, err := db.PostgresConnInfo()
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, "pg_restore", db.PGRestoreArgs(ci, dumpPath)...)
	cmd.Env = db.PGEnv(ci)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("pg_restore: %w: %s", err, db.TailString(string(out), 1200))
	}
	return nil
}

// NewService builds the production service: the private bucket, the real
// pg_dump/pg_restore and the live row counts. It fails closed — with no
// private bucket configured, or one that is the public artifact bucket, there
// is no service and therefore no way to upload a dump to the wrong place.
func NewService(bucket string) (*Service, error) {
	if t := strings.ToLower(strings.TrimSpace(os.Getenv("DB_TYPE"))); t == "sqlite" || t == "sqlite3" {
		return nil, fmt.Errorf("database backups to R2 support PostgreSQL only (DB_TYPE=%s)", t)
	}
	if err := ValidateBucket(bucket); err != nil {
		return nil, err
	}
	b, err := r2storage.OpenBucket(bucket)
	if err != nil {
		return nil, err
	}
	ci, err := db.PostgresConnInfo()
	if err != nil {
		return nil, err
	}
	return &Service{
		Store:    r2Store{b: b},
		Tools:    pgTools{},
		Database: ci.Database,
		Version:  version.Version,
		Counts: func() (Counts, error) {
			c, err := db.InstanceCounts()
			return Counts{Scans: c.Scans, Findings: c.Findings, Programs: c.Programs}, err
		},
	}, nil
}

// Logf is the logging hook (the api package passes its logger).
type Logf func(format string, args ...any)

const (
	firstTickDelay = 10 * time.Minute // let boot settle before the first dump
	tickEvery      = 30 * time.Minute // cheap: one LIST call unless a backup is due
)

// StartScheduler runs backups in the background until ctx is cancelled. The
// schedule is derived from the newest backup's timestamp, so it survives
// restarts: a process that restarts every hour still backs up once a day.
func StartScheduler(ctx context.Context, logf Logf) {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				logf("[backup] scheduler panic: %v", r)
			}
		}()
		select {
		case <-time.After(firstTickDelay):
		case <-ctx.Done():
			return
		}
		for {
			RunTick(ctx, logf)
			select {
			case <-time.After(tickEvery):
			case <-ctx.Done():
				return
			}
		}
	}()
}

// RunTick performs one scheduler step with the live configuration.
func RunTick(ctx context.Context, logf Logf) {
	cfg := LoadConfig()
	if !cfg.Enabled {
		return
	}
	svc, err := NewService(cfg.Bucket)
	if err != nil {
		logf("[backup] not running: %v", err)
		return
	}
	counts, err := db.InstanceCounts()
	if err != nil {
		logf("[backup] cannot read instance state, skipping this tick: %v", err)
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	d, err := svc.Tick(cctx, cfg, counts.IsFresh())
	switch {
	case err != nil:
		logf("[backup] %s: %v", d, err)
	case d == DecisionBackedUp:
		logf("[backup] database backed up to bucket %q", cfg.Bucket)
	}
}

// AutoRestore restores the newest backup when — and only when — the operator
// opted in (AUTOAR_AUTO_RESTORE), the instance is fresh, and a backup exists.
// It reports whether a restore happened; the caller must then restart the
// process so it reloads settings, keys and schema from the restored database.
func AutoRestore(ctx context.Context, logf Logf) (bool, error) {
	cfg := LoadConfig()
	if !cfg.AutoRestore || cfg.Bucket == "" {
		return false, nil
	}
	svc, err := NewService(cfg.Bucket)
	if err != nil {
		return false, err
	}
	counts, err := db.InstanceCounts()
	if err != nil {
		return false, err
	}
	if !counts.IsFresh() {
		return false, nil
	}
	latest, err := svc.Latest(ctx)
	if err != nil {
		return false, err
	}
	if latest == nil {
		logf("[backup] AUTOAR_AUTO_RESTORE is on but bucket %q holds no backup; starting fresh", cfg.Bucket)
		return false, nil
	}
	logf("[backup] fresh instance and AUTOAR_AUTO_RESTORE is on: restoring %s (%d scans, %d findings)",
		latest.Key, latest.Counts.Scans, latest.Counts.Findings)
	rctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	if err := svc.Restore(rctx, latest.Key); err != nil {
		return false, err
	}
	return true, nil
}
