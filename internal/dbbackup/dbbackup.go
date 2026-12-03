// Package dbbackup keeps durable, off-box copies of the AutoAR database in a
// PRIVATE R2 bucket and lets a fresh instance find and (optionally) restore
// the latest one.
//
// Why this exists: all state lives in one Postgres volume on one server. When
// that server became unreachable, the only copy was on it. A scheduled backup
// to object storage turns "the VPS is gone" from data loss into a restore.
//
// Two rules the design is built around:
//
//  1. Backups hold every secret the app stores (platform tokens, the JWT
//     secret, account credentials). They must never go to the public artifact
//     bucket (R2_BUCKET_NAME); the backup bucket is configured separately and
//     refused if it is the same bucket.
//  2. Restoring replaces the database, so it is never automatic unless the
//     operator opts in (AUTOAR_AUTO_RESTORE), and by default it is only
//     offered while the instance holds no scans and no findings.
package dbbackup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// keyPrefix roots every backup object so the bucket can be shared with other uses.
	keyPrefix   = "autoar-db/"
	dumpExt     = ".dump"
	manifestExt = ".json"
	tsLayout    = "20060102T150405Z"

	defaultIntervalHours = 24
	defaultKeep          = 14
	maxManifestBytes     = 64 * 1024
)

// Counts is the row fingerprint stored beside each backup so an operator can
// tell a real backup from an empty one before restoring it.
type Counts struct {
	Scans    int64 `json:"scans"`
	Findings int64 `json:"findings"`
	Programs int64 `json:"programs"`
}

// Manifest describes one backup. It is stored next to the dump as JSON.
type Manifest struct {
	Key       string    `json:"key"` // object key of the .dump
	CreatedAt time.Time `json:"created_at"`
	SizeBytes int64     `json:"size_bytes"`
	Database  string    `json:"database"`
	Version   string    `json:"autoar_version"`
	Counts    Counts    `json:"counts"`
}

// Object is one entry of a bucket listing.
type Object struct {
	Key          string
	Size         int64
	LastModified time.Time
}

// Store is the slice of an object store the service needs.
type Store interface {
	Put(ctx context.Context, key string, body io.Reader, size int64, contentType string) error
	Get(ctx context.Context, key string) (io.ReadCloser, error)
	List(ctx context.Context, prefix string) ([]Object, error)
	Delete(ctx context.Context, keys []string) error
}

// Tools runs the external dump/restore programs.
type Tools interface {
	Dump(ctx context.Context, outPath string) error
	Restore(ctx context.Context, dumpPath string) error
}

// Config is the operator-facing configuration, read from the environment so
// the dashboard Settings page (which hydrates env) and a plain .env both work.
type Config struct {
	Bucket      string        // R2_BACKUP_BUCKET_NAME — must NOT be the public bucket
	Enabled     bool          // AUTOAR_BACKUP_ENABLED (default: on when a bucket is set)
	Interval    time.Duration // AUTOAR_BACKUP_INTERVAL_HOURS (default 24)
	Keep        int           // AUTOAR_BACKUP_KEEP (default 14)
	AutoRestore bool          // AUTOAR_AUTO_RESTORE (default off)
}

// LoadConfig reads the configuration from the environment.
func LoadConfig() Config {
	c := Config{
		Bucket:      strings.TrimSpace(os.Getenv("R2_BACKUP_BUCKET_NAME")),
		Interval:    time.Duration(clampInt(envInt("AUTOAR_BACKUP_INTERVAL_HOURS", defaultIntervalHours), 1, 24*30)) * time.Hour,
		Keep:        clampInt(envInt("AUTOAR_BACKUP_KEEP", defaultKeep), 1, 365),
		AutoRestore: envBool("AUTOAR_AUTO_RESTORE", false),
	}
	c.Enabled = c.Bucket != "" && envBool("AUTOAR_BACKUP_ENABLED", true)
	return c
}

// ValidateBucket refuses a bucket that would expose backups: empty, or the
// same bucket the app serves public artifact links from.
func ValidateBucket(bucket string) error {
	bucket = strings.TrimSpace(bucket)
	if bucket == "" {
		return errors.New("no backup bucket configured: set R2_BACKUP_BUCKET_NAME to a PRIVATE R2 bucket")
	}
	if pub := strings.TrimSpace(os.Getenv("R2_BUCKET_NAME")); pub != "" && strings.EqualFold(pub, bucket) {
		return fmt.Errorf("backup bucket %q is the public artifact bucket (R2_BUCKET_NAME); database backups contain every secret and must go to a separate private bucket", bucket)
	}
	return nil
}

// Service performs backups, listing, retention and restore against a Store.
type Service struct {
	Store    Store
	Tools    Tools
	Counts   func() (Counts, error) // row fingerprint; best effort
	Database string                 // logical database name, used in object keys
	Version  string                 // AutoAR version recorded in manifests
	TmpDir   string                 // scratch dir for dumps ("" = system temp)
	Now      func() time.Time       // injectable clock
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) dbPrefix() string {
	return keyPrefix + sanitize(s.Database) + "/"
}

// BackupNow dumps the database and uploads the dump plus its manifest.
// The manifest is written LAST, so a manifest always implies a complete dump.
func (s *Service) BackupNow(ctx context.Context) (Manifest, error) {
	if s.Store == nil || s.Tools == nil {
		return Manifest{}, errors.New("backup service not configured")
	}
	tmp, err := os.MkdirTemp(s.TmpDir, "autoar-backup-")
	if err != nil {
		return Manifest{}, fmt.Errorf("create temp dir: %w", err)
	}
	defer os.RemoveAll(tmp)

	var counts Counts
	if s.Counts != nil {
		if c, err := s.Counts(); err == nil {
			counts = c
		}
	}

	ts := s.now().Format(tsLayout)
	dumpPath := filepath.Join(tmp, ts+dumpExt)
	if err := s.Tools.Dump(ctx, dumpPath); err != nil {
		return Manifest{}, fmt.Errorf("dump: %w", err)
	}
	fi, err := os.Stat(dumpPath)
	if err != nil || fi.Size() == 0 {
		return Manifest{}, errors.New("dump produced no data")
	}

	key := s.dbPrefix() + ts + dumpExt
	f, err := os.Open(dumpPath)
	if err != nil {
		return Manifest{}, err
	}
	err = s.Store.Put(ctx, key, f, fi.Size(), "application/octet-stream")
	f.Close()
	if err != nil {
		return Manifest{}, fmt.Errorf("upload dump: %w", err)
	}

	m := Manifest{
		Key:       key,
		CreatedAt: s.now(),
		SizeBytes: fi.Size(),
		Database:  s.Database,
		Version:   s.Version,
		Counts:    counts,
	}
	body, _ := json.Marshal(m)
	mkey := strings.TrimSuffix(key, dumpExt) + manifestExt
	if err := s.Store.Put(ctx, mkey, strings.NewReader(string(body)), int64(len(body)), "application/json"); err != nil {
		// The dump is uploaded but undiscoverable without its manifest; remove it so
		// a half-written backup is never mistaken for a good one.
		_ = s.Store.Delete(ctx, []string{key})
		return Manifest{}, fmt.Errorf("upload manifest: %w", err)
	}
	return m, nil
}

// List returns backup manifests, newest first. With allDatabases it spans every
// database name under the prefix; otherwise only this instance's database.
func (s *Service) List(ctx context.Context, allDatabases bool) ([]Manifest, error) {
	prefix := s.dbPrefix()
	if allDatabases {
		prefix = keyPrefix
	}
	// Names embed a sortable UTC timestamp, so a name sort is a time sort.
	keys, err := s.manifestKeys(ctx, prefix)
	if err != nil {
		return nil, err
	}
	const maxFetch = 50
	if len(keys) > maxFetch {
		keys = keys[:maxFetch]
	}
	var out []Manifest
	for _, k := range keys {
		m, err := s.readManifest(ctx, k)
		if err != nil {
			continue // unreadable or foreign object: skip, never fail the listing
		}
		out = append(out, m)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

// Latest returns the newest backup, or (nil, nil) when none exists. With
// allDatabases it falls back to any database name when this instance's own
// name has none — a restored server may have been set up with another DB name.
func (s *Service) Latest(ctx context.Context) (*Manifest, error) {
	// Names embed the timestamp, so the newest manifest is found by name and
	// usually costs a single GET — this runs on every dashboard status load.
	for _, prefix := range []string{s.dbPrefix(), keyPrefix} {
		keys, err := s.manifestKeys(ctx, prefix)
		if err != nil {
			return nil, err
		}
		for _, k := range keys {
			if m, err := s.readManifest(ctx, k); err == nil {
				return &m, nil
			}
		}
	}
	return nil, nil
}

// manifestKeys lists manifest object keys under prefix, newest name first.
func (s *Service) manifestKeys(ctx context.Context, prefix string) ([]string, error) {
	objs, err := s.Store.List(ctx, prefix)
	if err != nil {
		return nil, err
	}
	var keys []string
	for _, o := range objs {
		if strings.HasSuffix(o.Key, manifestExt) {
			keys = append(keys, o.Key)
		}
	}
	sort.Slice(keys, func(i, j int) bool { return path.Base(keys[i]) > path.Base(keys[j]) })
	return keys, nil
}

func (s *Service) readManifest(ctx context.Context, key string) (Manifest, error) {
	rc, err := s.Store.Get(ctx, key)
	if err != nil {
		return Manifest{}, err
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, maxManifestBytes+1))
	if err != nil {
		return Manifest{}, err
	}
	if len(data) > maxManifestBytes {
		return Manifest{}, errors.New("manifest too large")
	}
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return Manifest{}, err
	}
	if !validDumpKey(m.Key) {
		return Manifest{}, errors.New("manifest does not describe a backup key")
	}
	return m, nil
}

// Retain keeps the newest `keep` backups of this database and deletes the rest.
func (s *Service) Retain(ctx context.Context, keep int) (int, error) {
	if keep < 1 {
		keep = 1
	}
	objs, err := s.Store.List(ctx, s.dbPrefix())
	if err != nil {
		return 0, err
	}
	var dumps []string
	for _, o := range objs {
		if strings.HasSuffix(o.Key, dumpExt) {
			dumps = append(dumps, o.Key)
		}
	}
	sort.Slice(dumps, func(i, j int) bool { return path.Base(dumps[i]) > path.Base(dumps[j]) })
	if len(dumps) <= keep {
		return 0, nil
	}
	var del []string
	for _, k := range dumps[keep:] {
		del = append(del, k, strings.TrimSuffix(k, dumpExt)+manifestExt)
	}
	if err := s.Store.Delete(ctx, del); err != nil {
		return 0, err
	}
	return len(dumps) - keep, nil
}

// Restore downloads the backup at key and restores it into the configured
// database. The caller is responsible for deciding that this is allowed (see
// the API handler and CLI); this method only refuses keys that are not backups.
func (s *Service) Restore(ctx context.Context, key string) error {
	if s.Store == nil || s.Tools == nil {
		return errors.New("backup service not configured")
	}
	if !validDumpKey(key) {
		return fmt.Errorf("%q is not a backup object key", key)
	}
	tmp, err := os.MkdirTemp(s.TmpDir, "autoar-restore-")
	if err != nil {
		return fmt.Errorf("create temp dir: %w", err)
	}
	defer os.RemoveAll(tmp)

	rc, err := s.Store.Get(ctx, key)
	if err != nil {
		return fmt.Errorf("download backup: %w", err)
	}
	defer rc.Close()
	dumpPath := filepath.Join(tmp, path.Base(key))
	out, err := os.OpenFile(dumpPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	n, err := io.Copy(out, rc)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("download backup: %w", err)
	}
	if n == 0 {
		return errors.New("downloaded backup is empty")
	}
	if err := s.Tools.Restore(ctx, dumpPath); err != nil {
		return fmt.Errorf("restore: %w", err)
	}
	return nil
}

// Decision is what a scheduler tick did and why — used for logs and tests.
type Decision string

const (
	DecisionDisabled     Decision = "disabled"
	DecisionPendingRest  Decision = "skipped: fresh instance with an existing backup awaiting a restore decision"
	DecisionNotDue       Decision = "not due"
	DecisionBackedUp     Decision = "backed up"
	DecisionBackupFailed Decision = "backup failed"
)

// Tick runs one scheduler step: back up if enabled and due, then prune.
//
// A fresh instance (no scans, no findings) never backs up while the bucket
// already holds a backup. Otherwise a brand-new empty server would, within a
// day, write an empty "newest" backup and bury the real one the operator is
// about to be offered.
func (s *Service) Tick(ctx context.Context, cfg Config, fresh bool) (Decision, error) {
	if !cfg.Enabled {
		return DecisionDisabled, nil
	}
	latest, err := s.Latest(ctx)
	if err != nil {
		return DecisionBackupFailed, fmt.Errorf("check existing backups: %w", err)
	}
	if fresh && latest != nil {
		return DecisionPendingRest, nil
	}
	if latest != nil && s.now().Sub(latest.CreatedAt) < cfg.Interval {
		return DecisionNotDue, nil
	}
	if _, err := s.BackupNow(ctx); err != nil {
		return DecisionBackupFailed, err
	}
	if _, err := s.Retain(ctx, cfg.Keep); err != nil {
		// The backup itself succeeded; a failed prune is reported but not fatal.
		return DecisionBackedUp, fmt.Errorf("backup ok, retention failed: %w", err)
	}
	return DecisionBackedUp, nil
}

func validDumpKey(k string) bool {
	return strings.HasPrefix(k, keyPrefix) && strings.HasSuffix(k, dumpExt) && !strings.Contains(k, "..")
}

func sanitize(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return "default"
	}
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	return b.String()
}

func envInt(name string, def int) int {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func envBool(name string, def bool) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	}
	return def
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
