package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestLoadMigrationsValidation(t *testing.T) {
	t.Parallel()
	ms, err := loadMigrations(fstest.MapFS{
		"0010_b.sql": {Data: []byte("SELECT 10;")},
		"0002_a.sql": {Data: []byte("SELECT 2;")},
		"README.md":  {Data: []byte("not a migration")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 2 || ms[0].version != 2 || ms[1].version != 10 {
		t.Fatalf("want versions [2 10], got %+v", ms)
	}
	sum := sha256.Sum256([]byte("SELECT 2;"))
	if ms[0].checksum != hex.EncodeToString(sum[:]) || ms[0].name != "0002_a.sql" {
		t.Fatalf("migration 0002 = %+v", ms[0])
	}

	for name, fsys := range map[string]fstest.MapFS{
		"bad name":          {"2_a.sql": {Data: []byte("SELECT 1;")}},
		"duplicate version": {"0001_a.sql": {Data: []byte("SELECT 1;")}, "0001_b.sql": {Data: []byte("SELECT 1;")}},
	} {
		if _, err := loadMigrations(fsys); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

var validScratchSuffixRE = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

func dropDatabaseSQL(name string) string {
	return "DROP DATABASE IF EXISTS " + pgx.Identifier{name}.Sanitize() + " WITH (FORCE)"
}

func createDatabaseFromTemplateSQL(name, tmpl string) string {
	return "CREATE DATABASE " + pgx.Identifier{name}.Sanitize() + " TEMPLATE " + pgx.Identifier{tmpl}.Sanitize()
}

// scratchDBName derives a PostgreSQL database name for a test scratch database
// while staying within PostgreSQL's 63-byte NAMEDATALEN-1 identifier limit so
// the unique suffix is never silently truncated.
func scratchDBName(baseName, suffix string) string {
	const pgMaxIdentLen = 63
	tail := "_mig_" + suffix
	maxBase := pgMaxIdentLen - len(tail)
	if maxBase <= 0 {
		return tail[len(tail)-pgMaxIdentLen:]
	}
	if len(baseName) > maxBase {
		cut := maxBase
		for cut > 0 && !utf8.RuneStart(baseName[cut]) {
			cut--
		}
		baseName = baseName[:cut]
	}
	return baseName + tail
}

func scratchTemplateName(baseName string, pid int) string {
	return scratchDBName(baseName, fmt.Sprintf("tmpl_%d", pid))
}

const (
	// maxParallelScratchDBs bounds concurrent scratch-DB tests so parallel
	// test runs stay well under PostgreSQL's default max_connections=100 even
	// on high-vCPU machines or when multiple packages run concurrently.
	maxParallelScratchDBs = 4
	// scratchMaxOpenConns caps each cloned scratch DB's pool well below
	// production maxOpenConns (32) while leaving ample headroom for
	// multi-connection concurrency and lock-ordering tests.
	scratchMaxOpenConns = 8
)

var scratchDBSeq atomic.Uint64

// uniqueScratchDBName appends a process-unique monotonic counter to suffix so
// concurrent tests or parallel subtests sharing a suffix never collide on
// DROP DATABASE / CREATE DATABASE.
func uniqueScratchDBName(baseName, suffix string) string {
	return scratchDBName(baseName, fmt.Sprintf("%s_%d", suffix, scratchDBSeq.Add(1)))
}

// scratchSlotLimiter caps how many independent scratch-DB tests hold open
// PostgreSQL pools concurrently while allowing re-entrant acquisition within
// the same test or its subtests so nested scratch helpers cannot deadlock.
type scratchSlotLimiter struct {
	mu      sync.Mutex
	cond    *sync.Cond
	limit   int
	inUse   int
	holders map[string]int
}

func newScratchSlotLimiter(limit int) *scratchSlotLimiter {
	l := &scratchSlotLimiter{
		limit:   limit,
		holders: map[string]int{},
	}
	l.cond = sync.NewCond(&l.mu)
	return l
}

func (l *scratchSlotLimiter) acquire(t *testing.T) {
	t.Helper()
	name := t.Name()
	l.mu.Lock()
	holderKey := ""
	for prefix := name; ; {
		if l.holders[prefix] > 0 {
			holderKey = prefix
			break
		}
		i := strings.LastIndexByte(prefix, '/')
		if i < 0 {
			break
		}
		prefix = prefix[:i]
	}
	if holderKey != "" {
		l.holders[holderKey]++
		l.mu.Unlock()
	} else {
		for l.inUse >= l.limit {
			l.cond.Wait()
		}
		l.inUse++
		l.holders[name] = 1
		holderKey = name
		l.mu.Unlock()
	}
	t.Cleanup(func() {
		l.mu.Lock()
		l.holders[holderKey]--
		if l.holders[holderKey] == 0 {
			delete(l.holders, holderKey)
			l.inUse--
			l.cond.Signal()
		}
		l.mu.Unlock()
	})
}

var scratchTestSlots = newScratchSlotLimiter(maxParallelScratchDBs)

type scratchSkipError struct {
	err error
}

func (e *scratchSkipError) Error() string { return e.err.Error() }
func (e *scratchSkipError) Unwrap() error { return e.err }

type scratchTemplateState struct {
	mu       sync.Mutex
	inited   bool
	adminDSN string
	tmplName string
	initErr  error
}

type scratchTemplateOps struct {
	openAdmin    func(adminDSN string) (*sql.DB, error)
	pingAdmin    func(admin *sql.DB) error
	closeAdmin   func(admin *sql.DB) error
	dropDB       func(admin *sql.DB, name string) error
	initTemplate func(admin *sql.DB, tmplDSN, tmplName string) error
	cloneDB      func(admin *sql.DB, name, tmplName string) error
}

var defaultScratchTemplateOps = scratchTemplateOps{
	openAdmin: func(adminDSN string) (*sql.DB, error) {
		admin, err := sql.Open("pgx", adminDSN)
		if err != nil {
			return nil, err
		}
		admin.SetMaxOpenConns(1)
		admin.SetMaxIdleConns(1)
		return admin, nil
	},
	pingAdmin: func(admin *sql.DB) error {
		return admin.Ping()
	},
	closeAdmin: func(admin *sql.DB) error {
		return admin.Close()
	},
	dropDB: func(admin *sql.DB, name string) error {
		_, err := admin.Exec(dropDatabaseSQL(name))
		return err
	},
	initTemplate: func(admin *sql.DB, tmplDSN, tmplName string) error {
		tmplDB, err := Open(tmplDSN)
		if err != nil {
			return fmt.Errorf("init template %s: %w", tmplName, err)
		}
		if err := tmplDB.Close(); err != nil {
			return fmt.Errorf("close template %s: %w", tmplName, err)
		}
		if err := waitForNoActiveConnections(admin, tmplName); err != nil {
			return fmt.Errorf("drain template %s sessions: %w", tmplName, err)
		}
		return nil
	},
	cloneDB: createDatabaseFromTemplate,
}

var scratchTemplate scratchTemplateState

// cleanupScratchTemplate drops the process-scoped pre-migrated template
// database if one was created during this test binary run. Called from
// TestMain after m.Run() completes and before os.Exit.
func cleanupScratchTemplate() {
	scratchTemplate.mu.Lock()
	adminDSN := scratchTemplate.adminDSN
	tmplName := scratchTemplate.tmplName
	scratchTemplate.adminDSN = ""
	scratchTemplate.tmplName = ""
	scratchTemplate.inited = false
	scratchTemplate.initErr = nil
	scratchTemplate.mu.Unlock()
	if adminDSN == "" || tmplName == "" {
		return
	}
	admin, err := sql.Open("pgx", adminDSN)
	if err != nil {
		fmt.Fprintf(os.Stderr, "cleanup scratch template %s: open: %v\n", tmplName, err)
		return
	}
	defer admin.Close()
	if _, err := admin.Exec(dropDatabaseSQL(tmplName)); err != nil {
		fmt.Fprintf(os.Stderr, "cleanup scratch template %s: drop: %v\n", tmplName, err)
	}
}

func waitForNoActiveConnections(admin *sql.DB, dbName string) error {
	deadline := time.Now().Add(5 * time.Second)
	for attempt := 0; ; attempt++ {
		var active int
		if err := admin.QueryRow(
			`SELECT count(*) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()`,
			dbName,
		).Scan(&active); err != nil {
			return err
		}
		if active == 0 {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%d active session(s) still connected to %s", active, dbName)
		}
		if attempt >= 5 {
			_, _ = admin.Exec(
				`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()`,
				dbName,
			)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func createDatabaseFromTemplate(admin *sql.DB, name, tmplName string) error {
	stmt := createDatabaseFromTemplateSQL(name, tmplName)
	var err error
	for attempt := range 10 {
		_, err = admin.Exec(stmt)
		if err == nil {
			return nil
		}
		var pgErr *pgconn.PgError
		// 55006 = object_in_use ("source database ... is being accessed by other users").
		if !errors.As(err, &pgErr) || pgErr.Code != "55006" {
			return err
		}
		time.Sleep(time.Duration(attempt+1) * 25 * time.Millisecond)
	}
	return err
}

func cloneScratchMigratedDB(baseURL *url.URL, name string) (*sql.DB, error) {
	return scratchTemplate.clone(baseURL, name, defaultScratchTemplateOps)
}

func (s *scratchTemplateState) clone(baseURL *url.URL, name string, ops scratchTemplateOps) (*sql.DB, error) {
	adminURL := *baseURL
	adminURL.Path = "/postgres"
	adminDSN := withConnectTimeout(adminURL.String(), StartupConnectTimeout())

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.inited && s.initErr != nil {
		return nil, s.initErr
	}

	admin, err := ops.openAdmin(adminDSN)
	if err != nil {
		// Leave template initialization pending so a later test retries if
		// PostgreSQL becomes available, matching scratchDSN.
		return nil, &scratchSkipError{err: err}
	}
	if err := ops.pingAdmin(admin); err != nil {
		_ = ops.closeAdmin(admin)
		// Availability failures must not poison subsequent tests in this run.
		return nil, &scratchSkipError{err: err}
	}

	if !s.inited {
		baseName := strings.TrimPrefix(baseURL.Path, "/")
		tmplName := scratchTemplateName(baseName, os.Getpid())
		if err := ops.dropDB(admin, tmplName); err != nil {
			_ = ops.closeAdmin(admin)
			s.initErr = fmt.Errorf("drop stale template %s: %w", tmplName, err)
			s.inited = true
			return nil, s.initErr
		}
		// Record template coordinates before Open so TestMain cleanup still
		// drops a partially initialized template DB if Open fails mid-way.
		s.adminDSN = adminDSN
		s.tmplName = tmplName
		failInit := func(err error) (*sql.DB, error) {
			if dropErr := ops.dropDB(admin, tmplName); dropErr == nil {
				s.adminDSN = ""
				s.tmplName = ""
			}
			_ = ops.closeAdmin(admin)
			s.initErr = err
			s.inited = true
			return nil, err
		}

		tmplURL := *baseURL
		tmplURL.Path = "/" + tmplName
		if err := ops.initTemplate(admin, tmplURL.String(), tmplName); err != nil {
			return failInit(err)
		}
		s.inited = true
	}

	if err := ops.dropDB(admin, name); err != nil {
		_ = ops.closeAdmin(admin)
		return nil, fmt.Errorf("drop leftover %s: %w", name, err)
	}
	if err := ops.cloneDB(admin, name, s.tmplName); err != nil {
		_ = ops.closeAdmin(admin)
		return nil, fmt.Errorf("create %s from template %s: %w", name, s.tmplName, err)
	}
	return admin, nil
}

// openScratchMigratedDB returns an isolated *DB cloned from a lazily built,
// process-scoped pre-migrated PostgreSQL template database. Use this for tests
// that only need a fresh migrated+seeded DB; keep scratchDSN + Open /
// openWithMigrations for tests that exercise migrations or fresh installs.
func openScratchMigratedDB(t *testing.T, suffix string) *DB {
	t.Helper()
	_, d := openScratchMigratedDBWithDSN(t, suffix)
	return d
}

// validateTestDSNDatabase returns the database pgx will actually connect to
// and rejects query overrides (including whitespace-padded keys) that can
// redirect scratch plumbing at a shared database.
func validateTestDSNDatabase(dsn string) (string, error) {
	u, err := url.Parse(dsn)
	if err != nil || strings.Trim(u.Path, "/") == "" {
		return "", fmt.Errorf("invalid PostgreSQL test DSN URL")
	}
	for key := range u.Query() {
		if k := strings.ToLower(strings.TrimSpace(key)); k == "dbname" || k == "database" {
			return "", fmt.Errorf("PostgreSQL test DSN must not use dbname/database query overrides")
		}
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return "", fmt.Errorf("invalid PostgreSQL test DSN")
	}
	want := strings.TrimPrefix(u.Path, "/")
	if cfg.Database != want {
		return "", fmt.Errorf("PostgreSQL test DSN database selection does not match its URL path")
	}
	return want, nil
}

func assertDSNDatabase(t *testing.T, dsn, want string) {
	t.Helper()
	got, err := validateTestDSNDatabase(dsn)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("test DSN selects database %q, want %q", got, want)
	}
}

// openScratchMigratedDBWithDSN is like openScratchMigratedDB and also returns
// the cloned database's DSN for tests that open additional connections to it.
func openScratchMigratedDBWithDSN(t *testing.T, suffix string) (string, *DB) {
	t.Helper()
	if !validScratchSuffixRE.MatchString(suffix) {
		t.Fatalf("invalid scratch database suffix %q", suffix)
	}
	baseDSN := testDSN(t)
	u, err := url.Parse(baseDSN)
	if err != nil || strings.Trim(u.Path, "/") == "" {
		t.Skipf("DSN has no database name — skipping")
	}
	baseName, err := validateTestDSNDatabase(baseDSN)
	if err != nil {
		t.Fatal(err)
	}
	name := uniqueScratchDBName(baseName, suffix)
	targetURL := *u
	targetURL.Path = "/" + name
	dsn := targetURL.String()
	assertDSNDatabase(t, dsn, name)
	// Acquire the concurrency slot before registering DB cleanups so LIFO
	// t.Cleanup closes pools and drops the database before releasing the slot.
	scratchTestSlots.acquire(t)
	admin, err := cloneScratchMigratedDB(u, name)
	if err != nil {
		var skipErr *scratchSkipError
		if errors.As(err, &skipErr) {
			SkipPGUnavailable(t, skipErr.err)
		}
		t.Fatal(err)
	}
	// Register DB drop before d.Close() so t.Cleanup LIFO closes d first.
	t.Cleanup(func() {
		if _, err := admin.Exec(dropDatabaseSQL(name)); err != nil {
			t.Errorf("drop %s: %v", name, err)
		}
		_ = admin.Close()
	})

	startupDSN := withConnectTimeout(dsn, StartupConnectTimeout())
	sqlDB, err := sql.Open("pgx", startupDSN)
	if err != nil {
		t.Fatalf("open cloned %s: %v", name, err)
	}
	sqlDB.SetMaxOpenConns(scratchMaxOpenConns)
	sqlDB.SetMaxIdleConns(scratchMaxOpenConns)
	sqlDB.SetConnMaxLifetime(30 * time.Minute)
	sqlDB.SetConnMaxIdleTime(5 * time.Minute)
	if err := sqlDB.Ping(); err != nil {
		_ = sqlDB.Close()
		t.Fatalf("ping cloned %s: %v", name, err)
	}
	d := &DB{DB: sqlDB}
	t.Cleanup(func() { _ = d.Close() })
	var actual string
	if err := d.QueryRow(`SELECT current_database()`).Scan(&actual); err != nil || actual != name {
		t.Fatalf("scratch database isolation: connected to %q, want %q: %v", actual, name, err)
	}
	return dsn, d
}

// scratchDSN returns the DSN of a new, empty database named after the test
// database plus suffix, dropped again when the test ends.
func scratchDSN(t *testing.T, suffix string) string {
	t.Helper()
	if !validScratchSuffixRE.MatchString(suffix) {
		t.Fatalf("invalid scratch database suffix %q", suffix)
	}
	baseDSN := testDSN(t)
	u, err := url.Parse(baseDSN)
	if err != nil || strings.Trim(u.Path, "/") == "" {
		t.Skipf("DSN has no database name — skipping")
	}
	baseName, err := validateTestDSNDatabase(baseDSN)
	if err != nil {
		t.Fatal(err)
	}
	name := uniqueScratchDBName(baseName, suffix)
	targetURL := *u
	targetURL.Path = "/" + name
	targetDSN := targetURL.String()
	assertDSNDatabase(t, targetDSN, name)
	admin := *u
	admin.Path = "/postgres"
	adminDSN := admin.String()
	assertDSNDatabase(t, adminDSN, "postgres")
	// Acquire the concurrency slot before registering DB cleanups so LIFO
	// t.Cleanup closes pools and drops the database before releasing the slot.
	scratchTestSlots.acquire(t)
	conn, err := sql.Open("pgx", withConnectTimeout(adminDSN, StartupConnectTimeout()))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	conn.SetMaxOpenConns(1)
	conn.SetMaxIdleConns(1)
	if err := conn.Ping(); err != nil {
		conn.Close()
		SkipPGUnavailable(t, err)
	}
	drop := func() error {
		_, err := conn.Exec(dropDatabaseSQL(name))
		return err
	}
	if err := drop(); err != nil {
		conn.Close()
		t.Fatalf("drop leftover %s: %v", name, err)
	}
	t.Cleanup(func() {
		if err := drop(); err != nil {
			t.Errorf("drop %s: %v", name, err)
		}
		conn.Close()
	})
	u.Path = "/" + name
	assertDSNDatabase(t, u.String(), name)
	return targetDSN
}

// withEmbedded returns the embedded migrations plus extra files.
func withEmbedded(t *testing.T, extra fstest.MapFS) fstest.MapFS {
	t.Helper()
	out := fstest.MapFS{}
	for _, name := range []string{llmRecordsMigration, llmUsageMigration} {
		content, err := fs.ReadFile(migrationsFS(), name)
		if err != nil {
			t.Fatal(err)
		}
		out[name] = &fstest.MapFile{Data: content}
	}
	maps.Copy(out, extra)
	return out
}

type appliedMigration struct {
	version        int
	name, checksum string
	appliedAt      time.Time
}

func readApplied(t *testing.T, d *DB) []appliedMigration {
	t.Helper()
	rows, err := d.Query(`SELECT version, name, checksum, applied_at FROM schema_migrations ORDER BY version`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []appliedMigration
	for rows.Next() {
		var m appliedMigration
		if err := rows.Scan(&m.version, &m.name, &m.checksum, &m.appliedAt); err != nil {
			t.Fatal(err)
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// assertEmbeddedApplied checks that both LLM tables exist and that every
// embedded migration is recorded with the SHA-256 of its file.
func assertEmbeddedApplied(t *testing.T, d *DB) []appliedMigration {
	t.Helper()
	for _, table := range []string{"llm_records", "llm_usage", "llm_context", "traffic_tamper_hooks", "traffic_tamper_hook_versions", "chat_bridges", "chat_bridge_chats", "chat_bridge_approvals", "planner_progress", "users", "user_identities", "user_sessions"} {
		var exists bool
		if err := d.QueryRow(`SELECT to_regclass($1) IS NOT NULL`, table).Scan(&exists); err != nil {
			t.Fatal(err)
		}
		if !exists {
			t.Errorf("table %s missing after Open", table)
		}
	}
	applied := readApplied(t, d)
	want, err := loadMigrations(migrationsFS())
	if err != nil {
		t.Fatal(err)
	}
	if len(applied) != len(want) {
		t.Fatalf("schema_migrations = %+v, want the %d embedded migrations", applied, len(want))
	}
	byName := map[string]migration{}
	for _, m := range want {
		byName[m.name] = m
	}
	for i, got := range applied {
		w, ok := byName[got.name]
		if !ok || got.checksum != w.checksum || (w.version <= lastNumberedMigration && got.version != w.version) {
			t.Fatalf("unexpected migration row %d: %+v", i, got)
		}
		for _, dep := range w.requires {
			if _, pending := byName[dep]; pending {
				t.Fatalf("%s ran before %s", got.name, dep)
			}
		}
		delete(byName, got.name)
	}
	return applied
}

// A fresh install must include the full numbered prefix without gaps.
func TestEmbeddedMigrationsContiguous(t *testing.T) {
	t.Parallel()
	ms, err := loadMigrations(migrationsFS())
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) < lastNumberedMigration {
		t.Fatal("missing numbered migrations")
	}
	versions := make([]int, len(ms))
	for i, m := range ms {
		versions[i] = m.version
	}
	for i, m := range ms {
		if m.version != i+1 {
			t.Fatalf("embedded migration versions %v are not contiguous: %s is at position %d, want version %d", versions, m.name, i+1, i+1)
		}
	}
}

// assertReopenIsNoop opens dsn again and checks that no migration row was added
// or re-applied, then that both Ensure functions stay idempotent.
func assertReopenIsNoop(t *testing.T, dsn string, before []appliedMigration) {
	t.Helper()
	d, err := Open(dsn)
	if err != nil {
		t.Fatalf("second Open: %v", err)
	}
	defer d.Close()
	after := assertEmbeddedApplied(t, d)
	if !slices.Equal(after, before) {
		t.Fatal("reopening changed migration history")
	}
	for range 2 {
		if err := d.EnsureLLMRecordsTable(); err != nil {
			t.Fatalf("EnsureLLMRecordsTable after Open: %v", err)
		}
		if err := d.EnsureLLMUsageTable(); err != nil {
			t.Fatalf("EnsureLLMUsageTable after Open: %v", err)
		}
	}
	if got := readApplied(t, d); len(got) != len(before) {
		t.Errorf("Ensure functions changed schema_migrations: %+v", got)
	}
}

// TestOpenRecordsEmbeddedMigrations runs against the package test database:
// fresh on a first run, already migrated on a second run.
func TestOpenRecordsEmbeddedMigrations(t *testing.T) {
	dsn := testDSN(t)
	d, err := Open(dsn)
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	applied := assertEmbeddedApplied(t, d)
	d.Close()
	assertReopenIsNoop(t, dsn, applied)
}

func TestOpenMigratesFreshDatabase(t *testing.T) {
	t.Parallel()
	dsn := scratchDSN(t, "fresh")
	d, err := Open(dsn)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	applied := assertEmbeddedApplied(t, d)
	for i, m := range applied {
		if m.version != i+1 {
			t.Errorf("fresh install: %s at version %d, want %d", m.name, m.version, i+1)
		}
	}
	d.Close()
	assertReopenIsNoop(t, dsn, applied)
}

// An install that predates schema_migrations already has both tables (created
// by the Ensure functions, possibly without the later llm_records columns).
// Open must adopt them: run 0001/0002 over them and record both.
func TestOpenAdoptsExistingTablesWithoutSchemaMigrations(t *testing.T) {
	t.Parallel()
	dsn := scratchDSN(t, "legacy")
	d, err := openWithMigrations(dsn, fstest.MapFS{})
	if err != nil {
		t.Fatalf("Open without migrations: %v", err)
	}
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`ALTER TABLE llm_records DROP COLUMN raw_request, DROP COLUMN raw_response`,
		`INSERT INTO llm_records(model) VALUES ('legacy')`,
		`INSERT INTO llm_usage(model, status) VALUES ('legacy', 'ok')`,
		`DROP TABLE schema_migrations`,
	} {
		if _, err := d.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	d.Close()

	d, err = Open(dsn)
	if err != nil {
		t.Fatalf("Open on existing tables: %v", err)
	}
	applied := assertEmbeddedApplied(t, d)
	var records, usage, rawCols int
	if err := d.QueryRow(`SELECT count(*) FROM llm_records WHERE model='legacy'`).Scan(&records); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM llm_usage WHERE model='legacy'`).Scan(&usage); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM information_schema.columns
		WHERE table_name='llm_records' AND column_name IN ('raw_request','raw_response')`).Scan(&rawCols); err != nil {
		t.Fatal(err)
	}
	if records != 1 || usage != 1 || rawCols != 2 {
		t.Errorf("after adopt: llm_records legacy rows=%d llm_usage legacy rows=%d raw columns=%d, want 1 1 2", records, usage, rawCols)
	}
	d.Close()
	assertReopenIsNoop(t, dsn, applied)
}

func TestPathScopeReviewMigrationReplay(t *testing.T) {
	t.Parallel()
	dsn := scratchDSN(t, "path_review")
	d, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, err := d.CreateTask("migration fixture", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := d.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	// Backfill a legacy request, then replay with current rows that have no note.
	exec("ALTER TABLE task_path_scope DROP COLUMN request_reason, DROP COLUMN reviewed_at")
	exec("INSERT INTO task_path_scope(task_id, path, access, reason) VALUES ($1, '/srv/legacy', 'read', 'legacy note')", task.ID)
	for _, name := range []string{"0054_upstream_0046_task_path_request_reason.sql", "0055_upstream_0047_task_path_scope_decision.sql"} {
		migration, err := fs.ReadFile(migrationsFS(), name)
		if err != nil {
			t.Fatal(err)
		}
		exec(string(migration))
	}
	exec(`INSERT INTO task_path_scope(task_id, path, access, reviewed_at, decided_by) VALUES
		($1, '/srv/reviewed', 'read', '2022-01-02 03:04:05+00', 'model'),
		($1, '/srv/cancelled', 'read', NULL, '')`, task.ID)
	exec("DROP TABLE schema_migrations")

	reopened, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	var legacy, reviewed, cancelled int
	if err := reopened.QueryRow(`SELECT
		count(*) FILTER (WHERE path='/srv/legacy' AND reviewed_at IS NOT NULL AND request_reason='legacy note' AND reason IS NULL),
		count(*) FILTER (WHERE path='/srv/reviewed' AND reviewed_at='2022-01-02 03:04:05+00' AND request_reason IS NULL),
		count(*) FILTER (WHERE path='/srv/cancelled' AND reviewed_at IS NULL AND request_reason IS NULL)
		FROM task_path_scope WHERE task_id=$1`, task.ID).Scan(&legacy, &reviewed, &cancelled); err != nil {
		t.Fatal(err)
	}
	if legacy != 1 || reviewed != 1 || cancelled != 1 {
		t.Fatalf("preserved notes and review states: legacy=%d reviewed=%d cancelled=%d", legacy, reviewed, cancelled)
	}
}

// probeMigration records how many migrations were already applied when it
// ran, and fails if it ever runs twice (CREATE TABLE without IF NOT EXISTS).
var probeMigration = &fstest.MapFile{Data: []byte(`
CREATE TABLE migration_probe (applied_before INTEGER);
INSERT INTO migration_probe SELECT count(*) FROM schema_migrations;
`)}

func TestMigrationsApplyNewVersionOnceInOrder(t *testing.T) {
	t.Parallel()
	dsn := scratchDSN(t, "order")
	fsys := withEmbedded(t, fstest.MapFS{"0003_probe.sql": probeMigration})
	for pass := 1; pass <= 2; pass++ {
		d, err := openWithMigrations(dsn, fsys)
		if err != nil {
			t.Fatalf("pass %d: %v", pass, err)
		}
		applied := readApplied(t, d)
		if len(applied) != 3 || applied[2].version != 3 || applied[2].name != "0003_probe.sql" {
			t.Fatalf("pass %d: schema_migrations = %+v", pass, applied)
		}
		var runs, before int
		if err := d.QueryRow(`SELECT count(*), max(applied_before) FROM migration_probe`).Scan(&runs, &before); err != nil {
			t.Fatal(err)
		}
		if runs != 1 || before != 2 {
			t.Fatalf("pass %d: probe ran %d times with %d migrations before it, want 1 and 2", pass, runs, before)
		}
		d.Close()
	}
}

func TestMigrationsFailClosed(t *testing.T) {
	t.Parallel()
	dsn := scratchDSN(t, "closed")
	d, err := openWithMigrations(dsn, withEmbedded(t, fstest.MapFS{"0003_probe.sql": probeMigration}))
	if err != nil {
		t.Fatal(err)
	}
	d.Close()

	cases := []struct {
		name string
		fsys fs.FS
		want []string
	}{
		{"checksum changed", withEmbedded(t, fstest.MapFS{"0003_probe.sql": {Data: append([]byte("-- edited\n"), probeMigration.Data...)}}),
			[]string{"0003", "0003_probe.sql", "checksum"}},
		{"version missing from binary", withEmbedded(t, fstest.MapFS{}),
			[]string{"0003", "0003_probe.sql", "missing from this binary"}},
		{"name changed", withEmbedded(t, fstest.MapFS{"0003_renamed.sql": probeMigration}),
			[]string{"0003", "0003_probe.sql", "0003_renamed.sql"}},
	}
	for _, c := range cases {
		d, err := openWithMigrations(dsn, c.fsys)
		if err == nil {
			d.Close()
			t.Errorf("%s: Open succeeded, want error", c.name)
			continue
		}
		for _, w := range c.want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%s: error %q does not mention %q", c.name, err, w)
			}
		}
	}
}

func TestFailingMigrationRollsBackAndBlocksOpen(t *testing.T) {
	t.Parallel()
	dsn := scratchDSN(t, "fail")
	fsys := withEmbedded(t, fstest.MapFS{
		"0003_probe.sql": probeMigration,
		"0004_broken.sql": {Data: []byte(`
CREATE TABLE migration_broken (x INTEGER);
SELECT 1/0;
`)},
	})
	d, err := openWithMigrations(dsn, fsys)
	if err == nil {
		d.Close()
		t.Fatal("Open succeeded with a failing migration")
	}
	if !strings.Contains(err.Error(), "0004") || !strings.Contains(err.Error(), "0004_broken.sql") {
		t.Errorf("error %q does not name the failing migration", err)
	}

	// Inspect with the migrations that succeeded: earlier ones stay applied,
	// the failing one left nothing behind.
	d, err = openWithMigrations(dsn, withEmbedded(t, fstest.MapFS{"0003_probe.sql": probeMigration}))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	applied := readApplied(t, d)
	if len(applied) != 3 || applied[2].version != 3 {
		t.Fatalf("schema_migrations = %+v, want versions 1..3", applied)
	}
	var broken bool
	if err := d.QueryRow(`SELECT to_regclass('migration_broken') IS NOT NULL`).Scan(&broken); err != nil {
		t.Fatal(err)
	}
	if broken {
		t.Error("migration_broken exists: the failed migration was not rolled back")
	}
}

// A database already at 0003 must refuse a binary that adds 0002 below it,
// before writing anything.
func TestMigrationsRefuseOutOfOrderVersion(t *testing.T) {
	t.Parallel()
	dsn := scratchDSN(t, "outoforder")
	records, err := fs.ReadFile(migrationsFS(), llmRecordsMigration)
	if err != nil {
		t.Fatal(err)
	}
	d, err := openWithMigrations(dsn, fstest.MapFS{
		llmRecordsMigration: {Data: records},
		"0003_probe.sql":    probeMigration,
	})
	if err != nil {
		t.Fatal(err)
	}
	before := readApplied(t, d)
	d.Close()
	if len(before) != 2 || before[0].version != 1 || before[1].version != 3 {
		t.Fatalf("setup schema_migrations = %+v, want versions 1 and 3", before)
	}

	d, err = openWithMigrations(dsn, withEmbedded(t, fstest.MapFS{"0003_probe.sql": probeMigration}))
	if err == nil {
		d.Close()
		t.Fatal("Open succeeded with 0002 pending below applied 0003")
	}
	for _, w := range []string{llmUsageMigration, "(0002)", "0003_probe.sql", "(0003)", "never inserted"} {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("error %q does not mention %q", err, w)
		}
	}

	raw, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	after := readApplied(t, &DB{DB: raw})
	if len(after) != len(before) {
		t.Fatalf("schema_migrations changed: before %+v, after %+v", before, after)
	}
	for i := range before {
		if after[i].version != before[i].version || after[i].checksum != before[i].checksum || !after[i].appliedAt.Equal(before[i].appliedAt) {
			t.Errorf("schema_migrations row %d changed: before %+v, after %+v", i, before[i], after[i])
		}
	}
	var usage bool
	if err := raw.QueryRow(`SELECT to_regclass('llm_usage') IS NOT NULL`).Scan(&usage); err != nil {
		t.Fatal(err)
	}
	if usage {
		t.Error("llm_usage exists: the refused 0002 migration ran")
	}
}

// A database from before withdrawn_at has lesson evidence and no 0012 row.
// Open adds the column, keeps every row live, and a second Open is a no-op.
func TestLessonWithdrawnMigrationKeepsExistingEvidence(t *testing.T) {
	t.Parallel()
	dsn := scratchDSN(t, "lesson_withdrawn")
	d, err := Open(dsn)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	const migrationName = "0012_lesson_withdrawn.sql"
	migrationSQL, err := fs.ReadFile(migrationsFS(), migrationName)
	if err != nil {
		t.Fatal(err)
	}
	// The migration file alone adds the column to a table without it.
	for _, q := range []string{
		`DROP INDEX IF EXISTS uq_rsi_lesson_evidence_live`,
		`ALTER TABLE rsi_lesson_evidence DROP COLUMN withdrawn_at`,
		string(migrationSQL),
		`ALTER TABLE rsi_lesson_evidence DROP COLUMN withdrawn_at`,
		`DELETE FROM schema_migrations WHERE version >= 12`,
		`INSERT INTO rsi_lessons(dedupe_key,kind,cue,action,status)
		 VALUES ('legacy-lesson','positive','xss','Confirmed xss: legacy','adopted')`,
		`INSERT INTO rsi_lesson_evidence(lesson_id,source_kind,source_id,detail)
		 SELECT id,'finding',101,'legacy' FROM rsi_lessons WHERE dedupe_key='legacy-lesson'
		 UNION ALL
		 SELECT id,'retest',202,'legacy' FROM rsi_lessons WHERE dedupe_key='legacy-lesson'`,
	} {
		if _, err := d.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	d.Close()

	check := func(d *DB) {
		t.Helper()
		var nullable, dataType string
		var hasDefault bool
		if err := d.QueryRow(`SELECT is_nullable, data_type, column_default IS NOT NULL
			FROM information_schema.columns
			WHERE table_name='rsi_lesson_evidence' AND column_name='withdrawn_at'`).Scan(&nullable, &dataType, &hasDefault); err != nil {
			t.Fatalf("withdrawn_at column: %v", err)
		}
		if nullable != "YES" || dataType != "timestamp with time zone" || hasDefault {
			t.Fatalf("withdrawn_at nullable=%s type=%s default=%v, want YES, timestamp with time zone, none", nullable, dataType, hasDefault)
		}
		var status string
		var rows, live int
		if err := d.QueryRow(`SELECT l.status, COUNT(e.*), COUNT(e.*) FILTER (WHERE e.withdrawn_at IS NULL)
			FROM rsi_lessons l JOIN rsi_lesson_evidence e ON e.lesson_id=l.id
			WHERE l.dedupe_key='legacy-lesson' GROUP BY l.status`).Scan(&status, &rows, &live); err != nil {
			t.Fatalf("legacy lesson: %v", err)
		}
		if status != "adopted" || rows != 2 || live != 2 {
			t.Fatalf("legacy lesson status=%s evidence=%d live=%d, want adopted 2 2", status, rows, live)
		}
	}

	d, err = Open(dsn)
	if err != nil {
		t.Fatalf("Open on the pre-0012 database: %v", err)
	}
	check(d)
	before := readApplied(t, d)
	has12 := false
	for _, m := range before {
		if m.version == 12 && m.name == migrationName {
			has12 = true
			break
		}
	}
	if !has12 {
		t.Fatalf("applied migrations = %+v, missing 0012", before)
	}
	d.Close()

	d, err = Open(dsn)
	if err != nil {
		t.Fatalf("second Open: %v", err)
	}
	defer d.Close()
	check(d)
	after := readApplied(t, d)
	if len(after) != len(before) {
		t.Fatalf("second Open changed schema_migrations: before %+v, after %+v", before, after)
	}
	for i := range before {
		if !after[i].appliedAt.Equal(before[i].appliedAt) || after[i].checksum != before[i].checksum {
			t.Errorf("second Open changed migration %04d: before %+v, after %+v", before[i].version, before[i], after[i])
		}
	}
}

// The numbers in the names and comments are ARTEX's; its 0040 is 0047 here
// (migrations/README.md).
func TestMigrate0040ConversationTurbo(t *testing.T) {
	t.Parallel()
	dsn := scratchDSN(t, "conv_turbo_0040")
	d, err := Open(dsn)
	if err != nil {
		t.Fatalf("initial Open: %v", err)
	}
	task, err := d.CreateTaskWithOptions("mig40", "goal", TaskCreateOptions{Turbo: true})
	if err != nil {
		t.Fatalf("create task before rollback: %v", err)
	}
	// Reconstruct the 0039 fixture: drop conversations.turbo, restore the
	// pre-0040 task_scope_source_check, remove version 40 from
	// schema_migrations, and seed a pre-existing conversation row.
	for _, q := range []string{
		`ALTER TABLE conversations DROP COLUMN turbo`,
		`ALTER TABLE task_scope DROP CONSTRAINT IF EXISTS task_scope_source_check`,
		`ALTER TABLE task_scope ADD CONSTRAINT task_scope_source_check CHECK (source IN ('auto','agent','manual'))`,
		`DELETE FROM schema_migrations WHERE version >= 47`,
		`INSERT INTO conversations(agent_key, title) VALUES ('auto', 'legacy pre-0040 chat')`,
	} {
		if _, err := d.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}

	// Confirm the 0039 fixture lacks conversations.turbo and rejects source='turbo'.
	var turboColCount int
	if err := d.QueryRow(`SELECT count(*) FROM information_schema.columns WHERE table_name='conversations' AND column_name='turbo'`).Scan(&turboColCount); err != nil {
		t.Fatalf("check pre-0040 column: %v", err)
	}
	if turboColCount != 0 {
		t.Fatalf("pre-0040 fixture still has conversations.turbo column")
	}
	if _, err := d.Exec(`INSERT INTO task_scope(task_id, kind, domain, source, approved_by_operator) VALUES ($1, 'subdomain', 'pre40.example.com', 'turbo', true)`, task.ID); err == nil {
		t.Fatalf("pre-0040 fixture unexpectedly accepted source='turbo'")
	}

	// Run the numbered migration runner directly (WITHOUT schema.sql replay)
	// so this test verifies 0040_conversation_turbo.sql itself applies the DDL.
	ctx := context.Background()
	conn, err := d.DB.Conn(ctx)
	if err != nil {
		t.Fatalf("acquire conn: %v", err)
	}
	if err := applyMigrations(ctx, conn, migrationsFS()); err != nil {
		conn.Close()
		t.Fatalf("applyMigrations 0039->0040: %v", err)
	}
	conn.Close()

	var legacyTurbo bool
	if err := d.QueryRow(`SELECT turbo FROM conversations WHERE title='legacy pre-0040 chat'`).Scan(&legacyTurbo); err != nil {
		t.Fatalf("read legacy conversation turbo: %v", err)
	}
	if !legacyTurbo {
		t.Fatal("legacy conversation did not receive turbo=true default after 0040 migration")
	}
	if _, err := d.Exec(`INSERT INTO task_scope(task_id, kind, domain, source, approved_by_operator) VALUES ($1, 'subdomain', 'mig40.example.com', 'turbo', true)`, task.ID); err != nil {
		t.Fatalf("insert source='turbo' after 0040: %v", err)
	}
	before := readApplied(t, d)
	has40 := false
	for _, m := range before {
		if m.version == 47 && m.name == "0047_upstream_0040_conversation_turbo.sql" {
			has40 = true
			break
		}
	}
	if !has40 {
		t.Fatalf("applied migrations missing 0040_conversation_turbo.sql: %+v", before)
	}
	var constraintOIDBefore uint32
	if err := d.QueryRow(`SELECT oid FROM pg_constraint WHERE conrelid='task_scope'::regclass AND conname='task_scope_source_check'`).Scan(&constraintOIDBefore); err != nil {
		t.Fatalf("read task_scope_source_check oid: %v", err)
	}
	d.Close()

	// Subsequent Open (running schema.sql) must be idempotent and skip
	// dropping/recreating task_scope_source_check when 'turbo' is already present.
	d, err = Open(dsn)
	if err != nil {
		t.Fatalf("second Open after 0040: %v", err)
	}
	defer d.Close()
	after := readApplied(t, d)
	if len(after) != len(before) {
		t.Fatalf("second Open changed schema_migrations count: %d vs %d", len(after), len(before))
	}
	var constraintOIDAfter uint32
	if err := d.QueryRow(`SELECT oid FROM pg_constraint WHERE conrelid='task_scope'::regclass AND conname='task_scope_source_check'`).Scan(&constraintOIDAfter); err != nil {
		t.Fatalf("read task_scope_source_check oid after Open: %v", err)
	}
	if constraintOIDAfter != constraintOIDBefore {
		t.Fatalf("schema.sql recreated task_scope_source_check unconditionally: oid %d -> %d", constraintOIDBefore, constraintOIDAfter)
	}
}

func TestLoadEmbeddedMigrationsCache(t *testing.T) {
	t.Parallel()
	want, err := loadMigrationsFromFS(migrationsFS())
	if err != nil {
		t.Fatalf("loadMigrationsFromFS: %v", err)
	}
	if len(want) < lastNumberedMigration {
		t.Fatalf("got %d embedded migrations, want >= %d", len(want), lastNumberedMigration)
	}

	got1, err := loadEmbeddedMigrations()
	if err != nil {
		t.Fatalf("loadEmbeddedMigrations: %v", err)
	}
	if !reflect.DeepEqual(got1, want) {
		t.Fatalf("loadEmbeddedMigrations mismatch vs uncached load")
	}

	viaLoad, err := loadMigrations(migrationsFS())
	if err != nil {
		t.Fatalf("loadMigrations(migrationsFS()): %v", err)
	}
	if !reflect.DeepEqual(viaLoad, want) {
		t.Fatalf("loadMigrations(migrationsFS()) mismatch vs uncached load")
	}

	// Mutating the returned slice and any dependency slice must not corrupt the cache.
	got1[0].version = -1
	got1[0].name = "corrupted.sql"
	got1[0].sql = "SELECT 0;"
	got1[0].checksum = "deadbeef"
	for i := range got1 {
		if len(got1[i].requires) > 0 {
			got1[i].requires[0] = "corrupted_dep.sql"
		}
	}

	got2, err := loadEmbeddedMigrations()
	if err != nil {
		t.Fatalf("second loadEmbeddedMigrations: %v", err)
	}
	if !reflect.DeepEqual(got2, want) {
		t.Fatalf("mutating caller slice corrupted embedded migration cache")
	}

	// Verify cloneMigrations isolates non-empty requires slices even when no
	// embedded migration currently declares dependencies.
	orig := []migration{{version: 50, name: "a.sql", requires: []string{"0049_drop_unused_indexes.sql"}}}
	cloned := cloneMigrations(orig)
	cloned[0].requires[0] = "mutated.sql"
	if orig[0].requires[0] != "0049_drop_unused_indexes.sql" {
		t.Fatalf("cloneMigrations did not isolate requires slice: %v", orig[0].requires)
	}

	// Concurrent callers (including mutators) must stay deterministic and race-free.
	const workers = 16
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := range workers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			var (
				ms  []migration
				err error
			)
			if id%2 == 0 {
				ms, err = loadEmbeddedMigrations()
			} else {
				ms, err = loadMigrations(migrationsFS())
			}
			if err != nil {
				errs <- err
				return
			}
			if !reflect.DeepEqual(ms, want) {
				errs <- fmt.Errorf("worker %d: cached migrations diverged from baseline", id)
				return
			}
			ms[0].name = fmt.Sprintf("worker_%d.sql", id)
			for j := range ms {
				if len(ms[j].requires) > 0 {
					ms[j].requires[0] = fmt.Sprintf("worker_%d_dep.sql", id)
				}
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

func TestScratchTemplateSQLAndNaming(t *testing.T) {
	t.Parallel()
	if got := scratchTemplateName("artex_db", 4242); got != "artex_db_mig_tmpl_4242" {
		t.Fatalf("scratchTemplateName = %q, want artex_db_mig_tmpl_4242", got)
	}
	longBase := strings.Repeat("a", 80)
	gotLong := scratchTemplateName(longBase, 1234567)
	if len(gotLong) > 63 || !strings.HasSuffix(gotLong, "_mig_tmpl_1234567") {
		t.Fatalf("long scratchTemplateName = %q (len=%d)", gotLong, len(gotLong))
	}
	if got := dropDatabaseSQL(`my-db"name`); got != `DROP DATABASE IF EXISTS "my-db""name" WITH (FORCE)` {
		t.Fatalf("dropDatabaseSQL = %q", got)
	}
	if got := createDatabaseFromTemplateSQL(`dst-1`, `src"tmpl`); got != `CREATE DATABASE "dst-1" TEMPLATE "src""tmpl"` {
		t.Fatalf("createDatabaseFromTemplateSQL = %q", got)
	}
}

func TestScratchTemplateAvailabilityFailuresRetry(t *testing.T) {
	baseURL, err := url.Parse("postgres://postgres@127.0.0.1:5432/artex_test?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("open_error_stays_pending_and_recovers", func(t *testing.T) {
		var state scratchTemplateState
		errOpen := errors.New("driver open unavailable")
		var openCalls, pingCalls, closeCalls, initCalls, cloneCalls int

		ops := scratchTemplateOps{
			openAdmin: func(string) (*sql.DB, error) {
				openCalls++
				if openCalls == 1 {
					return nil, errOpen
				}
				return nil, nil
			},
			pingAdmin: func(*sql.DB) error {
				pingCalls++
				return nil
			},
			closeAdmin: func(*sql.DB) error {
				closeCalls++
				return nil
			},
			dropDB: func(*sql.DB, string) error { return nil },
			initTemplate: func(*sql.DB, string, string) error {
				initCalls++
				return nil
			},
			cloneDB: func(*sql.DB, string, string) error {
				cloneCalls++
				return nil
			},
		}

		_, err := state.clone(baseURL, "db1", ops)
		var skipErr *scratchSkipError
		if !errors.As(err, &skipErr) || !errors.Is(err, errOpen) {
			t.Fatalf("first clone err = %v, want *scratchSkipError wrapping %v", err, errOpen)
		}
		if state.inited || state.initErr != nil || state.tmplName != "" {
			t.Fatalf("availability open error mutated template state: inited=%v initErr=%v tmplName=%q", state.inited, state.initErr, state.tmplName)
		}
		if pingCalls != 0 || closeCalls != 0 || initCalls != 0 {
			t.Fatalf("unexpected calls after open error: ping=%d close=%d init=%d", pingCalls, closeCalls, initCalls)
		}

		if _, err := state.clone(baseURL, "db2", ops); err != nil {
			t.Fatalf("retry after open error failed: %v", err)
		}
		if !state.inited || openCalls != 2 || pingCalls != 1 || initCalls != 1 || cloneCalls != 1 {
			t.Fatalf("post-recovery state: inited=%v open=%d ping=%d init=%d clone=%d", state.inited, openCalls, pingCalls, initCalls, cloneCalls)
		}

		if _, err := state.clone(baseURL, "db3", ops); err != nil {
			t.Fatalf("third clone failed: %v", err)
		}
		if initCalls != 1 || cloneCalls != 2 {
			t.Fatalf("template should initialize once: init=%d clone=%d", initCalls, cloneCalls)
		}
	})

	t.Run("ping_error_stays_pending_closes_admin_and_recovers", func(t *testing.T) {
		var state scratchTemplateState
		errPing := errors.New("connection refused")
		var openCalls, pingCalls, closeCalls, initCalls, cloneCalls int
		failPing := true

		ops := scratchTemplateOps{
			openAdmin: func(string) (*sql.DB, error) {
				openCalls++
				return nil, nil
			},
			pingAdmin: func(*sql.DB) error {
				pingCalls++
				if failPing {
					return errPing
				}
				return nil
			},
			closeAdmin: func(*sql.DB) error {
				closeCalls++
				return nil
			},
			dropDB: func(*sql.DB, string) error { return nil },
			initTemplate: func(*sql.DB, string, string) error {
				initCalls++
				return nil
			},
			cloneDB: func(*sql.DB, string, string) error {
				cloneCalls++
				return nil
			},
		}

		_, err := state.clone(baseURL, "db1", ops)
		var skipErr *scratchSkipError
		if !errors.As(err, &skipErr) || !errors.Is(err, errPing) {
			t.Fatalf("first clone err = %v, want *scratchSkipError wrapping %v", err, errPing)
		}
		if closeCalls != 1 {
			t.Fatalf("admin close calls = %d, want 1", closeCalls)
		}
		if state.inited || state.initErr != nil || state.tmplName != "" {
			t.Fatalf("ping error cached state: inited=%v initErr=%v tmplName=%q", state.inited, state.initErr, state.tmplName)
		}
		if initCalls != 0 {
			t.Fatalf("initTemplate called %d times on ping error, want 0", initCalls)
		}

		failPing = false
		if _, err := state.clone(baseURL, "db2", ops); err != nil {
			t.Fatalf("retry after ping recovery failed: %v", err)
		}
		if !state.inited || openCalls != 2 || pingCalls != 2 || closeCalls != 1 || initCalls != 1 || cloneCalls != 1 {
			t.Fatalf("post-recovery state: inited=%v open=%d ping=%d close=%d init=%d clone=%d", state.inited, openCalls, pingCalls, closeCalls, initCalls, cloneCalls)
		}

		// A later transient ping failure after template creation still skips
		// cleanly without leaking admin or discarding the initialized template.
		failPing = true
		savedTmpl := state.tmplName
		_, err = state.clone(baseURL, "db3", ops)
		if !errors.As(err, &skipErr) || !errors.Is(err, errPing) {
			t.Fatalf("post-init transient ping err = %v, want *scratchSkipError wrapping %v", err, errPing)
		}
		if closeCalls != 2 || !state.inited || state.tmplName != savedTmpl {
			t.Fatalf("post-init transient ping state: close=%d inited=%v tmpl=%q (want %q)", closeCalls, state.inited, state.tmplName, savedTmpl)
		}

		failPing = false
		if _, err := state.clone(baseURL, "db4", ops); err != nil {
			t.Fatalf("clone after second recovery failed: %v", err)
		}
		if initCalls != 1 || cloneCalls != 2 {
			t.Fatalf("second recovery unexpectedly re-initialized template: init=%d clone=%d", initCalls, cloneCalls)
		}
	})

	t.Run("init_failure_closes_admin_and_cleans_partial_template", func(t *testing.T) {
		var state scratchTemplateState
		errInit := errors.New("migration syntax error")
		var openCalls, pingCalls, closeCalls, dropCalls int

		ops := scratchTemplateOps{
			openAdmin: func(string) (*sql.DB, error) {
				openCalls++
				return nil, nil
			},
			pingAdmin: func(*sql.DB) error {
				pingCalls++
				return nil
			},
			closeAdmin: func(*sql.DB) error {
				closeCalls++
				return nil
			},
			dropDB: func(*sql.DB, string) error {
				dropCalls++
				return nil
			},
			initTemplate: func(*sql.DB, string, string) error {
				return errInit
			},
			cloneDB: func(*sql.DB, string, string) error {
				t.Fatal("cloneDB should not run after initTemplate failure")
				return nil
			},
		}

		_, err := state.clone(baseURL, "db1", ops)
		var skipErr *scratchSkipError
		if errors.As(err, &skipErr) || !errors.Is(err, errInit) {
			t.Fatalf("init failure err = %v, want non-skip error wrapping %v", err, errInit)
		}
		if closeCalls != 1 || dropCalls != 2 || !state.inited || state.tmplName != "" || state.adminDSN != "" {
			t.Fatalf("init failure state: close=%d drop=%d inited=%v tmpl=%q adminDSN=%q", closeCalls, dropCalls, state.inited, state.tmplName, state.adminDSN)
		}

		_, err = state.clone(baseURL, "db2", ops)
		if !errors.Is(err, errInit) || openCalls != 1 || pingCalls != 1 {
			t.Fatalf("subsequent call after init failure: err=%v open=%d ping=%d", err, openCalls, pingCalls)
		}
	})

	t.Run("real_pgx_unreachable_endpoint_retries_each_call", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				_ = conn.Close()
			}
		}()
		t.Cleanup(func() {
			_ = ln.Close()
			wg.Wait()
		})

		unreachableURL, err := url.Parse("postgres://postgres@" + ln.Addr().String() + "/artex_test?sslmode=disable&connect_timeout=1")
		if err != nil {
			t.Fatal(err)
		}

		var state scratchTemplateState
		var pingCalls int
		ops := defaultScratchTemplateOps
		ops.pingAdmin = func(admin *sql.DB) error {
			pingCalls++
			return defaultScratchTemplateOps.pingAdmin(admin)
		}

		for attempt := 1; attempt <= 2; attempt++ {
			_, err := state.clone(unreachableURL, fmt.Sprintf("retry_%d", attempt), ops)
			var skipErr *scratchSkipError
			if !errors.As(err, &skipErr) {
				t.Fatalf("attempt %d: err = %v, want *scratchSkipError", attempt, err)
			}
			if state.inited {
				t.Fatalf("attempt %d: state.inited = true after unreachable PG, want false", attempt)
			}
			if pingCalls != attempt {
				t.Fatalf("attempt %d: pingCalls = %d, want %d", attempt, pingCalls, attempt)
			}
		}
	})
}

func TestOpenScratchMigratedDBIsolation(t *testing.T) {
	t.Parallel()
	// Skip up front if PG is unavailable before spawning parallel subtests.
	d0 := openScratchMigratedDB(t, "tmpl_iso_check")
	assertEmbeddedApplied(t, d0)

	for _, suffix := range []string{"tmpl_par_1", "tmpl_par_2"} {
		t.Run(suffix, func(t *testing.T) {
			t.Parallel()
			d := openScratchMigratedDB(t, suffix)
			assertEmbeddedApplied(t, d)
			if _, err := d.CreateTask("task-"+suffix, "goal", nil, 0, 0); err != nil {
				t.Fatalf("CreateTask(%s): %v", suffix, err)
			}
			var n int
			if err := d.QueryRow(`SELECT count(*) FROM tasks`).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n != 1 {
				t.Fatalf("%s: tasks count = %d, want 1 (clones must be isolated)", suffix, n)
			}
		})
	}
}

func TestUniqueScratchDBName(t *testing.T) {
	t.Parallel()
	seen := make(map[string]struct{}, 32)
	longBase := strings.Repeat("a", 80)
	longSuffix := strings.Repeat("s", 70)
	for _, tc := range []struct{ base, suffix string }{
		{"artex_db", "named"},
		{"artex_db", "named"},
		{longBase, "operator_company_lock_order"},
		{longBase, "operator_company_lock_order"},
		{"artex_db", longSuffix},
		{"artex_db", longSuffix},
	} {
		name := uniqueScratchDBName(tc.base, tc.suffix)
		if len(name) == 0 || len(name) > 63 {
			t.Fatalf("uniqueScratchDBName(%q, %q) = %q (len=%d), want 1..63", tc.base, tc.suffix, name, len(name))
		}
		if _, dup := seen[name]; dup {
			t.Fatalf("duplicate scratch DB name %q", name)
		}
		seen[name] = struct{}{}
	}
}

func TestScratchSlotLimiter(t *testing.T) {
	t.Parallel()

	t.Run("enforces_limit_across_parallel_siblings", func(t *testing.T) {
		t.Parallel()
		lim := newScratchSlotLimiter(2)
		var active, maxSeen atomic.Int32
		t.Run("workers", func(t *testing.T) {
			for i := range 6 {
				t.Run(fmt.Sprintf("w%d", i), func(t *testing.T) {
					t.Parallel()
					lim.acquire(t)
					cur := active.Add(1)
					defer active.Add(-1)
					for {
						prev := maxSeen.Load()
						if cur <= prev || maxSeen.CompareAndSwap(prev, cur) {
							break
						}
					}
					time.Sleep(10 * time.Millisecond)
				})
			}
		})
		if got := maxSeen.Load(); got > 2 {
			t.Fatalf("max concurrent scratch slots = %d, want <= 2", got)
		}
		lim.mu.Lock()
		inUse, holders := lim.inUse, len(lim.holders)
		lim.mu.Unlock()
		if inUse != 0 || holders != 0 {
			t.Fatalf("leaked scratch slots: inUse=%d holders=%d", inUse, holders)
		}
	})

	t.Run("reentrant_same_test_and_subtests_no_deadlock", func(t *testing.T) {
		t.Parallel()
		lim := newScratchSlotLimiter(1)
		t.Run("parent", func(t *testing.T) {
			lim.acquire(t)
			// Second acquire in the same test reuses the slot.
			lim.acquire(t)
			for _, sub := range []string{"child1", "child2"} {
				t.Run(sub, func(t *testing.T) {
					t.Parallel()
					lim.acquire(t)
				})
			}
		})
		lim.mu.Lock()
		inUse, holders := lim.inUse, len(lim.holders)
		lim.mu.Unlock()
		if inUse != 0 || holders != 0 {
			t.Fatalf("leaked scratch slots after reentrant test: inUse=%d holders=%d", inUse, holders)
		}
	})
}
