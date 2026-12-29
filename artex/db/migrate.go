package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/hex"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// Versioned migrations, applied by Open after schema.sql (rules in the package
// comment, db.go).
//
//go:embed migrations/*.sql
var embeddedMigrationFiles embed.FS

// Original migrations for the LLM records and usage tables.
const (
	llmRecordsMigration = "0001_llm_records.sql"
	llmUsageMigration   = "0002_llm_usage.sql"
)

// embeddedMigrationsFS wraps the immutable embedded migrations directory so
// loadMigrations can recognize it and reuse the parsed/checksummed plan while
// preserving fs.ReadDirFS and fs.ReadFileFS fast paths.
type embeddedMigrationsFS struct {
	fs.FS
}

func (e embeddedMigrationsFS) ReadDir(name string) ([]fs.DirEntry, error) {
	return fs.ReadDir(e.FS, name)
}

func (e embeddedMigrationsFS) ReadFile(name string) ([]byte, error) {
	return fs.ReadFile(e.FS, name)
}

var (
	embeddedMigrationsFSOnce sync.Once
	embeddedMigrationsSub    embeddedMigrationsFS

	embeddedMigrationsOnce sync.Once
	embeddedMigrations     []migration
	embeddedMigrationsErr  error
)

// migrationsFS is rooted at the embedded migrations directory.
func migrationsFS() fs.FS {
	embeddedMigrationsFSOnce.Do(func() {
		sub, err := fs.Sub(embeddedMigrationFiles, "migrations")
		if err != nil {
			panic(err) // the embed pattern guarantees the directory exists
		}
		embeddedMigrationsSub = embeddedMigrationsFS{FS: sub}
	})
	return embeddedMigrationsSub
}

// loadEmbeddedMigrations reads, hashes, and orders the immutable embedded
// migration files once per process, returning an isolated copy so callers
// cannot mutate the cached slice or any migration's dependency list.
func loadEmbeddedMigrations() ([]migration, error) {
	embeddedMigrationsOnce.Do(func() {
		embeddedMigrations, embeddedMigrationsErr = loadMigrationsFromFS(migrationsFS())
	})
	if embeddedMigrationsErr != nil {
		return nil, embeddedMigrationsErr
	}
	return cloneMigrations(embeddedMigrations), nil
}

func cloneMigrations(src []migration) []migration {
	out := make([]migration, len(src))
	for i, m := range src {
		if len(m.requires) > 0 {
			m.requires = slices.Clone(m.requires)
		}
		out[i] = m
	}
	return out
}

const schemaMigrationsTable = `
CREATE TABLE IF NOT EXISTS schema_migrations (
    version    INTEGER PRIMARY KEY,
    name       TEXT,
    checksum   TEXT,
    applied_at TIMESTAMPTZ DEFAULT now()
);
`

// Versions through this boundary are permanent file identities. Later
// versions record the local execution order and may differ between databases.
const lastNumberedMigration = 49

// Keep accepting numbered filenames from in-flight branches. Beyond 0049
// the entire filename is the identity, even when two branches chose 0050.
var migrationNameRE = regexp.MustCompile(`^(?:([0-9]{4})_[a-z0-9_]+|[a-z][a-z0-9_]*)\.sql$`)

type migration struct {
	version    int
	name       string
	sql        string
	checksum   string
	requires   []string
	unnumbered bool
}

// loadMigrations computes a fresh-install plan before running any migration.
// fs.ReadDir supplies both numbered order and a stable tie break for names.
func loadMigrations(fsys fs.FS) ([]migration, error) {
	if _, ok := fsys.(embeddedMigrationsFS); ok {
		return loadEmbeddedMigrations()
	}
	return loadMigrationsFromFS(fsys)
}

func loadMigrationsFromFS(fsys fs.FS) ([]migration, error) {
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, fmt.Errorf("read migrations: %w", err)
	}
	var ordered, named []migration
	seen := map[int]string{}
	for _, e := range entries {
		if e.IsDir() || path.Ext(e.Name()) != ".sql" {
			continue
		}
		match := migrationNameRE.FindStringSubmatch(e.Name())
		if match == nil || match[1] == "0000" {
			return nil, fmt.Errorf("invalid migration name %s: use lower_case.sql", e.Name())
		}
		content, err := fs.ReadFile(fsys, e.Name())
		if err != nil {
			return nil, fmt.Errorf("read migration %s: %w", e.Name(), err)
		}
		sum := sha256.Sum256(content)
		m := migration{name: e.Name(), sql: string(content), checksum: hex.EncodeToString(sum[:])}
		if match[1] != "" {
			m.version, _ = strconv.Atoi(match[1])
		}
		if m.version > 0 && m.version <= lastNumberedMigration {
			if prev, dup := seen[m.version]; dup {
				return nil, fmt.Errorf("migration version %04d is used by both %s and %s", m.version, prev, m.name)
			}
			seen[m.version] = m.name
			ordered = append(ordered, m)
			continue
		}
		// Numbered files may already be published. Their comments never
		// declared dependencies, even above the fixed version boundary.
		if match[1] == "" {
			m.unnumbered = true
			m.requires, err = migrationDependencies(m.sql)
			if err != nil {
				return nil, fmt.Errorf("migration %s: %w", m.name, err)
			}
		}
		named = append(named, m)
	}
	return orderMigrations(ordered, named)
}

// Only SQL line comments can declare dependencies. Skip string literals,
// quoted identifiers and comments as units. Match bare identifiers too,
// since a dollar sign inside one cannot start a dollar-quoted body.
const identStart = `[a-z_\x80-\x{10ffff}]`

var (
	migrationToken = regexp.MustCompile(`(?i)--[^\r\n]*|/\*|e'|'|"(?:[^"]|"")*"|` +
		`\$(?:` + identStart + `[a-z0-9_\x80-\x{10ffff}]*)?\$|` + identStart + `[a-z0-9_$\x80-\x{10ffff}]*`)
	plainStringEnd   = regexp.MustCompile(`^(?:[^']|'')*'`)
	escapedStringEnd = regexp.MustCompile(`(?s)^(?:[^'\\]|\\.|'')*'`)
	blockCommentEdge = regexp.MustCompile(`/\*|\*/`)
)

// Reserve -- depends-on: for the initial block of line comments. A misplaced
// declaration must never silently turn a dependency into an independent file.
func migrationDependencies(sql string) ([]string, error) {
	if !strings.Contains(sql, "depends-on") {
		return nil, nil
	}
	var deps []string
	header, escaped := true, false
	for {
		loc := migrationToken.FindStringIndex(sql)
		if loc == nil {
			return deps, nil
		}
		token := sql[loc[0]:loc[1]]
		space := strings.TrimSpace(sql[:loc[0]]) == ""
		sql = sql[loc[1]:]
		comment, isComment := strings.CutPrefix(token, "--")
		header = header && space && isComment
		// PostgreSQL continues an E-string across newline whitespace and
		// line comments. The comments themselves still need validation.
		escaped = escaped && space && (isComment || token == "'")
		switch {
		case token == "'" || token == "e'" || token == "E'":
			escaped = escaped || token != "'"
			end := plainStringEnd
			if escaped {
				end = escapedStringEnd
			}
			match := end.FindStringIndex(sql)
			if match == nil {
				return nil, fmt.Errorf("unterminated string")
			}
			sql = sql[match[1]:]
			continue
		case token == "/*":
			for depth := 1; depth > 0; {
				edge := blockCommentEdge.FindStringIndex(sql)
				if edge == nil {
					return nil, fmt.Errorf("unterminated block comment")
				}
				if sql[edge[0]] == '/' {
					depth++
				} else {
					depth--
				}
				sql = sql[edge[1]:]
			}
			continue
		case token[0] == '$':
			var found bool
			_, sql, found = strings.Cut(sql, token)
			if !found {
				return nil, fmt.Errorf("unterminated dollar quote %s", token)
			}
			continue
		case !isComment:
			continue
		}
		comment = strings.TrimSpace(comment)
		if !strings.HasPrefix(comment, "depends-on") {
			continue
		}
		id, ok := strings.CutPrefix(comment, "depends-on:")
		dep := strings.TrimSpace(id) + ".sql"
		if !header || !ok || !migrationNameRE.MatchString(dep) {
			return nil, fmt.Errorf("expected -- depends-on: name at the top of the file, got %q", token)
		}
		deps = append(deps, dep)
	}
}

func orderMigrations(ordered, named []migration) ([]migration, error) {
	done := make(map[string]bool, len(ordered)+len(named))
	for _, m := range ordered {
		done[m.name] = true
	}
	for _, m := range named {
		done[m.name] = false
	}
	for version := lastNumberedMigration + 1; len(named) > 0; version++ {
		next := -1
		for i, m := range named {
			ready := true
			for _, dep := range m.requires {
				applied, exists := done[dep]
				if !exists {
					return nil, fmt.Errorf("migration %s depends on missing %s", m.name, dep)
				}
				ready = ready && applied
			}
			if ready {
				next = i
				break
			}
		}
		if next < 0 {
			return nil, fmt.Errorf("migration dependency cycle blocks %s", named[0].name)
		}
		m := named[next]
		done[m.name] = true
		m.version = version
		ordered = append(ordered, m)
		named = append(named[:next], named[next+1:]...)
	}
	return ordered, nil
}

// applyMigrations brings the database up to the migrations in fsys. conn must
// be the connection that holds the schema advisory lock (see Open); every
// statement runs on it, so nothing here waits on that lock again.
//
// It fails closed before applying anything when the database records a version
// this binary does not ship, or an applied migration whose name or checksum
// differs from the file, or the recorded order violates a dependency.
// Each migration and its history row commit together. A failure rolls that
// one back and stops, leaving earlier migrations applied.
func applyMigrations(ctx context.Context, conn *sql.Conn, fsys fs.FS) error {
	var (
		migrations []migration
		err        error
	)
	if fsys == nil {
		migrations, err = loadEmbeddedMigrations()
	} else {
		migrations, err = loadMigrations(fsys)
	}
	if err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, schemaMigrationsTable); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}

	rows, err := conn.QueryContext(ctx, `SELECT version, COALESCE(name,''), COALESCE(checksum,'') FROM schema_migrations ORDER BY version`)
	if err != nil {
		return fmt.Errorf("read schema_migrations: %w", err)
	}
	defer rows.Close()
	var history []migration
	for rows.Next() {
		var r migration
		if err := rows.Scan(&r.version, &r.name, &r.checksum); err != nil {
			return fmt.Errorf("read schema_migrations: %w", err)
		}
		history = append(history, r)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read schema_migrations: %w", err)
	}

	pending, err := pendingMigrations(migrations, history)
	if err != nil {
		return err
	}
	for _, m := range pending {
		if err := applyMigration(ctx, conn, m); err != nil {
			return fmt.Errorf("migration %04d (%s): %w", m.version, m.name, err)
		}
	}
	return nil
}

// Validate the entire history before assigning any new versions. A later
// release can introduce an independent file that sorts before an applied one.
func pendingMigrations(plan, history []migration) ([]migration, error) {
	numbered := map[int]migration{}
	named := map[string]migration{}
	for _, m := range plan {
		if m.version <= lastNumberedMigration {
			numbered[m.version] = m
		} else {
			named[m.name] = m
		}
	}
	if len(named) > 0 && len(numbered) != lastNumberedMigration {
		return nil, fmt.Errorf("named migrations require all numbered migrations through %04d", lastNumberedMigration)
	}
	applied := map[string]bool{}
	var last migration
	legacyOrder := true
	for _, r := range history {
		m, ok := numbered[r.version]
		if r.version > lastNumberedMigration {
			// Older builds could apply sparse numbers (e.g. 0049 then 0056).
			// Only the original numbered prefix can have such gaps.
			legacyOrder = legacyOrder && strings.HasPrefix(r.name, fmt.Sprintf("%04d_", r.version))
			if applied[r.name] || (!legacyOrder && r.version != last.version+1) {
				return nil, fmt.Errorf("invalid migration history at %04d (%s)", r.version, r.name)
			}
			m, ok = named[r.name]
		}
		if !ok {
			return nil, fmt.Errorf("migration %04d (%s) is applied in the database but missing from this binary", r.version, r.name)
		}
		if r.name != m.name {
			return nil, fmt.Errorf("migration %04d: database records file %s but this binary has %s", r.version, r.name, m.name)
		}
		if r.checksum != m.checksum {
			return nil, fmt.Errorf("migration %04d (%s): checksum changed since it was applied (database %s, file %s); published migrations must not be edited", r.version, r.name, r.checksum, m.checksum)
		}
		for _, dep := range m.requires {
			if !applied[dep] {
				return nil, fmt.Errorf("migration %s was applied before %s", m.name, dep)
			}
		}
		applied[m.name] = true
		last = r
	}
	var pending []migration
	next := max(last.version, lastNumberedMigration)
	for _, m := range plan {
		if applied[m.name] {
			continue
		}
		if m.version > lastNumberedMigration {
			next++
			m.version = next
		} else if m.version < last.version {
			return nil, fmt.Errorf("migration %s (%04d) is older than the applied migration %s (%04d); migrations must be appended, never inserted",
				m.name, m.version, last.name, last.version)
		}
		pending = append(pending, m)
	}
	return pending, nil
}

func applyMigration(ctx context.Context, conn *sql.Conn, m migration) error {
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	if m.unnumbered {
		// Match migrationDependencies even on legacy sessions. Send SET
		// separately so it takes effect before PostgreSQL parses the file.
		if _, err := tx.ExecContext(ctx, "SET LOCAL standard_conforming_strings = on"); err != nil {
			return err
		}
	}
	// No args: pgx sends it over the simple protocol, which allows several statements.
	if _, err := tx.ExecContext(ctx, m.sql); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(version, name, checksum) VALUES ($1, $2, $3)`, m.version, m.name, m.checksum); err != nil {
		return fmt.Errorf("record: %w", err)
	}
	return tx.Commit()
}

// execEmbeddedMigration re-runs an idempotent migration without changing its record.
func (d *DB) execEmbeddedMigration(name string) error {
	content, err := fs.ReadFile(migrationsFS(), name)
	if err != nil {
		return err
	}
	return d.execSchemaDDL(string(content))
}

// execSchemaDDL runs on-demand setup in its own transaction under the schema
// lock. Never call it from Open while the same lock is held on another connection.
func (d *DB) execSchemaDDL(ddl string) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return err
	}
	if _, err := tx.Exec(ddl); err != nil {
		return err
	}
	return tx.Commit()
}
