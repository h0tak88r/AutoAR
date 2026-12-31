package db

import (
	"io/fs"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

func TestNamedMigrationOrder(t *testing.T) {
	t.Parallel()
	files := fstest.MapFS{
		"0001_first.sql": {Data: []byte("SELECT 1;")},
		"add_note.sql":   {Data: []byte("-- depends-on: users\n-- depends-on: groups\nSELECT 2;")},
		"groups.sql":     {Data: []byte("-- group table\r\n-- depends-on: users\r\nSELECT 3;")},
		"users.sql":      {Data: []byte("SELECT 4;")},
		"accounts.sql":   {Data: []byte("SELECT 5;")},
	}
	ms, err := loadMigrations(files)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, m := range ms {
		got = append(got, m.name)
	}
	if !slices.Equal(got, []string{"0001_first.sql", "accounts.sql", "users.sql", "groups.sql", "add_note.sql"}) {
		t.Fatalf("order = %v", got)
	}
}

func TestNamedMigrationValidation(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, body, want string }{
		{"0000_next.sql", "SELECT 1;", "0000"},
		{"bad-name.sql", "SELECT 1;", "bad-name"},
		{"missing.sql", "-- depends-on: absent\nSELECT 1;", "absent"},
		{"empty.sql", "-- depends-on:\nSELECT 1;", "depends-on"},
		{"typo.sql", "-- depends-on users\nSELECT 1;", "depends-on"},
		{"late.sql", "SET LOCAL statement_timeout = 0;\n-- depends-on: users", "depends-on"},
		{"after_body.sql", "SELECT $q$-- depends-on: data$q$;\n-- depends-on: users", "depends-on"},
		{"after_escape.sql", "SELECT E'first'\n'it\\'s';\n-- depends-on: users\nSELECT 'next';", "depends-on"},
		{"between.sql", "SELECT E'first'\n-- depends-on: users\n'second';", "depends-on"},
		{"self.sql", "-- depends-on: self\nSELECT 1;", "cycle"},
		{"loop.sql", "-- depends-on: other\nSELECT 1;", "cycle"},
	} {
		files := fstest.MapFS{tc.name: {Data: []byte(tc.body)}}
		if tc.name == "loop.sql" {
			files["other.sql"] = &fstest.MapFile{Data: []byte("-- depends-on: loop\nSELECT 2;")}
		}
		if _, err := loadMigrations(files); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want error containing %q", tc.name, err, tc.want)
		}
	}
}

func TestNamedMigrationDependencyComments(t *testing.T) {
	t.Parallel()
	for _, body := range []string{
		"SELECT 'it''s\n-- depends-on: data\n';",
		"SELECT E'it\\'s\n-- depends-on: data\n';",
		"SELECT E'first' -- continued\n'it\\'s\n-- depends-on: data\n';",
		"SELECT 1 AS \"a\n-- depends-on: data\n\";",
		"DO $$ BEGIN\n-- depends-on: data\nEND $$;",
		"SELECT $body$\n-- depends-on: data\n$body$;",
		"/* nested /* comment */\n-- depends-on: data\n*/ SELECT 1;",
	} {
		deps, err := migrationDependencies("-- depends-on: users\n" + body)
		if err != nil || !slices.Equal(deps, []string{"users.sql"}) {
			t.Errorf("%q: dependencies %v, error %v", body, deps, err)
		}
	}
}

func TestNamedMigrationStringSyntax(t *testing.T) {
	t.Parallel()
	files := numberedFiles(t)
	d, err := openWithMigrations(scratchDSN(t, "strings"), files)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ctx := t.Context()
	conn, err := d.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var version int
	if err := conn.QueryRowContext(ctx, "SHOW server_version_num").Scan(&version); err != nil {
		t.Fatal(err)
	}
	session := "on"
	if version < 190000 { // PostgreSQL 19 always uses standard strings.
		session = "off"
		if _, err := conn.ExecContext(ctx, "SET standard_conforming_strings = off"); err != nil {
			t.Fatal(err)
		}
	}
	files["0050_legacy.sql"] = &fstest.MapFile{Data: []byte(`CREATE TEMP TABLE legacy_mode AS
		SELECT current_setting('standard_conforming_strings') AS mode`)}
	files["strings.sql"] = &fstest.MapFile{Data: []byte(`-- depends-on: 0050_legacy
		CREATE TEMP TABLE strings AS SELECT '\n' AS plain, E'\n' AS escaped`)}
	if err := applyMigrations(ctx, conn, files); err != nil {
		t.Fatal(err)
	}
	var before, after, plain, escaped string
	if err := conn.QueryRowContext(ctx, `SELECT mode, current_setting('standard_conforming_strings'),
		plain, escaped FROM legacy_mode, strings`).Scan(&before, &after, &plain, &escaped); err != nil {
		t.Fatal(err)
	}
	if before != session || after != session || plain != `\n` || escaped != "\n" {
		t.Fatalf("before=%q after=%q plain=%q escaped=%q", before, after, plain, escaped)
	}
}

// Use the real numbered files so upgrades exercise the published checksums.
func numberedFiles(t *testing.T) fstest.MapFS {
	t.Helper()
	files := fstest.MapFS{}
	names, err := fs.Glob(migrationsFS(), "00[0-4][0-9]_*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		b, err := fs.ReadFile(migrationsFS(), name)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = &fstest.MapFile{Data: b}
	}
	return files
}

func TestNamedMigrationMergeOrders(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ a, z, first string }{
		{"accounts.sql", "zones.sql", ""},
		{"accounts.sql", "zones.sql", "accounts.sql"},
		{"accounts.sql", "zones.sql", "zones.sql"},
		{"0050_accounts.sql", "0050_zones.sql", "0050_zones.sql"},
	} {
		a, z, first := tc.a, tc.z, tc.first
		t.Run("first_"+first, func(t *testing.T) {
			t.Parallel()
			dsn := scratchDSN(t, "named")
			files := numberedFiles(t)
			open := func() *DB {
				t.Helper()
				d, err := openWithMigrations(dsn, files)
				if err != nil {
					t.Fatal(err)
				}
				return d
			}
			changes := fstest.MapFS{
				a: {Data: []byte("CREATE TABLE probe_a (id int);")},
				z: {Data: []byte("CREATE TABLE probe_z (id int);")},
			}
			var before []appliedMigration
			if first != "" {
				d := open()
				legacy := readApplied(t, d)
				d.Close()
				files[first] = changes[first]
				d = open()
				before = readApplied(t, d)
				d.Close()
				if len(legacy) != 49 || len(before) != 50 || !slices.Equal(before[:49], legacy) || before[49].name != first {
					t.Fatal("upgrade changed numbered history or missed the first branch")
				}
			}
			files[a], files[z] = changes[a], changes[z]
			files["combined.sql"] = &fstest.MapFile{Data: []byte("-- depends-on: " + strings.TrimSuffix(a, ".sql") +
				"\n-- depends-on: " + strings.TrimSuffix(z, ".sql") + "\nCREATE VIEW probe_both AS SELECT a.id FROM probe_a a, probe_z z;")}
			d := open()
			after := readApplied(t, d)
			d.Close()
			if first == z {
				a, z = z, a
			}
			if len(after) != 52 || !slices.Equal(after[:len(before)], before) ||
				after[49].name != a || after[50].name != z || after[51].name != "combined.sql" {
				t.Fatal("merged files changed history or ran before their prerequisites")
			}
			d = open()
			defer d.Close()
			if !slices.Equal(readApplied(t, d), after) {
				t.Fatal("reopening changed migration history")
			}
		})
	}
}

func TestNamedMigrationRejectsInvalidHistory(t *testing.T) {
	t.Parallel()
	files := numberedFiles(t)
	files["parent.sql"] = &fstest.MapFile{Data: []byte("SELECT 1;")}
	files["child.sql"] = &fstest.MapFile{Data: []byte("-- depends-on: parent\nSELECT 2;")}
	files["pending.sql"] = probeMigration
	plan, err := loadMigrations(files)
	if err != nil {
		t.Fatal(err)
	}
	parent, child := plan[49], plan[50]
	for _, tc := range []struct {
		name string
		rows []migration
		want string
	}{
		{"renamed", []migration{{version: 50, name: "old.sql"}}, "missing"},
		{"checksum", []migration{{version: 50, name: "parent.sql", checksum: "edited"}}, "checksum"},
		{"duplicate", []migration{parent, {version: 51, name: "parent.sql", checksum: parent.checksum}}, "invalid"},
		{"gap", []migration{child}, "invalid"},
		{"reversed", []migration{{version: 50, name: "child.sql", checksum: child.checksum}}, "before"},
	} {
		history := append(slices.Clone(plan[:49]), tc.rows...)
		if pending, err := pendingMigrations(plan, history); err == nil || !strings.Contains(err.Error(), tc.want) || len(pending) != 0 {
			t.Errorf("%s: got %d pending, %v", tc.name, len(pending), err)
		}
	}
	if _, err := pendingMigrations(plan[1:], nil); err == nil {
		t.Error("accepted a named migration without the full numbered prefix")
	}
}

func TestNamedMigrationRollbackAndConcurrentRetry(t *testing.T) {
	t.Parallel()
	dsn := scratchDSN(t, "named_retry")
	files := numberedFiles(t)
	files["probe.sql"] = probeMigration
	files["child.sql"] = &fstest.MapFile{Data: []byte("-- depends-on: probe\nCREATE TABLE retry_probe(id int); SELECT 1/0;")}
	if d, err := openWithMigrations(dsn, files); err == nil {
		d.Close()
		t.Fatal("expected broken migration to fail")
	} else if !strings.Contains(err.Error(), "child.sql") {
		t.Fatal(err)
	}
	// Both CREATE TABLEs would fail on replay. The parent must be skipped,
	// and the failed child must leave neither a table nor a history row.
	files["child.sql"] = &fstest.MapFile{Data: []byte("-- depends-on: probe\nCREATE TABLE retry_probe(id int);")}
	results := make(chan error, 2)
	for range 2 {
		go func() {
			d, err := openWithMigrations(dsn, files)
			if err == nil {
				d.Close()
			}
			results <- err
		}()
	}
	for range 2 {
		if err := <-results; err != nil {
			t.Error(err)
		}
	}
	d, err := openWithMigrations(dsn, files)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	rows := readApplied(t, d)
	if len(rows) != 51 || rows[49].name != "probe.sql" || rows[50].name != "child.sql" || rows[50].version != 51 {
		t.Fatal("retry did not commit the child exactly once after the parent")
	}
}

func TestNamedMigrationPreservesSparseNumberedHistory(t *testing.T) {
	t.Parallel()
	dsn := scratchDSN(t, "sparse")
	files := numberedFiles(t)
	// Older loaders treated all comments in numbered files as ordinary SQL.
	files["0056_probe.sql"] = &fstest.MapFile{Data: []byte("-- depends-on: absent\nCREATE TABLE legacy_probe(id int);")}
	d, err := openWithMigrations(dsn, files)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	// An old binary recorded the literal number even if it skipped 0050..0055.
	if _, err := d.Exec("UPDATE schema_migrations SET version=56 WHERE name='0056_probe.sql'"); err != nil {
		t.Fatal(err)
	}
	before := readApplied(t, d)
	files["next.sql"] = &fstest.MapFile{Data: []byte("-- depends-on: 0056_probe\nCREATE TABLE after_gap(id int);")}
	for range 2 {
		opened, err := openWithMigrations(dsn, files)
		if err != nil {
			t.Fatal(err)
		}
		opened.Close()
		got := readApplied(t, d)
		if len(got) != 51 || !slices.Equal(got[:50], before) || got[50].name != "next.sql" || got[50].version != 57 {
			t.Fatal("sparse history was rewritten or reused")
		}
	}
}
