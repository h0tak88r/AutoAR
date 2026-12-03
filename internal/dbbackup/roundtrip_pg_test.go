package dbbackup

// End-to-end check against a REAL Postgres with the REAL pg_dump / pg_restore:
// what the fake-tool unit tests cannot prove.
//
//	AUTOAR_TEST_PG_URL=postgresql://user:pw@host:5432/scratchdb?sslmode=disable \
//	    go test ./internal/dbbackup/ -run RealPostgres -v
//
// The database must be a scratch one, and pg_dump/pg_restore (>= the server's
// major version) must be on PATH. Skipped otherwise, like the repo's other
// AUTOAR_TEST_PG_URL contract tests.

import (
	"context"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestRealPostgresRoundTrip(t *testing.T) {
	url := os.Getenv("AUTOAR_TEST_PG_URL")
	if url == "" {
		t.Skip("set AUTOAR_TEST_PG_URL to a scratch Postgres to run this test")
	}
	for _, tool := range []string{"pg_dump", "pg_restore"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not on PATH", tool)
		}
	}
	t.Setenv("DB_TYPE", "postgresql")
	t.Setenv("DB_HOST", url)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer conn.Close(ctx)

	mustExec := func(q string) {
		t.Helper()
		if _, err := conn.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	snapshot := func() string {
		t.Helper()
		var s string
		if err := conn.QueryRow(ctx, `SELECT COALESCE(string_agg(id::text||'='||v, ',' ORDER BY id), '') FROM dbbackup_rt`).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}

	mustExec(`DROP TABLE IF EXISTS dbbackup_rt`)
	mustExec(`CREATE TABLE dbbackup_rt (id int PRIMARY KEY, v text NOT NULL)`)
	mustExec(`INSERT INTO dbbackup_rt VALUES (1,'alpha'),(2,'bravo'),(3,'charlie')`)
	defer conn.Exec(context.Background(), `DROP TABLE IF EXISTS dbbackup_rt`)
	const original = "1=alpha,2=bravo,3=charlie"
	if got := snapshot(); got != original {
		t.Fatalf("setup: %q", got)
	}

	store := newMemStore()
	svc := &Service{
		Store:    store,
		Tools:    pgTools{},
		Database: "roundtrip",
		Version:  "test",
		Counts:   func() (Counts, error) { return Counts{}, nil },
	}

	m, err := svc.BackupNow(ctx)
	if err != nil {
		t.Fatalf("BackupNow with the real pg_dump: %v", err)
	}
	if m.SizeBytes == 0 {
		t.Fatal("real dump is empty")
	}

	// Damage the live data, then restore.
	mustExec(`UPDATE dbbackup_rt SET v = 'corrupted'`)
	mustExec(`DELETE FROM dbbackup_rt WHERE id = 1`)
	if got := snapshot(); got == original {
		t.Fatal("test bug: damage did not change the data")
	}
	if err := svc.Restore(ctx, m.Key); err != nil {
		t.Fatalf("Restore with the real pg_restore: %v", err)
	}
	if got := snapshot(); got != original {
		t.Fatalf("after restore = %q, want %q", got, original)
	}

	// A bad dump must fail AND leave the data exactly as it was (single transaction).
	mustExec(`UPDATE dbbackup_rt SET v = 'precious'`)
	bad := "autoar-db/roundtrip/29990101T000000Z.dump"
	store.objs[bad] = []byte("this is not a pg_dump archive")
	if err := svc.Restore(ctx, bad); err == nil {
		t.Fatal("restoring garbage must fail")
	}
	if got := snapshot(); got != "1=precious,2=precious,3=precious" {
		t.Fatalf("a failed restore altered the database: %q", got)
	}
}
