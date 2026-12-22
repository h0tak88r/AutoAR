package dbbackup

import (
	"context"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// The two databases of one job against a real server: each backup goes back
// into the database it came from. AUTOAR_TEST_PG_URL and
// AUTOAR_TEST_HUNT_PG_URL name two scratch databases; see roundtrip_pg_test.go.
func TestRealPostgresRoundTripOfBothDatabases(t *testing.T) {
	mainURL, huntURL := os.Getenv("AUTOAR_TEST_PG_URL"), os.Getenv("AUTOAR_TEST_HUNT_PG_URL")
	if mainURL == "" || huntURL == "" {
		t.Skip("set AUTOAR_TEST_PG_URL and AUTOAR_TEST_HUNT_PG_URL to two scratch databases to run this test")
	}
	for _, tool := range []string{"pg_dump", "pg_restore"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not on PATH", tool)
		}
	}
	t.Setenv("DB_TYPE", "postgresql")
	t.Setenv("DB_HOST", mainURL)
	t.Setenv(HuntDSNEnv, huntURL)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	open := func(url string) *pgx.Conn {
		t.Helper()
		c, err := pgx.Connect(ctx, url)
		if err != nil {
			t.Fatalf("connect: %v", err)
		}
		t.Cleanup(func() {
			_, _ = c.Exec(context.Background(), `DROP TABLE IF EXISTS dbbackup_pair`)
			_ = c.Close(context.Background())
		})
		return c
	}
	set := func(c *pgx.Conn, v string) {
		t.Helper()
		if _, err := c.Exec(ctx, `DROP TABLE IF EXISTS dbbackup_pair`); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Exec(ctx, `CREATE TABLE dbbackup_pair AS SELECT '`+v+`'::text AS v`); err != nil {
			t.Fatal(err)
		}
	}
	want := func(c *pgx.Conn, v string) {
		t.Helper()
		var got string
		if err := c.QueryRow(ctx, `SELECT v FROM dbbackup_pair`).Scan(&got); err != nil || got != v {
			t.Fatalf("got %q (%v), want %q", got, err, v)
		}
	}
	mainDB, huntDB := open(mainURL), open(huntURL)
	set(mainDB, "autoar")
	set(huntDB, "engine")

	svc := &Service{Store: newMemStore(), Tools: pgTools{}, Database: "pair", Version: "test"}
	svc.addHunt()
	m, err := svc.BackupNow(ctx)
	if err != nil || m.Hunt == nil {
		t.Fatalf("backup: %+v, %v", m, err)
	}
	set(mainDB, "changed")
	set(huntDB, "changed")
	if err := svc.Restore(ctx, m.Hunt.Key); err != nil {
		t.Fatal(err)
	}
	want(huntDB, "engine")
	want(mainDB, "changed")
	if err := svc.Restore(ctx, m.Key); err != nil {
		t.Fatal(err)
	}
	want(mainDB, "autoar")
	want(huntDB, "engine")
}
