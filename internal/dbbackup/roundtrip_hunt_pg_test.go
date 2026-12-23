package dbbackup

import (
	"context"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db/pgtest"
	"github.com/jackc/pgx/v5"
)

// The two databases of one job against a real server: each backup goes back
// into the database it came from.
func TestRealPostgresRoundTripOfBothDatabases(t *testing.T) {
	huntURL, mainURL := pgtest.New(t, nil), pgtest.New(t, nil) // the last one is AutoAR's
	needPGTools(t)
	t.Setenv(HuntDSNEnv, huntURL)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	open := func(url string) *pgx.Conn {
		t.Helper()
		c, err := pgx.Connect(ctx, url)
		if err != nil {
			t.Fatalf("connect: %v", err)
		}
		t.Cleanup(func() { c.Close(context.Background()) })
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
