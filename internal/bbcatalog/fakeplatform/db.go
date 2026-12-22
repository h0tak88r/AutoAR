package fakeplatform

import (
	"cmp"
	"context"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/jackc/pgx/v5"
)

// DBs runs fn on a new SQLite file and, when AUTOAR_TEST_PG_URL names a server, on
// a new Postgres database. CI still has the older name.
func DBs(t *testing.T, fn func(t *testing.T)) {
	open := func(t *testing.T, kind, host string) {
		t.Helper()
		t.Setenv("AUTOAR_SILENT", "true")
		t.Setenv("DB_TYPE", kind)
		t.Setenv("DB_HOST", host)
		for _, k := range []string{"H1_USERNAME", "H1_TOKEN", "BUGCROWD_TOKEN", "INTIGRITI_TOKEN", "INTIGRITI_API_KEY", "YWH_TOKEN", "YWH_EMAIL"} {
			t.Setenv(k, "")
		}
		db.SetDB(nil)
		if err := db.Init(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close(); db.SetDB(nil) })
		if err := db.InitSchema(); err != nil {
			t.Fatal(err)
		}
		fn(t)
	}
	t.Run("sqlite", func(t *testing.T) { open(t, "sqlite", filepath.Join(t.TempDir(), "autoar.db")) })
	t.Run("postgres", func(t *testing.T) {
		server := cmp.Or(os.Getenv("AUTOAR_TEST_PG_URL"), os.Getenv("AUTOAR_TEST_DATABASE_URL"))
		if server == "" {
			t.Skip("AUTOAR_TEST_PG_URL not set")
		}
		admin := func(q string) {
			t.Helper()
			conn, err := pgx.Connect(context.Background(), server)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close(context.Background())
			if _, err := conn.Exec(context.Background(), q); err != nil {
				t.Fatal(err)
			}
		}
		u, err := url.Parse(server)
		if err != nil {
			t.Fatal(err)
		}
		name := fmt.Sprintf("autoar_test_%d", time.Now().UnixNano())
		admin("CREATE DATABASE " + name)
		t.Cleanup(func() { admin("DROP DATABASE " + name + " WITH (FORCE)") })
		u.Path = "/" + name
		open(t, "postgresql", u.String())
	})
}
