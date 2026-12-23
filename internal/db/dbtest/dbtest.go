// Package dbtest opens a database of its own for a test, through internal/db. The
// package of the test needs: func TestMain(m *testing.M) { pgtest.Main(m) }
package dbtest

import (
	"database/sql"
	"os"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/db/pgtest"
	_ "github.com/jackc/pgx/v5/stdlib"
)

// Open connects internal/db to a new database with the current schema until t ends.
func Open(t testing.TB) db.DB {
	t.Helper()
	return open(t, func() error {
		defer db.SetDB(nil)
		defer db.Close()
		return db.InitSchema()
	})
}

// OpenEmpty is Open without the schema, for a test that makes an old one first.
func OpenEmpty(t testing.TB) db.DB {
	t.Helper()
	return open(t, nil)
}

func open(t testing.TB, setup func() error) db.DB {
	t.Helper()
	db.SetDB(nil)
	pgtest.New(t, setup)
	d := &db.PostgresDB{}
	if err := d.Init(); err != nil {
		t.Fatal(err)
	}
	db.SetDB(d)
	t.Cleanup(func() {
		pgtest.Close(t, func() {
			db.Close() // the test may have opened another one
			d.Close()
		})
		db.SetDB(nil)
	})
	return d
}

// SQL is a connection of its own to the database of t, for statements that
// internal/db has no function for.
func SQL(t testing.TB) *sql.DB {
	t.Helper()
	c, err := sql.Open("pgx", os.Getenv("DB_HOST"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}
