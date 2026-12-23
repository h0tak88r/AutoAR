package db

import (
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db/pgtest"
)

func TestMain(m *testing.M) { pgtest.Main(m) }

// testDB connects the package to a new database with the current schema until t ends.
func testDB(t testing.TB) *PostgresDB {
	t.Helper()
	return openTestDB(t, func() error {
		defer SetDB(nil)
		defer Close()
		return InitSchema()
	})
}

// emptyTestDB is testDB without the schema, for a test that makes an old one first.
func emptyTestDB(t testing.TB) *PostgresDB {
	t.Helper()
	return openTestDB(t, nil)
}

func openTestDB(t testing.TB, setup func() error) *PostgresDB {
	t.Helper()
	SetDB(nil)
	pgtest.New(t, setup)
	d := &PostgresDB{}
	if err := d.Init(); err != nil {
		t.Fatal(err)
	}
	SetDB(d)
	t.Cleanup(func() {
		waitFindingSearchIndexBuild()
		pgtest.Close(t, func() {
			Close() // the test may have opened another one
			d.Close()
		})
		SetDB(nil)
	})
	return d
}
