// Package pgtest gives a test a PostgreSQL database of its own on the server that
// AUTOAR_TEST_PG_URL (older name: AUTOAR_TEST_DATABASE_URL) names. The tests of
// internal/db use it directly, so it must not import that package; all other tests
// take internal/db/dbtest.
package pgtest

import (
	"cmp"
	"context"
	"fmt"
	"math/rand/v2"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

var (
	mu       sync.Mutex
	mainRuns bool
	made     int    // databases of this process, for their names
	template string // the database with the schema; every test gets a copy of it
	setupErr error
	run      = fmt.Sprintf("%08x", rand.Uint32()) // packages are tested side by side
)

// Main is the TestMain of every package that takes a database here. It removes the
// template database after the tests.
func Main(m *testing.M) {
	mainRuns = true
	m.Run()
	if template != "" {
		if err := drop(template); err != nil {
			fmt.Fprintln(os.Stderr, "pgtest:", err)
		}
	}
}

// New makes a database for t, points DB_TYPE and DB_HOST at it and drops it when t
// ends. Its schema is what setup makes in the database that DB_HOST names while it
// runs: once per process, for the first test, and every test gets a copy. With a nil
// setup the database is empty. New returns the address of the database.
//
// Without a server the test is skipped, but in CI it fails: a run without PostgreSQL
// has tested next to nothing and must not look green.
func New(t testing.TB, setup func() error) string {
	t.Helper()
	if server() == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("AUTOAR_TEST_PG_URL is not set: CI has to test with PostgreSQL")
		}
		t.Skip("AUTOAR_TEST_PG_URL not set")
	}
	if !mainRuns {
		t.Fatal("this package needs: func TestMain(m *testing.M) { pgtest.Main(m) }")
	}
	t.Setenv("AUTOAR_SILENT", "true")
	t.Setenv("DB_TYPE", "postgresql")
	t.Setenv("DB_MAX_CONNS", "5") // all packages share the server's connections

	mu.Lock()
	defer mu.Unlock()
	from := "template0"
	if setup != nil {
		if template == "" && setupErr == nil {
			template, setupErr = create(from)
			if setupErr == nil {
				t.Setenv("DB_HOST", address(template))
				setupErr = setup()
			}
		}
		if setupErr != nil {
			t.Fatalf("the database with the schema: %v", setupErr)
		}
		from = template
	}
	name, err := create(from)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := drop(name); err != nil {
			t.Error(err)
		}
	})
	t.Setenv("DB_HOST", address(name))
	return address(name)
}

// Close runs close, which closes the pools of a test. A pool waits for connections that
// are still in use, so without the limit a test that forgot one would never end.
func Close(t testing.TB, close func()) {
	t.Helper()
	done := make(chan bool, 1)
	go func() { close(); done <- true }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Error("a connection to the database is still in use after the test")
	}
}

func server() string {
	return cmp.Or(os.Getenv("AUTOAR_TEST_PG_URL"), os.Getenv("AUTOAR_TEST_DATABASE_URL"))
}

// create copies the database from. The new name begins with the name of the database
// in the server's address: what a crashed run leaves behind is found by it.
func create(from string) (string, error) {
	u, err := url.Parse(server())
	if err != nil {
		return "", err
	}
	made++
	name := fmt.Sprintf("%s_%s_%d", strings.TrimPrefix(u.Path, "/"), run, made)
	return name, exec("CREATE DATABASE " + quoted(name) + " TEMPLATE " + quoted(from))
}

func drop(name string) error { return exec("DROP DATABASE " + quoted(name) + " WITH (FORCE)") }

func quoted(name string) string { return pgx.Identifier{name}.Sanitize() }

// address is the server's address with another database in it.
func address(database string) string {
	u, _ := url.Parse(server())
	u.Path = "/" + database
	return u.String()
}

func exec(q string) error {
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, server())
	if err != nil {
		return err
	}
	defer conn.Close(ctx)
	if _, err = conn.Exec(ctx, q); err != nil {
		return fmt.Errorf("%s: %w", q, err)
	}
	return nil
}
