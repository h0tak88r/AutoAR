package traffic

import (
	"context"
	"database/sql"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// synchronous and busy_timeout belong to a connection, so each one the pool
// opens must have them.
func TestIndexConnectionSettings(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	for _, h := range []struct {
		name        string
		db          *sql.DB
		synchronous int
	}{{"main", tr.db, 1}, {"synced", tr.synced, 2}} {
		for range 3 {
			conn, err := h.db.Conn(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			var synchronous, busy int
			if err := conn.QueryRowContext(context.Background(), `PRAGMA synchronous`).Scan(&synchronous); err != nil {
				t.Fatal(err)
			}
			if err := conn.QueryRowContext(context.Background(), `PRAGMA busy_timeout`).Scan(&busy); err != nil {
				t.Fatal(err)
			}
			if synchronous != h.synchronous || busy != 5000 {
				t.Errorf("%s handle: synchronous=%d busy_timeout=%d, want %d and 5000", h.name, synchronous, busy, h.synchronous)
			}
		}
	}
}

// A data directory can have characters in its name that mean something in a DSN.
// Whatever file they lead to, a delete must find what was recorded.
func TestBothHandlesOpenTheSameIndex(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("no such directory names")
	}
	for _, name := range []string{"a?b=c", "a#b"} {
		tr, err := Open(filepath.Join(t.TempDir(), name), "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer tr.Close()
		tr.record(newFlow("kept.example", "GET", "/1", nil, []byte("one")))
		if n, err := tr.DeleteHost("kept"); n != 1 || err != nil {
			t.Errorf("%s: deleted %d exchanges, err %v, want 1", name, n, err)
		}
	}
}

// Every operation after which something is unlinked for good commits on the
// handle that syncs. Without that handle it must fail and change nothing.
func TestDeletesAndImportsCommitSynced(t *testing.T) {
	t.Parallel()
	src, _ := openTraffic(t)
	src.record(newFlow("archived.example", "GET", "/", nil, []byte("archived")))
	pkg := t.TempDir()
	if _, err := src.ExportHosts([]string{"archived.example"}, pkg); err != nil {
		t.Fatal(err)
	}
	tr, _ := openTraffic(t)
	tr.record(newFlow("kept.example", "GET", "/1", nil, []byte("one")))
	if err := tr.synced.Close(); err != nil {
		t.Fatal(err)
	}
	for name, op := range map[string]func() error{
		"DeleteHost":      func() error { _, err := tr.DeleteHost("kept"); return err },
		"DeleteOlderThan": func() error { _, err := tr.DeleteOlderThan(time.Now().Unix() + 60); return err },
		"DeleteAll":       func() error { _, _, err := tr.DeleteAll(); return err },
		"DeleteHostsExact": func() error {
			_, err := tr.DeleteHostsExact([]string{"kept.example"})
			return err
		},
		"StageDeleteHostsExactForArchive": func() error {
			stage, err := tr.StageDeleteHostsExactForArchive([]string{"kept.example"}, 1, 1)
			_ = stage.Rollback() // it holds the write lock
			return err
		},
		"deleteArchivedHosts": func() error { return tr.deleteArchivedHosts([]string{"kept.example"}) },
		"ImportArchive":       func() error { _, err := tr.ImportArchive(pkg); return err },
	} {
		if err := op(); err == nil {
			t.Errorf("%s did not use the synced handle", name)
		}
	}
	tr.record(newFlow("kept.example", "GET", "/2", nil, []byte("two")))
	if n := countRows(t, tr, "exchanges"); n != 2 {
		t.Fatalf("%d exchanges, want the 2 recorded ones", n)
	}
}
