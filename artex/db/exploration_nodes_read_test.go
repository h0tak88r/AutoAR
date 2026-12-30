package db

import (
	"strings"
	"testing"
)

func TestNodesPagingIndexPrebuild(t *testing.T) {
	t.Parallel()
	dsn := scratchDSN(t, "nodes_prebuild")
	d, err := openWithMigrations(dsn, numberedFiles(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, err := d.Exec("DROP INDEX idx_expnodes_exp_id_kind"); err != nil {
		t.Fatal(err)
	}

	// A writer lets the concurrent build register the index but prevents
	// its first scan. Hold the lock until the build fails.
	writer, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Rollback()
	if _, err := writer.Exec("LOCK TABLE exploration_nodes IN ROW EXCLUSIVE MODE"); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	conn, err := d.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "SET lock_timeout = '100ms'"); err != nil {
		t.Fatal(err)
	}
	const build = "CREATE INDEX CONCURRENTLY idx_expnodes_exp_id_kind ON exploration_nodes (exploration_id, id, kind)"
	if _, err := conn.ExecContext(ctx, build); err == nil {
		t.Fatal("expected concurrent prebuild to time out")
	}
	if err := writer.Rollback(); err != nil {
		t.Fatal(err)
	}
	var valid bool
	if err := d.QueryRow("SELECT indisvalid FROM pg_index WHERE indexrelid = 'idx_expnodes_exp_id_kind'::regclass").Scan(&valid); err != nil || valid {
		t.Fatalf("expected an invalid prebuild, valid=%v err=%v", valid, err)
	}

	rejectAndDrop := func() {
		t.Helper()
		if opened, err := Open(dsn); err == nil {
			opened.Close()
			t.Error("startup accepted an unusable paging index")
		} else if !strings.Contains(err.Error(), "idx_expnodes_exp_id_kind") ||
			!strings.Contains(err.Error(), "docs/ARCHITECTURE.md") {
			t.Fatalf("expected the index name and recovery instructions, got %v", err)
		}
		for _, m := range readApplied(t, d) {
			if m.name == "expnodes_exploration_id_index.sql" {
				t.Fatal("recorded migration with an unusable paging index")
			}
		}
		if _, err := d.Exec("DROP INDEX CONCURRENTLY idx_expnodes_exp_id_kind"); err != nil {
			t.Fatal(err)
		}
	}
	rejectAndDrop()

	// Valid indexes can still lack the ordered keys needed by the page query.
	for _, def := range []string{
		"(exploration_id, kind, id)",
		"(exploration_id, id) INCLUDE (kind)",
		"(exploration_id, id, kind) WHERE kind = 'intent'",
		"USING brin (exploration_id, id, kind)",
	} {
		if _, err := d.Exec("CREATE INDEX idx_expnodes_exp_id_kind ON exploration_nodes " + def); err != nil {
			t.Fatal(err)
		}
		rejectAndDrop()
	}
	if _, err := d.Exec(build); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	assertEmbeddedApplied(t, reopened)
}

func TestNodesReadsOrderedKeysetPages(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	// Keep explicit IDs local to this connection. Even IDs belong to the
	// first graph, odd IDs to the second, including negative IDs and zero.
	d.SetMaxOpenConns(1)
	if _, err := d.Exec(`CREATE TEMP TABLE exploration_nodes (LIKE exploration_nodes INCLUDING ALL)`); err != nil {
		t.Fatal(err)
	}
	store := d.Exploration(1)
	if nodes, err := store.Nodes(1 << 30); err != nil || nodes != nil {
		t.Fatalf("empty graph: got %#v, %v, want nil, nil", nodes, err)
	}
	if _, err := d.Exec(`INSERT INTO exploration_nodes(id,exploration_id,kind,state)
SELECT 2*i,1,'fact','confirmed' FROM generate_series(-1,4005) i
UNION ALL SELECT 2*i+1,2,'fact','confirmed' FROM generate_series(-1,1998) i`); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		expID       int64
		limit, want int
		first       int64
	}{
		{1, 3, 3, -2},
		{1, 0, 2000, -2},
		{1, 2000, 2000, -2},
		{1, 2007, 2007, -2},
		{1, 1 << 30, 4007, -2},
		{2, 1 << 30, 2000, -1}, // full page followed by an empty page
	} {
		nodes, err := d.Exploration(tc.expID).Nodes(tc.limit)
		if err != nil || len(nodes) != tc.want {
			t.Fatalf("graph %d limit %d: got %d, %v, want %d", tc.expID, tc.limit, len(nodes), err, tc.want)
		}
		for i, n := range nodes {
			if want := tc.first + 2*int64(i); n.ID != want || n.Kind != KindFact || n.State != "confirmed" {
				t.Fatalf("graph %d limit %d row %d: got %+v, want confirmed fact %d", tc.expID, tc.limit, i, n, want)
			}
		}
	}
}
