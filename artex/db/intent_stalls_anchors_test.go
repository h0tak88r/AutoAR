package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"io"
	"reflect"
	"strings"
	"testing"
)

type endedAnchorsConnector struct{ query string }

func (c *endedAnchorsConnector) Connect(context.Context) (driver.Conn, error) {
	return &endedAnchorsConn{c: c}, nil
}
func (c *endedAnchorsConnector) Driver() driver.Driver { return nil }

type endedAnchorsConn struct{ c *endedAnchorsConnector }

func (c *endedAnchorsConn) Prepare(string) (driver.Stmt, error) { return nil, driver.ErrSkip }
func (c *endedAnchorsConn) Close() error                        { return nil }
func (c *endedAnchorsConn) Begin() (driver.Tx, error)           { return nil, driver.ErrSkip }
func (c *endedAnchorsConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	c.c.query = query
	return &endedAnchorsRows{
		rows: [][]driver.Value{
			{[]byte(`{"summary":"anchor only"}`), true, "[10,20]"},
			{[]byte(`{"summary":"no anchors"}`), false, "[]"},
		},
	}, nil
}

type endedAnchorsRows struct {
	rows [][]driver.Value
	idx  int
}

func (r *endedAnchorsRows) Columns() []string { return []string{"payload", "gain", "anchors"} }
func (r *endedAnchorsRows) Close() error      { return nil }
func (r *endedAnchorsRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.idx])
	r.idx++
	return nil
}

func TestEndedIntentsLoadsAnchors(t *testing.T) {
	t.Parallel()
	conn := &endedAnchorsConnector{}
	d := &DB{DB: sql.OpenDB(conn)}
	t.Cleanup(func() { _ = d.Close() })

	got, err := d.Exploration(1).EndedIntents(context.Background(), 99)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(conn.query, "exploration_anchors") {
		t.Fatalf("EndedIntents query does not read exploration_anchors:\n%s", conn.query)
	}
	if len(got) != 2 {
		t.Fatalf("len(got) = %d, want 2", len(got))
	}
	if !reflect.DeepEqual(got[0].Anchors, []int64{10, 20}) || !got[0].Gained {
		t.Fatalf("got[0] = %+v, want anchors=[10 20] gained=true", got[0])
	}
	if len(got[1].Anchors) != 0 || got[1].Gained {
		t.Fatalf("got[1] = %+v, want no anchors gained=false", got[1])
	}
}
