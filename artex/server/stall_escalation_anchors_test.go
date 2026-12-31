package server

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"io"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

type hostStallsConnector struct{ ended [][]driver.Value }

func (c *hostStallsConnector) Connect(context.Context) (driver.Conn, error) {
	return &hostStallsConn{ended: c.ended}, nil
}
func (c *hostStallsConnector) Driver() driver.Driver { return nil }

type hostStallsConn struct{ ended [][]driver.Value }

func (c *hostStallsConn) Prepare(string) (driver.Stmt, error) { return nil, driver.ErrSkip }
func (c *hostStallsConn) Close() error                        { return nil }
func (c *hostStallsConn) Begin() (driver.Tx, error)           { return nil, driver.ErrSkip }
func (c *hostStallsConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	switch {
	case strings.Contains(query, "FROM scored s JOIN exploration_nodes"):
		return &hostStallsRows{cols: []string{"payload", "gain", "anchors"}, rows: c.ended}, nil
	case strings.Contains(query, "FROM assets"):
		var rows [][]driver.Value
		for _, a := range args {
			id, ok := a.Value.(int64)
			if !ok {
				continue
			}
			host := ""
			switch id {
			case 1:
				host = "a.example.test"
			case 2:
				host = "b.example.test"
			default:
				continue
			}
			row := make([]driver.Value, 32)
			row[0] = id
			row[1] = "http_service"
			row[3] = "[1]"
			row[4] = host
			row[5] = "example.test"
			for _, idx := range []int{6, 7, 9, 12, 14, 15, 16, 17, 18, 20, 21, 22, 25, 28, 31} {
				row[idx] = ""
			}
			for _, idx := range []int{10, 11, 13, 26, 27, 29} {
				row[idx] = "[]"
			}
			row[19] = "https://" + host + "/"
			row[30] = []byte("{}")
			rows = append(rows, row)
		}
		return &hostStallsRows{cols: make([]string, 32), rows: rows}, nil
	default:
		return &hostStallsRows{cols: []string{"ok"}}, nil
	}
}

type hostStallsRows struct {
	cols []string
	rows [][]driver.Value
	idx  int
}

func (r *hostStallsRows) Columns() []string { return r.cols }
func (r *hostStallsRows) Close() error      { return nil }
func (r *hostStallsRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.idx])
	r.idx++
	return nil
}

func TestHostStallsIsolatesAnchorOnlyIntents(t *testing.T) {
	t.Parallel()
	runFor := func(assetID int, ended [][]driver.Value) (int, string) {
		t.Helper()
		d := &db.DB{DB: sql.OpenDB(&hostStallsConnector{ended: ended})}
		t.Cleanup(func() { _ = d.Close() })
		e := &Engine{m: &Manager{assets: d.Assets()}}
		tk := &Task{ID: "1", Goal: "https://a.example.test/ https://b.example.test/", Store: d.Exploration(1)}
		intent := &db.Node{ID: 100, Payload: []byte(`{"summary":"probe","asset_ids":[` + string(rune('0'+assetID)) + `]}`)}
		n, host, err := e.hostStalls(context.Background(), tk, intent)
		if err != nil {
			t.Fatal(err)
		}
		return n, host
	}
	run := func(ended [][]driver.Value) (int, string) {
		return runFor(1, ended)
	}

	// Host B progress on an anchor-only intent must not reset Host A's stall count.
	n, host := run([][]driver.Value{
		{[]byte(`{"summary":"progress"}`), true, "[2]"},
		{[]byte(`{"summary":"miss 1","asset_ids":[1]}`), false, "[]"},
		{[]byte(`{"summary":"miss 2","asset_ids":[1]}`), false, "[]"},
	})
	if n != 2 || host != "a.example.test" {
		t.Fatalf("anchor-only gain on host B: got (%d, %q), want (2, \"a.example.test\")", n, host)
	}

	// Host B stalls on anchor-only intents must not inflate Host A's stall count.
	n, host = run([][]driver.Value{
		{[]byte(`{"summary":"b miss 1"}`), false, "[2]"},
		{[]byte(`{"summary":"b miss 2"}`), false, "[2]"},
	})
	if n != 0 || host != "a.example.test" {
		t.Fatalf("anchor-only stalls on host B: got (%d, %q), want (0, \"a.example.test\")", n, host)
	}

	// An intent whose summary names host A and carries an anchor on host B must
	// stay attributed to host A (miss counted for A, gain does not reset B).
	n, host = run([][]driver.Value{
		{[]byte(`{"summary":"check https://a.example.test/"}`), false, "[2]"},
	})
	if n != 1 || host != "a.example.test" {
		t.Fatalf("summary host A with anchor B miss: got (%d, %q), want (1, \"a.example.test\")", n, host)
	}
	n, host = runFor(2, [][]driver.Value{
		{[]byte(`{"summary":"found on https://a.example.test/"}`), true, "[2]"},
		{[]byte(`{"summary":"b miss","asset_ids":[2]}`), false, "[]"},
	})
	if n != 1 || host != "b.example.test" {
		t.Fatalf("summary host A with anchor B gain: got (%d, %q), want (1, \"b.example.test\")", n, host)
	}
}
