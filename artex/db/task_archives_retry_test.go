package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"io"
	"strings"
	"testing"
	"time"
)

type archiveRetryCaptureConnector struct {
	queries []string
}

func (c *archiveRetryCaptureConnector) Connect(context.Context) (driver.Conn, error) {
	return &archiveRetryCaptureConn{c: c}, nil
}
func (c *archiveRetryCaptureConnector) Driver() driver.Driver { return nil }

type archiveRetryCaptureConn struct {
	c *archiveRetryCaptureConnector
}

func (c *archiveRetryCaptureConn) Prepare(string) (driver.Stmt, error) { return nil, driver.ErrSkip }
func (c *archiveRetryCaptureConn) Close() error                        { return nil }
func (c *archiveRetryCaptureConn) Begin() (driver.Tx, error)           { return archiveRetryNoopTx{}, nil }
func (c *archiveRetryCaptureConn) CheckNamedValue(*driver.NamedValue) error {
	return nil
}
func (c *archiveRetryCaptureConn) ExecContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
	c.c.queries = append(c.c.queries, query)
	return driver.RowsAffected(1), nil
}
func (c *archiveRetryCaptureConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	c.c.queries = append(c.c.queries, query)
	switch {
	case strings.Contains(query, "FROM tasks t LEFT JOIN task_categories"):
		deadline := time.Now().Add(2 * time.Hour)
		return &archiveRetryRows{
			cols: []string{"name", "description", "goal", "status", "category_id", "category_name", "paused", "queued", "deadline_at"},
			rows: [][]driver.Value{{"New Name", "New Desc", "New Goal", "done", int64(2), "New Cat", true, false, deadline}},
		}, nil
	case strings.Contains(query, "LIMIT 1"):
		return &archiveRetryRows{cols: []string{"id"}}, nil
	case strings.Contains(query, "SELECT source_task_id"):
		return &archiveRetryRows{cols: []string{"source_task_id"}, rows: [][]driver.Value{{int64(77)}}}, nil
	case strings.Contains(query, "FROM task_archives WHERE task_id=$1"):
		now := time.Now()
		return &archiveRetryRows{
			cols: make([]string, 26),
			rows: [][]driver.Value{{
				int64(1), int64(9), ArchiveQueued, "queued", int64(0), "", []byte("[]"), int64(TaskArchiveFormatVersion),
				"", "", int64(0), int64(0), "New Name", "New Desc", "New Goal", "done", int64(2), "New Cat", "[77]", int64(7199),
				[]byte("{}"), []byte("{}"), nil, now, now, now,
			}},
		}, nil
	default:
		return &archiveRetryRows{cols: []string{"ok"}}, nil
	}
}

type archiveRetryNoopTx struct{}

func (archiveRetryNoopTx) Commit() error   { return nil }
func (archiveRetryNoopTx) Rollback() error { return nil }

type archiveRetryRows struct {
	cols []string
	rows [][]driver.Value
	idx  int
}

func (r *archiveRetryRows) Columns() []string { return r.cols }
func (r *archiveRetryRows) Close() error      { return nil }
func (r *archiveRetryRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.idx])
	r.idx++
	return nil
}

func TestQueueTaskArchiveRetryRefreshesSnapshotColumns(t *testing.T) {
	t.Parallel()
	conn := &archiveRetryCaptureConnector{}
	d := &DB{DB: sql.OpenDB(conn)}
	t.Cleanup(func() { _ = d.Close() })

	if _, err := d.QueueTaskArchive(9); err != nil {
		t.Fatal(err)
	}
	var upsert string
	for _, q := range conn.queries {
		if strings.Contains(q, "INSERT INTO task_archives") {
			upsert = q
			break
		}
	}
	if upsert == "" {
		t.Fatalf("did not capture INSERT INTO task_archives query: %v", conn.queries)
	}
	_, onConflict, ok := strings.Cut(upsert, "ON CONFLICT (task_id) DO UPDATE SET")
	if !ok {
		t.Fatalf("missing ON CONFLICT DO UPDATE SET clause: %s", upsert)
	}
	for _, col := range []string{
		"task_name",
		"task_description",
		"task_goal",
		"original_status",
		"category_id_snapshot",
		"category_name_snapshot",
		"source_task_ids",
		"remaining_timeout_seconds",
	} {
		want := col + "=CASE WHEN task_archives.state IN ('archive_failed') THEN EXCLUDED." + col + " ELSE task_archives." + col + " END"
		if !strings.Contains(onConflict, want) {
			t.Errorf("ON CONFLICT clause does not refresh %s on archive_failed retry:\n%s", col, onConflict)
		}
	}
}
