package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
)

// Regression test for RetargetTask silently succeeding when row iteration
// over the open goal nodes or the task constraints is interrupted
// mid-stream: both loops must surface rows.Err() instead of committing a
// partial retarget. The fake driver below plays back the transaction
// RetargetTask runs and drops the connection after the first row of the
// selected query, mirroring the mid-stream pattern in rows_err_test.go.

var errRetargetRowsInterrupted = errors.New("simulated interrupted row iteration")

type retargetRowsErrDriver struct{ failOn string } // "goal" or "constraint"
type retargetRowsErrConn struct{ failOn string }
type retargetRowsErrTx struct{}
type retargetRowsErrRows struct {
	cols     []string
	data     [][]driver.Value
	idx      int
	failNext bool
}

func (d retargetRowsErrDriver) Open(string) (driver.Conn, error) {
	return retargetRowsErrConn{failOn: d.failOn}, nil
}
func (retargetRowsErrConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("unused")
}
func (retargetRowsErrConn) Close() error { return nil }
func (retargetRowsErrConn) Begin() (driver.Tx, error) {
	return retargetRowsErrTx{}, nil
}
func (retargetRowsErrConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	return retargetRowsErrTx{}, nil
}
func (retargetRowsErrTx) Commit() error   { return nil }
func (retargetRowsErrTx) Rollback() error { return nil }

func (retargetRowsErrConn) ExecContext(context.Context, string, []driver.NamedValue) (driver.Result, error) {
	return driver.RowsAffected(1), nil
}

func (c retargetRowsErrConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	switch {
	case strings.Contains(query, "FROM tasks"):
		return &retargetRowsErrRows{
			cols: []string{"exploration_id", "goal"},
			data: [][]driver.Value{{int64(7), "scan old.example.com"}},
		}, nil
	case strings.Contains(query, "FROM exploration_nodes"):
		return &retargetRowsErrRows{
			cols:     []string{"id", "payload"},
			data:     [][]driver.Value{{int64(11), []byte(`{"text":"old.example.com"}`)}},
			failNext: c.failOn == "goal",
		}, nil
	case strings.Contains(query, "FROM task_constraints"):
		return &retargetRowsErrRows{
			cols:     []string{"id", "text"},
			data:     [][]driver.Value{{int64(13), "old.example.com only"}},
			failNext: c.failOn == "constraint",
		}, nil
	default:
		// Later queries in RetargetTask (e.g. pending target approvals)
		// see no rows, so an unfixed RetargetTask runs to a clean commit.
		return &retargetRowsErrRows{cols: []string{"id"}}, nil
	}
}

func (r *retargetRowsErrRows) Columns() []string { return r.cols }
func (r *retargetRowsErrRows) Close() error      { return nil }
func (r *retargetRowsErrRows) Next(dest []driver.Value) error {
	if r.idx < len(r.data) {
		copy(dest, r.data[r.idx])
		r.idx++
		return nil
	}
	if r.failNext {
		r.failNext = false
		return errRetargetRowsInterrupted
	}
	return io.EOF
}

var registerRetargetRowsErrDriversOnce sync.Once

func TestRetargetTaskReturnsRowsErr(t *testing.T) {
	registerRetargetRowsErrDriversOnce.Do(func() {
		sql.Register("artex_test_retarget_goal_rows_err", retargetRowsErrDriver{failOn: "goal"})
		sql.Register("artex_test_retarget_constraint_rows_err", retargetRowsErrDriver{failOn: "constraint"})
	})
	for _, tc := range []struct{ name, driver string }{
		{"open goal nodes", "artex_test_retarget_goal_rows_err"},
		{"task constraints", "artex_test_retarget_constraint_rows_err"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := sql.Open(tc.driver, "")
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			d := &DB{DB: raw}

			_, err = d.RetargetTask(context.Background(), 42, "old.example.com", "https://new.example.com/")
			if !errors.Is(err, errRetargetRowsInterrupted) {
				t.Fatalf("RetargetTask error = %v, want interrupted row iteration error", err)
			}
		})
	}
}
