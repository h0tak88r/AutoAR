package traffic

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
)

// TaskScope returns the task ids whose captured traffic a tool call may read.
// HostTools supplies RunInfo.TaskID for a task run and the server-owned source
// task ids for a triggered chat; no task context fails closed.
type TaskScope func(context.Context) []int64

var errTrafficNotInTask = errors.New("traffic record is not available in this task")

func positiveTaskIDs(ids []int64) []int64 {
	out := make([]int64, 0, len(ids))
	seen := make(map[int64]bool, len(ids))
	for _, id := range ids {
		if id <= 0 || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}

// taskFilterSQL returns an AND clause selecting rows whose task_id belongs to
// taskIDs, with the matching string arguments in placeholder order.
func taskFilterSQL(column string, taskIDs []int64) (string, []any) {
	if len(taskIDs) == 0 {
		return "", nil
	}
	marks := make([]string, len(taskIDs))
	args := make([]any, len(taskIDs))
	for i, id := range taskIDs {
		marks[i] = "?"
		args[i] = strconv.FormatInt(id, 10)
	}
	return " AND " + column + " IN (" + strings.Join(marks, ", ") + ")", args
}

func (t *Traffic) scopeTaskIDs(scope TaskScope, ctx context.Context) ([]int64, error) {
	if scope == nil {
		return nil, nil
	}
	ids := positiveTaskIDs(scope(ctx))
	if len(ids) == 0 {
		return nil, errors.New("traffic tools require a task context; no task is attached to this call")
	}
	return ids, nil
}

func (t *Traffic) checkExchangeTask(ctx context.Context, id string, taskIDs []int64) error {
	if len(taskIDs) == 0 {
		return nil
	}
	var taskID sql.NullString
	err := t.db.QueryRowContext(ctx, `SELECT task_id FROM exchanges WHERE id=?`, id).Scan(&taskID)
	if errors.Is(err, sql.ErrNoRows) {
		return errTrafficNotInTask
	}
	if err != nil {
		return err
	}
	if !taskID.Valid || taskID.String == "" {
		if ok, err := t.recordedFor(ctx, id, taskIDs); ok || err != nil { // AutoAR: recorded in a linked browser
			return err
		}
		return errTrafficNotInTask
	}
	for _, allowed := range taskIDs {
		if taskID.String == strconv.FormatInt(allowed, 10) {
			return nil
		}
	}
	return errTrafficNotInTask
}

func (t *Traffic) checkExchangeIDsTasks(ctx context.Context, ids []string, taskIDs []int64) error {
	if len(taskIDs) == 0 {
		return nil
	}
	for _, id := range ids {
		if err := t.checkExchangeTask(ctx, id, taskIDs); err != nil {
			return err
		}
	}
	return nil
}

func (t *Traffic) checkBlobTask(ctx context.Context, hash string, taskIDs []int64) error {
	if len(taskIDs) == 0 {
		return nil
	}
	cond, taskArgs := readFilterSQL("e.id", "e.task_id", taskIDs) // AutoAR
	q := `SELECT 1 FROM blob_refs br JOIN exchanges e ON e.id = br.exchange_id WHERE br.hash = ?` + cond + ` LIMIT 1`
	args := append([]any{hash}, taskArgs...)
	var one int
	err := t.db.QueryRowContext(ctx, q, args...).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return errTrafficNotInTask
	}
	return err
}
