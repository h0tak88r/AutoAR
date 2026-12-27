package traffic

import (
	"context"
	"database/sql"
	"strconv"
	"strings"
)

// recordedSchema marks the exchanges that a person recorded for a hunt in a browser linked to it.
// Their task_id stays empty: with the number of the hunt they would count as requests of the hunt
// itself, for the delete guard (what did it make?) and as the proof of a finding.
// An id can repeat, so an exchange that takes the id of another one starts without its mark.
const recordedSchema = `CREATE TABLE IF NOT EXISTS autoar_recorded (
  exchange_id TEXT PRIMARY KEY,
  task_id     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_autoar_recorded_task ON autoar_recorded(task_id);
CREATE TRIGGER IF NOT EXISTS autoar_recorded_new AFTER INSERT ON exchanges
BEGIN DELETE FROM autoar_recorded WHERE exchange_id = NEW.id; END;
CREATE TRIGGER IF NOT EXISTS autoar_recorded_gone AFTER DELETE ON exchanges
BEGIN DELETE FROM autoar_recorded WHERE exchange_id = OLD.id; END;`

// RecordLinked is RecordExternal for a browser that a person linked to the hunt taskID: the agents
// of this hunt find the exchange with their traffic tools, and it stands in the hunt's traffic.
func (t *Traffic) RecordLinked(taskID int64, e ExternalExchange) error {
	return t.RecordExternal(e, func(tx *sql.Tx, id string) error {
		_, err := tx.Exec(`INSERT INTO autoar_recorded(exchange_id,task_id) VALUES(?,?)`, id, strconv.FormatInt(taskID, 10))
		return err
	})
}

// readFilterSQL is taskFilterSQL for reading: it also lets the exchanges through that were
// recorded for one of the tasks. id and task are the columns of the exchange.
func readFilterSQL(id, task string, taskIDs []int64) (string, []any) {
	own, args := taskFilterSQL(task, taskIDs)
	if own == "" {
		return "", nil
	}
	recorded, more := taskFilterSQL("task_id", taskIDs)
	return " AND (" + strings.TrimPrefix(own, " AND ") + " OR " + id + " IN (SELECT exchange_id FROM autoar_recorded WHERE " +
		strings.TrimPrefix(recorded, " AND ") + "))", append(args, more...)
}

// recordedFor tells whether the exchange was recorded for one of the tasks.
func (t *Traffic) recordedFor(ctx context.Context, id string, taskIDs []int64) (bool, error) {
	cond, args := taskFilterSQL("task_id", taskIDs)
	var is bool
	err := t.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM autoar_recorded WHERE exchange_id=?`+cond+`)`, append([]any{id}, args...)...).Scan(&is)
	return is, err
}

// pageTaskSQL is the condition of the Traffic page for one task. Only a task with recorded
// exchanges needs the second half, which costs the page its index.
func (t *Traffic) pageTaskSQL(id string) (string, []any) {
	const recorded = `SELECT exchange_id FROM autoar_recorded WHERE task_id=?`
	var found bool
	if err := t.db.QueryRow(`SELECT EXISTS(`+recorded+`)`, id).Scan(&found); err != nil || !found {
		return "task_id=?", []any{id}
	}
	return "(task_id=? OR id IN (" + recorded + "))", []any{id, id}
}
