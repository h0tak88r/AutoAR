package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
)

// DecidedAutomatically is who decided the request for a host, and opened it, in a hunt whose
// person lets new hosts open by themselves. It is not Turbo: the scope guard counts the host
// as opened, because a person chose this for the hunt.
const DecidedAutomatically = "automatic"

// ErrNotAutomatic: the person of the hunt decides about new hosts.
var ErrNotAutomatic = errors.New("new hosts do not open by themselves in this hunt")

// SetOpensHosts lets new hosts of a hunt open by themselves, or no longer, and notes in its
// activity who changed that.
func (d *DB) SetOpensHosts(ctx context.Context, taskID int64, on bool, changedBy, clientIP string) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var exploration int64
	err = tx.QueryRowContext(ctx, `UPDATE tasks SET auto_open_hosts=$2 WHERE id=$1 AND auto_open_hosts<>$2 AND deleted_at IS NULL RETURNING exploration_id`, taskID, on).Scan(&exploration)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // it is so already
	}
	if err != nil {
		return err
	}
	metadata, err := json.Marshal(map[string]any{"task_id": taskID, "changed_by": changedBy, "client_ip": clientIP, "before": !on, "after": on})
	if err != nil {
		return err
	}
	if _, err := d.Exploration(exploration).appendActivityCtx(ctx, tx, Activity{Worker: "system", Kind: "auto_open_hosts_changed",
		Summary: fmt.Sprintf("Automatic approval of new hosts changed from %t to %t", !on, on), Metadata: metadata}); err != nil {
		return err
	}
	return tx.Commit()
}

// OpensHosts are the hunts in which new hosts open by themselves.
func (d *DB) OpensHosts(ctx context.Context) (map[string]bool, error) {
	ids, err := queryListContext(ctx, d, func(rows *sql.Rows) (id int64, err error) {
		return id, rows.Scan(&id)
	}, `SELECT id FROM tasks WHERE auto_open_hosts AND deleted_at IS NULL`)
	on := map[string]bool{}
	for _, id := range ids {
		on[strconv.FormatInt(id, 10)] = true
	}
	return on, err
}

// OpenAutomatically allows the request id for a host as a click does, while the hunt lets new
// hosts open by themselves: a switch back locks the same row of the hunt, so nothing opens
// after it.
func (d *DB) OpenAutomatically(id int64, resolved *TargetAddresses) (bool, error) {
	_, ok, err := d.resolveTargetRequest(id, true, decisionActor{class: DecidedAutomatically}, resolved, func(tx *sql.Tx, taskID int64, _ InterceptTarget) error {
		var on bool
		if err := tx.QueryRow(`SELECT auto_open_hosts FROM tasks WHERE id=$1`, taskID).Scan(&on); err != nil {
			return err
		}
		if !on {
			return ErrNotAutomatic
		}
		return nil
	})
	return ok, err
}
