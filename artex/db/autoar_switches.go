package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
)

// A switch of AutoAR on a hunt is a column of its own in tasks, off for a task of ARTEX.
const (
	opensHostsColumn = "auto_open_hosts"
	bugHuntColumn    = "bug_hunt"
	noAccountsColumn = "no_accounts"
)

// setSwitch turns column of a hunt on or off, and notes in its activity who changed that.
func (d *DB) setSwitch(ctx context.Context, column string, taskID int64, on bool, changedBy, clientIP, kind, summary string) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var exploration int64
	err = tx.QueryRowContext(ctx, fmt.Sprintf(`UPDATE tasks SET %[1]s=$2 WHERE id=$1 AND %[1]s<>$2 AND deleted_at IS NULL RETURNING exploration_id`, column), taskID, on).Scan(&exploration)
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
	if _, err := d.Exploration(exploration).appendActivityCtx(ctx, tx, Activity{Worker: "system", Kind: kind, Summary: summary, Metadata: metadata}); err != nil {
		return err
	}
	return tx.Commit()
}

// switchedOn are the hunts with column on.
func (d *DB) switchedOn(ctx context.Context, column string) (map[string]bool, error) {
	ids, err := queryListContext(ctx, d, func(rows *sql.Rows) (id int64, err error) {
		return id, rows.Scan(&id)
	}, fmt.Sprintf(`SELECT id FROM tasks WHERE %s AND deleted_at IS NULL`, column))
	on := map[string]bool{}
	for _, id := range ids {
		on[strconv.FormatInt(id, 10)] = true
	}
	return on, err
}

// SetBugHunt puts a hunt in the mode Bug hunt, or in the mode Pentest.
func (d *DB) SetBugHunt(ctx context.Context, taskID int64, on bool, changedBy, clientIP string) error {
	mode := "Pentest"
	if on {
		mode = "Bug hunt"
	}
	return d.setSwitch(ctx, bugHuntColumn, taskID, on, changedBy, clientIP, "bug_hunt_changed", "The mode was changed to "+mode)
}

// BugHunts are the hunts in the mode Bug hunt.
func (d *DB) BugHunts(ctx context.Context) (map[string]bool, error) {
	return d.switchedOn(ctx, bugHuntColumn)
}

// BugHunt reports whether the hunt is in the mode Bug hunt now: a person may change it while
// the hunt runs.
func (s *ExplorationStore) BugHunt() (on bool, err error) {
	err = s.db.QueryRow(`SELECT bug_hunt FROM tasks WHERE exploration_id=$1 AND deleted_at IS NULL ORDER BY id DESC LIMIT 1`, s.expID).Scan(&on)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return on, err
}

// SetNoAccounts turns the switch No accounts of a hunt on or off.
func (d *DB) SetNoAccounts(ctx context.Context, taskID int64, on bool, changedBy, clientIP string) error {
	what := "off"
	if on {
		what = "on"
	}
	return d.setSwitch(ctx, noAccountsColumn, taskID, on, changedBy, clientIP, "no_accounts_changed", "No accounts was switched "+what)
}

// NoAccountsHunts are the hunts whose program allows no accounts.
func (d *DB) NoAccountsHunts(ctx context.Context) (map[string]bool, error) {
	return d.switchedOn(ctx, noAccountsColumn)
}

// NoAccounts reports whether the program of the hunt allows no accounts now: a person may
// change it while the hunt runs.
func (s *ExplorationStore) NoAccounts() (on bool, err error) {
	err = s.db.QueryRow(`SELECT no_accounts FROM tasks WHERE exploration_id=$1 AND deleted_at IS NULL ORDER BY id DESC LIMIT 1`, s.expID).Scan(&on)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return on, err
}
