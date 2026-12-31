package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// DecidedAutomatically is who decided the request for a host, and opened it, in a hunt whose
// person lets new hosts open by themselves. It is not Turbo: the scope guard counts the host
// as opened, because a person chose this for the hunt.
const DecidedAutomatically = "automatic"

// ErrNotAutomatic: the person of the hunt decides about new hosts.
var ErrNotAutomatic = errors.New("new hosts do not open by themselves in this hunt")

// SetOpensHosts lets new hosts of a hunt open by themselves, or no longer.
func (d *DB) SetOpensHosts(ctx context.Context, taskID int64, on bool, changedBy, clientIP string) error {
	return d.setSwitch(ctx, opensHostsColumn, taskID, on, changedBy, clientIP, "auto_open_hosts_changed",
		fmt.Sprintf("Automatic approval of new hosts changed from %t to %t", !on, on))
}

// OpensHosts are the hunts in which new hosts open by themselves.
func (d *DB) OpensHosts(ctx context.Context) (map[string]bool, error) {
	return d.switchedOn(ctx, opensHostsColumn)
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
