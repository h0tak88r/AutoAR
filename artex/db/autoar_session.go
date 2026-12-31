package db

import (
	"context"
	"errors"
)

// ErrManySecrets means that a task has as many hidden values as the caller allows.
var ErrManySecrets = errors.New("this task has too many hidden values")

// HideTaskSecrets keeps values of a sign-in that is in the recordings of the task, as the
// password of a deleted account is kept (0039): AccountSecrets hides them there from AutoAR's
// members. With most above 0 a task keeps no more than that, and then none of these is new.
func (d *DB) HideTaskSecrets(ctx context.Context, taskID int64, username string, values []string, most int) error {
	known, err := d.AccountSecrets(ctx)
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for _, k := range known {
		if k.TaskID == taskID {
			have[k.Password] = true
		}
	}
	var fresh []string
	for _, v := range values {
		if v != "" && !have[v] {
			have[v] = true
			fresh = append(fresh, v)
		}
	}
	if most > 0 && len(fresh) > 0 && len(have) > most {
		return ErrManySecrets
	}
	for _, v := range fresh {
		sealed, err := sealSecret(colCredHistory, v)
		if err != nil {
			return err
		}
		if _, err := d.ExecContext(ctx, `INSERT INTO task_credential_history (task_id, username, password) VALUES ($1,$2,$3)`, taskID, username, sealed); err != nil {
			return err
		}
	}
	return nil
}
