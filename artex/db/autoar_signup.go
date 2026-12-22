package db

// SetTaskSignupGrant stores what AutoAR gave a hunt that may sign up on its target.
func (d *DB) SetTaskSignupGrant(id int64, grant string) error {
	_, err := d.Exec(`UPDATE tasks SET signup_grant=$2 WHERE id=$1`, id, grant)
	return err
}

// TaskSignupGrant is what AutoAR gave the hunt, "" when it may not sign up.
func (d *DB) TaskSignupGrant(id int64) (string, error) {
	var grant string
	err := d.QueryRow(`SELECT signup_grant FROM tasks WHERE id=$1`, id).Scan(&grant)
	return grant, err
}
