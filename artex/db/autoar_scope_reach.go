package db

// AddReachScope opens kind and value for a task as AddOperatorScope does, and leaves them out
// of what the task has to cover: an approved row with the source "auto" is no declared scope
// (declaredScopeFilter). Turbo makes such rows too. Only this one has opened_at_start, so the
// scope guard (readTaskScope) can tell a decision of a person from one of Turbo. An entry that is
// there already keeps its source, and is marked only when that is "auto".
func (s *AssetStore) AddReachScope(taskID int64, kind, value, reason string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := lockTaskRowForScopeWrite(tx, taskID); err != nil {
		return err
	}
	scoped := &AssetStore{db: s.db, company: s.company, tx: tx}
	ts, err := scoped.addScopeInternal(taskID, kind, value, 0, reason, "auto", true, false)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE task_scope SET opened_at_start=TRUE
WHERE task_id=$1 AND kind=$2 AND COALESCE(domain,'')=$3 AND COALESCE(net::text,'')=COALESCE(NULLIF($4,'')::cidr::text,'')
  AND COALESCE(value,'')=$5 AND COALESCE(port,0)=$6 AND source='auto' AND approved_by_operator`, taskID, ts.Kind, ts.Domain, ts.Net, ts.Value, ts.Port); err != nil {
		return err
	}
	return tx.Commit()
}
