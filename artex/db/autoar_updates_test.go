package db

import (
	"testing"
	"time"
)

// The accounts agents saved before the update reach AutoAR too, with the time they were
// saved. What a person typed into a hunt does not.
func TestSavedAccountsFromBeforeTheUpdate(t *testing.T) {
	dsn := scratchDSN(t, "saved_accounts")
	d, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTaskWithOptions("hunt", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range []TaskCredentialInput{
		{Domain: "shop.acme.test", Username: "victim@example.test", Password: "agent-pass-1", Source: "agent", Note: "made at /signup"},
		{Domain: "shop.acme.test", Username: "typed@example.test", Password: "typed-pass-1", Source: "user"},
	} {
		if _, err := d.UpsertTaskCredential(task.ID, in); err != nil {
			t.Fatal(err)
		}
	}
	for _, q := range []string{
		`DELETE FROM task_credential_history`,
		`ALTER TABLE task_credential_history DROP COLUMN domain, DROP COLUMN note`,
		`UPDATE task_credentials SET updated_at=now()-interval '1 day'`,
		`DELETE FROM schema_migrations WHERE version >= 59`,
	} {
		if _, err := d.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	d.Close()
	if d, err = Open(dsn); err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	list, next, more, err := d.SavedAccounts(t.Context(), 0, 10)
	if err != nil || len(list) != 1 || more {
		t.Fatalf("%+v %v %v", list, more, err)
	}
	a := list[0]
	if a.TaskID != task.ID || a.Domain != "shop.acme.test" || a.Username != "victim@example.test" || a.Password != "agent-pass-1" || a.Note != "Saved by a hunt: made at /signup" || a.At != next {
		t.Errorf("%+v, continue from %d", a, next)
	}
	if ago := time.Since(time.UnixMicro(a.At)); ago < 23*time.Hour || ago > 25*time.Hour {
		t.Errorf("saved %s ago", ago)
	}
}
