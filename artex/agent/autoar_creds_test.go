package agent

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// An account whose sign-in is saved has no password, and still nobody is to register it.
func TestTaskCredentialWithASavedSignIn(t *testing.T) {
	d, ts, taskID := impactFixture(t)
	ensureTestSecrets(t, d)
	for login, note := range map[string]string{"signed-in": "Its sign-in is saved: open it with saved_sign_in, and do not register the account.", "to-register": ""} {
		if _, err := ts.UpsertTaskCredential(taskID, db.TaskCredentialInput{Domain: "alpha.test", Username: login, Source: "user", Note: note}); err != nil {
			t.Fatal(err)
		}
	}
	tools := NewToolSet(ts, "worker")
	tools.SetTaskID(taskID)
	for _, c := range tools.taskCredentialOverview() {
		if got := fmt.Sprint(c["instruction"]); strings.Contains(got, "saved_sign_in") != (c["username"] == "signed-in") || strings.Contains(got, "register") == (c["username"] == "signed-in") {
			t.Errorf("%v: %s", c["username"], got)
		}
	}
}
