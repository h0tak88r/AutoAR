package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// A hunt whose program allows no accounts tells the planner and the workers so; off, and for
// a task of ARTEX, nothing is added.
func TestNoAccountsText(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("no accounts", "no accounts", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker")
	ts.SetTaskID(task.ID)
	if noAccountsBlock(ts.ts) != "" || noAccounts(ts.ts) {
		t.Fatal("a new hunt allows accounts")
	}
	switchTo := func(on bool) {
		t.Helper()
		if err := d.SetNoAccounts(context.Background(), task.ID, on, "tester", "192.0.2.1"); err != nil {
			t.Fatal(err)
		}
	}
	switchTo(true)
	const want = "No accounts: the program of this hunt allows no accounts. Test only what works without signing in. Do not register, do not look for credentials, and do not ask a person for an account, a sign-in, a code or a session. Record what needs an account with the outcome not_applicable or as a note, not as blocked."
	if block := noAccountsBlock(ts.ts); block != "\n\n"+want || !strings.Contains(block, "No accounts") {
		t.Errorf("the agents read %q", block)
	}
	switchTo(false)
	if noAccountsBlock(ts.ts) != "" {
		t.Error("switched off, the agents still read it")
	}
	if noAccounts(nil) || noAccountsBlock(nil) != "" {
		t.Error("a task without a hunt allows no accounts")
	}
}
