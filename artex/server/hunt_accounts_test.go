package server

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// A free worker takes the direction whose accounts nobody uses, and any other when
// there is none like that.
func TestWorkerTakesTheDirectionWithFreeAccounts(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { m.Close() })
	task, err := m.CreateTaskWithOptions("accounts", "the shop is tested with both accounts", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	e := NewEngine(m)
	id, _ := strconv.ParseInt(task.ID, 10, 64)
	for _, login := range []string{"maya@example.test", "session:maya@example.test", "tomas@example.test"} {
		if _, err := m.pg.UpsertTaskCredential(id, db.TaskCredentialInput{Domain: "shop.example.test", Username: login, Password: "x"}); err != nil {
			t.Fatal(err)
		}
	}
	add := func(summary string, priority int) int64 {
		n, err := task.Store.AddIntent(map[string]any{"summary": summary}, priority, nil, "planner")
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	first := add("as maya change the address", 9)
	second := add("as maya and tomas share a cart", 8)
	third := add("as tomas change the address", 5)
	signedOut := add("signed out, read the scripts", 5)
	intercept.SetHuntLeases(true)
	t.Cleanup(func() { intercept.SetHuntLeases(false) })
	for _, want := range []int64{first, third, signedOut, second} {
		if got, token := e.claimNext(task, "work#1"); got == nil || token == "" || got.ID != want {
			t.Fatalf("got %+v, want direction %d", got, want)
		}
	}
	if got, _ := e.claimNext(task, "work#1"); got != nil {
		t.Fatalf("nothing is left, got %+v", got)
	}
}

func TestAccountsIn(t *testing.T) {
	shop := []string{"maya.lind@example.test", "tomas.reed@example.test", "rhea@fernhill.example.test"}
	plus := []string{"hunter+1@example.test", "hunter+12@example.test", "admin"}
	for _, c := range []struct {
		logins []string
		text   string
		want   []string
	}{
		{shop, `only as Tomas.Reed@example.test with the saved task credential "session:tomas.reed@example.test"`, shop[1:2]},
		{shop, "maya buys, then tomas sends the same request", shop[:2]},
		{shop, "as the seller rhea@fernhill.example.test, item sold by mayahem", shop[2:]},
		{shop, "signed out, POST /hooks/cards", nil},
		{plus, "as hunter+1@example.test change the name", plus[:1]},
		{plus, "as hunter+12 change the name", plus[1:2]},
		{plus, "as hunter change the name", nil},
		{plus, "the administrator page as admin", plus[2:]},
		{nil, "as maya", nil},
	} {
		if got := accountsIn(c.logins, c.text); !slices.Equal(got, c.want) {
			t.Errorf("%q names %v, want %v", c.text, got, c.want)
		}
	}
}

// A worker that registers an account and saves it takes turns with the workers that
// use it later.
func TestSavedAccountTakesTurns(t *testing.T) {
	g := newGateServer(t)
	intercept.SetHuntLeases(true)
	t.Cleanup(func() { intercept.SetHuntLeases(false) })
	task := g.newTask(t, db.TaskCreateOptions{})
	n := taskRef(t, task).TaskID
	e, sg := g.s.engine, g.s.engine.statefulGuardForTask()
	sg.RecordBaseline(task.ID, "shop.acme.test")
	run := func(intent int64, text string) context.Context {
		return e.withHuntAccounts(intercept.WithStatefulActor(intercept.WithStatefulGuard(t.Context(), sg), task.ID, intent), task.ID, text)
	}
	change := func(ctx context.Context) error {
		short, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
		defer cancel()
		return intercept.CheckStatefulTool(short, "Bash", json.RawMessage(`{"command":"curl -X POST https://shop.acme.test/api/me -d name=x"}`), "", "")
	}
	ts := agent.NewToolSet(task.Store, "worker")
	ts.SetTaskID(n)
	save := func(ctx context.Context, login string) {
		t.Helper()
		if out, failed := callTool(t, ts.SaveTaskCredentialTool(), ctx, `{"domain":"shop.acme.test","username":"`+login+`","password":"pw"}`, nil); failed {
			t.Fatal(out)
		}
	}
	first := run(1, "register an account and test the profile")
	save(first, "maya@acme.test")
	second := run(2, "as maya change the address")
	if err := change(first); err != nil {
		t.Fatal(err)
	}
	if err := change(second); err == nil {
		t.Errorf("two workers change maya at once: %+v", sg.LeaseStatuses(task.ID, ""))
	}
	// The second account of a run that began with one.
	save(second, "tomas@acme.test")
	if err := change(run(3, "as tomas change the address")); err != nil {
		t.Fatal(err)
	}
	sg.ReleaseIntent(task.ID, 1)
	if err := change(second); err == nil || !strings.Contains(err.Error(), "tomas@acme.test is held by intent #3") {
		t.Errorf("two workers change tomas at once: %v", err)
	}
}
