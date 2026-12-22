package server

import (
	"slices"
	"strconv"
	"testing"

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
