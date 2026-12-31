package server

import (
	"fmt"
	"strings"
	"testing"
)

// The switch No accounts is given when a hunt is created, shown wherever the hunt is, and
// changed on its page. Its activity says who changed it. A new hunt allows accounts.
func TestNoAccountsOfAHunt(t *testing.T) {
	h := newHostTest(t)
	create := func(more string) string {
		t.Helper()
		code, out := h.do(t, "POST", "/api/tasks", `{"name":"accounts","description":"No accounts of a hunt","goal":"Find a way from one account of app.example.com into the data of another one, and prove it with two test accounts."`+more+`}`)
		if code != 200 && code != 201 {
			t.Fatalf("create: %d %v", code, out)
		}
		id := fmt.Sprint(out["id"])
		t.Cleanup(func() { h.do(t, "DELETE", "/api/tasks/"+id, "") })
		return id
	}
	shown := func(id string) []any {
		t.Helper()
		_, one := h.do(t, "GET", "/api/tasks/"+id, "")
		_, list := h.do(t, "GET", "/api/tasks", "")
		out := []any{one["no_accounts"]}
		rows, _ := list["tasks"].([]any)
		if rows == nil {
			rows, _ = list["items"].([]any)
		}
		for _, row := range rows {
			if r := row.(map[string]any); fmt.Sprint(r["id"]) == id {
				out = append(out, r["no_accounts"])
			}
		}
		return out
	}
	for more, want := range map[string]string{"": "[false false]", `,"no_accounts":true`: "[true true]"} {
		id := create(more)
		if got := fmt.Sprint(shown(id)); got != want {
			t.Errorf("created with %q: %s, want %s", more, got, want)
		}
	}
	id := create(`,"no_accounts":true`)
	for _, on := range []bool{false, true, true} {
		if code, out := h.do(t, "PATCH", "/api/tasks/"+id, fmt.Sprintf(`{"no_accounts":%v}`, on)); code != 200 || out["no_accounts"] != on {
			t.Fatalf("switch to %v: %d %v", on, code, out)
		}
	}
	rows, err := h.m.pg.Query(`SELECT a.summary FROM activity a JOIN tasks t ON t.exploration_id=a.exploration_id WHERE t.id=$1 AND a.kind='no_accounts_changed' ORDER BY a.id`, id)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var said []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		said = append(said, s)
	}
	if got := strings.Join(said, "; "); !strings.HasSuffix(got, "No accounts was switched off; No accounts was switched on") {
		t.Errorf("the activity says %q", got)
	}
}

// A question for an account, a sign-in, a code or a session is refused; any other question
// to a person is not.
func TestNoAccountsQuestion(t *testing.T) {
	for q, want := range map[string]bool{
		"Please sign in with the test account on app.example.com": true,
		"Send me the 6-digit code that arrived in the mailbox":    true,
		"Tell me the account password":                            true,
		"Which plan should this check use?":                       false,
		"Is the page reachable from the scope of this hunt?":      false,
	} {
		if got := asksForAccount(q); got != want {
			t.Errorf("%q: asksForAccount = %v", q, got)
		}
	}
}
