package server

import (
	"fmt"
	"strings"
	"testing"
)

// The mode of a hunt is given when it is created, shown wherever the hunt is, and changed on
// its page. Its activity says who changed it.
func TestModeOfAHunt(t *testing.T) {
	h := newHostTest(t)
	create := func(more string) string {
		t.Helper()
		code, out := h.do(t, "POST", "/api/tasks", `{"name":"mode","description":"The mode of a hunt","goal":"Find a way from one account of app.example.com into the data of another one, and prove it with two test accounts."`+more+`}`)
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
		out := []any{one["bug_hunt"]}
		rows, _ := list["tasks"].([]any)
		if rows == nil {
			rows, _ = list["items"].([]any)
		}
		for _, row := range rows {
			if r := row.(map[string]any); fmt.Sprint(r["id"]) == id {
				out = append(out, r["bug_hunt"])
			}
		}
		return out
	}
	for more, want := range map[string]string{"": "[true true]", `,"bug_hunt":null`: "[true true]", `,"task_mode":"ctf"`: "[false false]", `,"bug_hunt":false`: "[false false]", `,"bug_hunt":true`: "[true true]"} {
		id := create(more)
		if got := fmt.Sprint(shown(id)); got != want {
			t.Errorf("created with %q: %s, want %s", more, got, want)
		}
	}
	id := create(`,"bug_hunt":true`)
	for _, on := range []bool{false, true, true} {
		if code, out := h.do(t, "PATCH", "/api/tasks/"+id, fmt.Sprintf(`{"bug_hunt":%v}`, on)); code != 200 || out["bug_hunt"] != on {
			t.Fatalf("switch to %v: %d %v", on, code, out)
		}
	}
	rows, err := h.m.pg.Query(`SELECT a.summary FROM activity a JOIN tasks t ON t.exploration_id=a.exploration_id WHERE t.id=$1 AND a.kind='bug_hunt_changed' ORDER BY a.id`, id)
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
	if got := strings.Join(said, "; "); !strings.HasSuffix(got, "The mode was changed to Pentest; The mode was changed to Bug hunt") {
		t.Errorf("the activity says %q", got)
	}
}

// A hunt is a Bug hunt whichever way it is created, unless Pentest was asked for. A lab has no
// bounty program.
func TestStartsAsBugHunt(t *testing.T) {
	for _, c := range []struct {
		asked     *bool
		ctf, want bool
	}{{nil, false, true}, {nil, true, false}, {new(false), false, false}, {new(true), false, true}, {new(true), true, true}} {
		if got := startsAsBugHunt(c.asked, c.ctf); got != c.want {
			t.Errorf("asked %v, ctf %v: %v", c.asked, c.ctf, got)
		}
	}
}

// A hunt that an agent starts has the mode of the one it belongs to, else it is a Bug hunt.
func TestModeOfASpawnedHunt(t *testing.T) {
	h := newHostTest(t)
	create := func(mode string) string {
		t.Helper()
		_, out := h.do(t, "POST", "/api/tasks", `{"description":"parent","goal":"`+gateTestGoal+`","bug_hunt":`+mode+`}`)
		id := fmt.Sprint(out["id"])
		h.cleanupTask(t, id)
		return id
	}
	for parent, want := range map[string]bool{"": true, create("true"): true, create("false"): false} {
		res, err := h.s.toolSpawnTask().Call(t.Context(), fmt.Appendf(nil, `{"description":"child","goal":%q,"parent_ref":%q}`, gateTestGoal, parent), nil)
		if err != nil || res.IsError {
			t.Fatalf("spawn: %v %s", err, res.Flatten())
		}
		id := strings.TrimPrefix(res.Flatten(), "task created: ")
		h.cleanupTask(t, id)
		if _, out := h.do(t, "GET", "/api/tasks/"+id, ""); out["bug_hunt"] != want {
			t.Errorf("child of %q: bug_hunt = %v, want %v", parent, out["bug_hunt"], want)
		}
	}
}
