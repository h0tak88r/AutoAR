package server

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// AutoAR asks a hunt about one of its findings only while the hunt runs. It wakes none.
func TestAutoarFindingQuestion(t *testing.T) {
	g := newGateServer(t)
	hunt, task := g.linkedHunt(t, shopScope)
	node := insertNode(t, g.m, hunt, "finding", "confirmed", "")
	var id int64
	var at time.Time
	if err := g.m.pg.QueryRow(`INSERT INTO findings(task_id,node_id,name,severity) VALUES($1,$2,'Invoices of others can be changed','high') RETURNING id, created_at`, hunt, node).Scan(&id, &at); err != nil {
		t.Fatal(err)
	}
	created := at.UTC().Format(time.RFC3339)
	ask := func(created string) int {
		code, _ := fromAutoAR(g.s.autoarFindingQuestion, fmt.Sprintf(`{"finding":%d,"created":%q,"question":"What did the object look like before the change?"}`, id, created))
		return code
	}
	hints := func() []*db.Node {
		t.Helper()
		list, err := task.Store.ListByKind(db.KindHint, 10)
		if err != nil {
			t.Fatal(err)
		}
		return list
	}
	if code := ask(created); code != 409 || len(hints()) != 0 || g.s.engine.Started(task.ID) {
		t.Errorf("a hunt that was not started: %d", code)
	}
	g.s.engine.started.Store(task.ID, true)
	t.Cleanup(func() { g.s.engine.started.Delete(task.ID) })
	g.s.engine.paused.Store(task.ID, true)
	if code := ask(created); code != 409 || len(hints()) != 0 || !g.s.engine.IsPaused(task.ID) {
		t.Errorf("a paused hunt: %d", code)
	}
	g.s.engine.paused.Delete(task.ID)
	if code := ask("2020-01-01T00:00:00Z"); code != 404 || len(hints()) != 0 {
		t.Errorf("the finding of another database: %d", code)
	}
	task.drainTriggers()
	if code := ask(created); code != 200 {
		t.Fatalf("a running hunt: %d", code)
	}
	list := hints()
	if len(list) != 1 || !strings.Contains(string(list[0].Payload), fmt.Sprintf("finding %d (Invoices of others can be changed)", node)) || !strings.Contains(string(list[0].Payload), "before the change?") ||
		!strings.Contains(string(list[0].Payload), fmt.Sprintf("question about finding %d:", node)) {
		t.Fatalf("hints: %+v", list)
	}
	if got := task.drainTriggers(); len(got) != 1 || got[0].Kind != "hint" {
		t.Errorf("the planner is told %+v", got)
	}
	if err := g.m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	if code := ask(created); code != 409 || len(hints()) != 1 || g.m.TaskStatus(task.ID) != "done" {
		t.Errorf("the hunt is over: %d", code)
	}
	if code, _ := g.do(t, "POST", "/api/autoar/finding-question", fmt.Sprintf(`{"finding":%d,"created":%q,"question":"x"}`, id, created)); code != 403 {
		t.Errorf("for a person: %d", code)
	}
}
