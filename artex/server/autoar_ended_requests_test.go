package server

import (
	"fmt"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// A request of a tool call closes with its check. One for the host itself stays, as do those
// of a check that has not ended.
func TestRequestsOfAnEndedCheckClose(t *testing.T) {
	g := newGateServer(t)
	hunt, task := g.linkedHunt(t, shopScope)
	pg := g.m.PG()
	ask := func(host, state, tool string) int64 {
		t.Helper()
		check, err := task.Store.AddIntent(map[string]any{"summary": "look at " + host}, 5, nil, "planner")
		if err != nil {
			t.Fatal(err)
		}
		if err := task.Store.SetIntentState(check, state); err != nil {
			t.Fatal(err)
		}
		id := openTargetRow(t, pg, db.TargetScopeRef{TaskID: hunt}, host, "192.0.2.10")
		if _, err := pg.Exec(`UPDATE intercept_pending SET agent_name=$2, tool_name=$3 WHERE id=$1`, id, fmt.Sprintf("work#8 · #%d", check), tool); err != nil {
			t.Fatal(err)
		}
		return id
	}
	want := map[int64]string{
		ask("done.example.com", "done", "RawHTTP"):                                              "denied",
		ask("stopped.example.com", "stopped", "RawHTTP"):                                        "denied",
		ask("failed.example.com", "blocked", "bash"):                                            "denied",
		ask("host.example.com", "done", intercept.HostAskTool):                                  "pending",
		ask("open.example.com", "open", "RawHTTP"):                                              "pending",
		ask("paused.example.com", "paused", "RawHTTP"):                                          "pending",
		openTargetRow(t, pg, db.TargetScopeRef{TaskID: hunt}, "chat.example.com", "192.0.2.10"): "pending", // of no check
	}
	g.s.engine.closeEndedRequests(task)
	for id, status := range want {
		row, err := pg.GetInterceptPending(id)
		if err != nil || row == nil || row.Status != status {
			t.Errorf("request %d: %+v %v, want %s", id, row, err, status)
		}
	}
	// Nobody refused the host: a later check may ask for it.
	asks, err := pg.HostAsks(t.Context(), hunt)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range asks {
		if a.Denied {
			t.Errorf("%s counts as refused by a person", a.Host)
		}
	}
}
