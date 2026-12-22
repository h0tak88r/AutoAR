package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestDreamerCandidatesDoNotEnterTaskInputs(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer d.Close()
	task, err := d.CreateTask("memory display fixture", "review records", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	tools := NewToolSet(store, "planner")
	before, err := store.Nodes(100)
	if err != nil {
		t.Fatal(err)
	}
	payload := json.RawMessage(fmt.Sprintf(`{"task_id":%d,"origin":"dreamer","status":"candidate","proposals":[{"kind":"candidate_fact","text":"DISPLAY_ONLY_MARKER"}]}`, task.ID))
	if ok, err := d.SaveDreamerBatch(context.Background(), task.ID, strings.Repeat("d", 64), payload); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if rows, _, err := d.DreamerBatches(context.Background(), task.ID, 0, 10); err != nil || len(rows) != 1 {
		t.Fatal("display artifact missing", err)
	}
	after, err := store.Nodes(100)
	if err != nil || len(before) != len(after) {
		t.Fatal("candidate changed the task graph", err)
	}
	for _, tool := range []string{"list_facts", "graph_overview"} {
		call := tools.listFacts()
		if tool == "graph_overview" {
			call = tools.graphOverview()
		}
		result := callGuardTool(t, call, `{}`)
		if result.IsError || strings.Contains(result.Flatten(), "DISPLAY_ONLY_MARKER") {
			t.Fatalf("%s contains display artifact or failed: %s", tool, result.Flatten())
		}
	}
}
