package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// A call without its fields is no finding: nothing is stored and nobody is told,
// and the agent reads what is missing so that it can send the finding again.
func TestReportFindingWithoutItsFields(t *testing.T) {
	FitCalls(true)
	t.Cleanup(func() { FitCalls(false) })
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("empty finding", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	}()
	ts := NewToolSet(nil, "")
	ts.ts, ts.taskID = d.Exploration(task.ExplorationID), task.ID
	notices := 0
	ts.notifyFinding = func(int64, string, bool) { notices++ }
	call := func(body string) string {
		t.Helper()
		res, err := ts.addFinding().Call(t.Context(), json.RawMessage(body), nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten()
	}
	for _, body := range []string{
		`{}`,
		`{"vulnclass":" ","severity":"high","summary":"\n"}`,
		`{"name":"Open list","vulnclass":"IDOR","summary":"B's list opens"}`,
	} {
		if got := call(body); !strings.Contains(got, "nothing was recorded") {
			t.Errorf("%s answered %s", body, got)
		}
	}
	if nodes, err := ts.ts.ListByKind(db.KindFinding, 10); err != nil || len(nodes) != 0 || notices != 0 {
		t.Fatalf("%d findings stored, %d notices, %v", len(nodes), notices, err)
	}
	if got := call(`{"vulnclass":"IDOR","severity":"high","summary":"B's list opens for A"}`); !strings.HasPrefix(got, "finding recorded: ") || notices != 1 {
		t.Fatalf("a whole finding: %d notices, %s", notices, got)
	}
}
