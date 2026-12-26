package server

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// The custom tools of a run and the list of its deferred ones come from one read
// of the table, so that they cannot contradict each other.
func TestHostToolsReadCustomToolsOnce(t *testing.T) {
	pg := openToolsPG(t)
	want := map[string][]string{}
	for _, row := range []db.Tool{
		{Key: "zz_def_on", Kind: "command", Enabled: true, Deferred: true, Agents: []string{"worker", "planner"}},
		{Key: "zz_def_disabled", Kind: "command", Deferred: true, Agents: []string{"worker"}},
		{Key: "zz_def_loaded", Kind: "command", Enabled: true, Agents: []string{"worker"}},
		{Key: "zz_def_shell", Kind: "shell", Enabled: true, Deferred: true, Agents: []string{"worker"}}, // a hint, not a tool
	} {
		row.Exec = json.RawMessage(`{}`)
		_ = pg.DeleteCustomTool(row.Key)
		if err := pg.CreateCustomTool(&row); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := pg.DeleteCustomTool(row.Key); err != nil {
				t.Error(err)
			}
		})
		if row.Key == "zz_def_on" {
			want[row.Key] = row.Agents
		}
	}
	// A temporary view in front of the table counts its reads on this connection.
	pg.SetMaxOpenConns(1)
	t.Cleanup(func() { // before the rows are deleted: the view hides the table
		if _, err := pg.Exec(`DROP VIEW pg_temp.tools`); err != nil {
			t.Error(err)
		}
	})
	if _, err := pg.Exec(`CREATE TEMP SEQUENCE tool_reads;
CREATE TEMP VIEW tools AS WITH n AS MATERIALIZED (SELECT nextval('tool_reads') AS v) SELECT t.* FROM public.tools t, n WHERE n.v > 0`); err != nil {
		t.Fatal(err)
	}
	ctx := agent.WithSandboxRunInfo(t.Context(), agent.SandboxRunInfo{TaskID: "17"})
	tools, deferred := (&Server{m: &Manager{pg: pg}}).hostTools(ctx)
	for name := range deferred {
		if !strings.HasPrefix(name, "zz_def_") {
			delete(deferred, name) // rows of other tests
		}
	}
	if !reflect.DeepEqual(deferred, want) {
		t.Errorf("deferred tools %v, want %v", deferred, want)
	}
	if got := names(tools); got["zz_def_on"] == nil || got["zz_def_loaded"] == nil || got["zz_def_shell"] != nil {
		t.Errorf("custom tools: on=%v loaded=%v shell=%v", got["zz_def_on"] != nil, got["zz_def_loaded"] != nil, got["zz_def_shell"] != nil)
	}
	var reads int
	if err := pg.QueryRow(`SELECT last_value FROM tool_reads`).Scan(&reads); err != nil {
		t.Fatal(err)
	}
	if reads != 1 {
		t.Errorf("the custom tools were read %d times, want 1", reads)
	}
}
