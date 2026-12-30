package agent

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	actool "github.com/Autumn-27/norma/tool"
)

// A closed host in what a request sends stops nothing. A request that goes to a closed host is
// stopped before it leaves, whatever stands beside it, and an answer that points there is not
// followed.
func TestWireToolsStopAtTheHostTheyConnectTo(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	on := true
	task, err := d.CreateTaskWithOptions("wire payload probe", "a request stops at the host it goes to", db.TaskCreateOptions{TargetGate: &on})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	taskID := fmt.Sprint(task.ID)
	pair := newRedirectPair(t)
	scope := gatedScope(t, d, taskID)
	pinTarget(t, d, scope, pair.start)
	scope.WaitBound = 0
	ctx := intercept.WithTargetScope(wireTestContext(taskID, []string{"127.0.0.1/32"}, &fakeWireRecorder{}), scope)
	ts := NewToolSet(nil, "worker")
	call := func(tool actool.CoreTool, in map[string]any) (asked []intercept.TargetRequest, out string, failed bool) {
		t.Helper()
		input, _ := json.Marshal(in)
		asked, res := scope.Interceptor.CheckTargets(ctx, scope, tool.Name(), input)
		if res.Code != "" {
			t.Fatalf("%s: %+v", input, res)
		}
		r, err := tool.Call(ctx, input, &actool.ToolContext{})
		if err != nil {
			t.Fatal(err)
		}
		return asked, r.Flatten(), r.IsError
	}
	open := map[string]any{"method": "POST", "url": pair.start, "body": `"https://x'or'1'='1.example.com" ` + pair.final}
	closed := map[string]any{"url": pair.final}
	race := map[string]any{"requests": []any{open, open}, "mode": "last_byte_h1"}

	for name, in := range map[string]map[string]any{"RawHTTP": open, "RaceHTTP": race} {
		tool, before := ts.rawHTTPTool(), pair.startHits.Load()
		if name == "RaceHTTP" {
			tool = ts.raceHTTPTool()
		}
		if asked, out, failed := call(tool, in); len(asked) != 0 || failed || pair.startHits.Load() == before {
			t.Fatalf("%s with a host in its payload: asks %+v, failed %v, %s", name, asked, failed, out)
		}
	}
	for name, in := range map[string]map[string]any{
		"RawHTTP":             closed,
		"RawHTTP waf":         {"waf_differential": map[string]any{"benign_baseline": closed, "blocked_probe": closed}},
		"RawHTTP desync":      {"desync_probe": map[string]any{"carrier": closed, "smuggled": map[string]any{"url": "/"}, "follower": map[string]any{"url": "/"}}},
		"RaceHTTP":            {"requests": []any{open, closed}, "mode": "last_byte_h1"},
		"RaceHTTP the rounds": {"requests": []any{open, open}, "mode": "last_byte_h1", "rounds": 2, "between_rounds": closed},
	} {
		tool := ts.rawHTTPTool()
		if strings.HasPrefix(name, "RaceHTTP") {
			tool = ts.raceHTTPTool()
		}
		asked, out, failed := call(tool, in)
		if len(asked) != 1 || fmt.Sprintf("%s:%d", asked[0].Host, asked[0].Port) != pair.finalKey {
			t.Errorf("%s to a closed host asks for %+v, want %s", name, asked, pair.finalKey)
		}
		if !failed || !strings.Contains(out, intercept.TargetApprovalPending) {
			t.Errorf("%s to a closed host: failed %v, %s", name, failed, out)
		}
	}
	if n := pair.finalHits.Load(); n != 0 {
		t.Fatalf("the closed host got %d requests", n)
	}
	if keys := openRedirectRequests(t, d, taskID); len(keys) != 1 || keys[0] != pair.finalKey {
		t.Fatalf("open requests %v, want one for %s", keys, pair.finalKey)
	}
}
