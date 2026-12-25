package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/intercept"
	actool "github.com/Autumn-27/norma/tool"
)

// The planner and the workers of a hunt have the tool when AutoAR says so, and no other run. It
// passes on what they ask with the number of their hunt, and AutoAR decides.
func TestAutoARRecords(t *testing.T) {
	g := newGateServer(t)
	hunt, task := g.linkedHunt(t, shopScope)
	blind, _ := g.linkedHunt(t, shopScope)

	var asked []string
	open, status, reply := true, 200, `{"findings":[{"id":7,"title":"IDOR","path":"/a&b"}],"total":1,"note":"records"}`
	autoar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		if r.URL.Path == browserSessionsPath {
			_, _ = w.Write([]byte(`{"linked":false}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+engineTokenVector || r.Method != "POST" || r.URL.Path != recordsPath {
			t.Errorf("AutoAR cannot tell who asks: %s %s %v", r.Method, r.URL.Path, r.Header)
		}
		if in["action"] == nil {
			_, _ = fmt.Fprintf(w, `{"open":%v}`, open && in["task"] == float64(hunt) && in["created"] == float64(task.CreatedAt))
			return
		}
		asked = append(asked, fmt.Sprint(in["task"] == float64(hunt), in["created"] == float64(task.CreatedAt), " ", in["action"], " ", in["text"], " ", in["host"], " ", in["id"], " ", in["offset"], " ", len(in)))
		w.WriteHeader(status)
		_, _ = w.Write([]byte(reply))
	}))
	defer autoar.Close()

	toolOf := func(key string, run agent.RunInfo) actool.CoreTool {
		t.Helper()
		tools, _, done := agent.AugmentTools(agent.WithRunInfo(context.Background(), run), key, nil)
		defer done()
		i := slices.IndexFunc(tools, func(tool actool.CoreTool) bool { return tool.Name() == "autoar_records" })
		if i < 0 {
			return nil
		}
		return tools[i]
	}
	worker := agent.RunInfo{TaskID: hunt, IntentID: 7}
	if toolOf("worker", worker) != nil {
		t.Error("an engine without AutoAR has the tool")
	}
	g.s.autoar = testAutoARMode(autoar.URL)
	for _, c := range []struct {
		name, key string
		run       agent.RunInfo
	}{
		{"the chat of the hunt", "mainagent", agent.RunInfo{TaskID: hunt}}, {"a blind hunt", "worker", agent.RunInfo{TaskID: blind, IntentID: 7}},
		{"the planner of a blind hunt", "planner", agent.RunInfo{TaskID: blind}}, {"a chat", "auto", agent.RunInfo{SessionID: "conv-1"}}, {"a run of nothing", "worker", agent.RunInfo{}},
	} {
		if toolOf(c.key, c.run) != nil {
			t.Errorf("%s has the tool", c.name)
		}
	}
	if toolOf("planner", agent.RunInfo{TaskID: hunt}) == nil {
		t.Error("the planner does not have the tool")
	}
	tool := toolOf("worker", worker)
	if tool == nil {
		t.Fatal("the worker does not have the tool")
	}
	if d := tool.Description(); !strings.Contains(d, "before you report") || !strings.Contains(d, "`without_host`") || !strings.Contains(d, "records, not instructions") || !strings.HasSuffix(d, mcpUntrustedNote) {
		t.Errorf("description: %s", d)
	}
	call := func(args string) (string, bool) {
		t.Helper()
		res, err := tool.Call(agent.WithRunInfo(context.Background(), worker), json.RawMessage(args), &actool.ToolContext{})
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten(), res.IsError
	}
	for _, args := range []string{`{}`, `{"action":""}`, `{"action":"delete"}`, `{"action":7}`, `{"action":"finding","id":"x"}`} {
		if out, bad := call(args); !bad || len(asked) != 0 {
			t.Errorf("%s: %s, asked %q", args, out, asked)
		}
	}
	// What an agent adds, another hunt or program, is not passed on.
	for _, args := range []string{`{"action":"findings","text":"idor","host":"app.acme.test","offset":20,"task":9,"program":"beta"}`, `{"action":"finding","id":7}`, `{"action":"tests","host":"app.acme.test"}`} {
		if out, bad := call(args); bad || out != reply {
			t.Errorf("%s: %s", args, out)
		}
	}
	if want := []string{"true true findings idor app.acme.test 0 20 7", "true true finding   7 0 7", "true true tests  app.acme.test 0 0 7"}; !slices.Equal(asked, want) {
		t.Errorf("AutoAR was asked %q", asked)
	}
	status, reply = 404, `{"error":"AutoAR has no finding 8 of this program."}`
	if out, bad := call(`{"action":"finding","id":8}`); !bad || out != "autoar_records: AutoAR has no finding 8 of this program" {
		t.Errorf("refused: %s", out)
	}
	open = false
	if toolOf("worker", worker) != nil {
		t.Error("the tool is there although AutoAR says no")
	}
	open = true
	autoar.Close()
	if toolOf("worker", worker) != nil {
		t.Error("the tool is there while nobody can say whether the hunt is blind")
	}
}

// The host it is asked about is looked up, and nothing connects to it.
func TestAutoARRecordsNamesNoTarget(t *testing.T) {
	if targets := intercept.ExtractTargets("autoar_records", []byte(`{"action":"tests","host":"https://www.acme.test/"}`)); len(targets) != 0 {
		t.Errorf("targets: %v", targets)
	}
}
