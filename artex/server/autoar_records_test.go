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

	named := func(name, key string, run agent.RunInfo) actool.CoreTool {
		t.Helper()
		tools, _, done := agent.AugmentTools(agent.WithRunInfo(context.Background(), run), key, nil)
		defer done()
		i := slices.IndexFunc(tools, func(tool actool.CoreTool) bool { return tool.Name() == name })
		if i < 0 {
			return nil
		}
		return tools[i]
	}
	toolOf := func(key string, run agent.RunInfo) actool.CoreTool { return named("autoar_records", key, run) }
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
	for _, a := range recordsActions {
		if !strings.Contains(tool.Description(), "action="+a+" ") {
			t.Errorf("the description does not say what %s is", a)
		}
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
	for _, args := range []string{`{"action":"findings","text":"idor","host":"app.acme.test","offset":20,"task":9,"program":"beta"}`, `{"action":"finding","id":7}`, `{"action":"tests","host":"app.acme.test"}`,
		`{"action":"policy","offset":12000}`, `{"action":"cves","text":"CVE-2026-1001"}`} {
		if out, bad := call(args); bad || out != reply {
			t.Errorf("%s: %s", args, out)
		}
	}
	if want := []string{"true true findings idor app.acme.test 0 20 7", "true true finding   7 0 7", "true true tests  app.acme.test 0 0 7",
		"true true policy   0 12000 7", "true true cves CVE-2026-1001  0 0 7"}; !slices.Equal(asked, want) {
		t.Errorf("AutoAR was asked %q", asked)
	}
	asked = nil
	scan := named("autoar_scan", "worker", worker)
	if scan == nil || named("autoar_scan", "worker", agent.RunInfo{TaskID: blind, IntentID: 7}) != nil {
		t.Fatal("the hunt has no autoar_scan, or a blind one has")
	}
	for args, want := range map[string]bool{`{"type":"ports","domain":"acme.test"}`: true, `{"type":"urls"}`: true, `{"type":"urls","domain":"acme.test","offset":100}`: false} {
		if res, err := scan.Call(agent.WithRunInfo(context.Background(), worker), json.RawMessage(args), &actool.ToolContext{}); err != nil || res.IsError != want {
			t.Errorf("%s: %s %v", args, res.Flatten(), err)
		}
	}
	if !slices.Equal(asked, []string{"true true scan  acme.test <nil> 100 8"}) {
		t.Errorf("AutoAR was asked for a scan %q", asked)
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

// AutoAR hears the scope of the hunt from the engine: what it gave it, what a person added while
// it ran and which hosts one opened. Nothing that an agent or Turbo added is there, and nothing an
// agent says about it. What a person's rule closes is not in the answer.
func TestScanCarriesTheScopeOfNow(t *testing.T) {
	h := newHostTest(t)
	hunt := h.hunt()
	task, _ := h.m.Task(i64s(hunt))
	var asked []map[string]any
	autoar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		asked = append(asked, in)
		_, _ = w.Write([]byte(`{"state":"completed","urls":["https://shop.example.com/a?b=&c=","https://no.example.com/x","https://admin.example.org/"],"total":3,"out_of_scope":2}`))
	}))
	defer autoar.Close()

	assets := h.m.Assets()
	add := func(kind, value, reason string) {
		t.Helper()
		if code, out := h.do(t, "POST", "/api/tasks/"+task.ID+"/scope", `{"kind":"`+kind+`","value":"`+value+`","reason":"`+reason+`"}`); code != 200 {
			t.Fatalf("scope %s: %d %v", value, code, out)
		}
	}
	add("root_domain", "example.org", "the operator added it")
	add("subdomain", "alone.example.net", "in scope: alone.example.net")
	for _, r := range []string{`{"enabled":true,"action":"allow","kind":"exact_domain","pattern":"alone.example.net"}`, `{"enabled":true,"action":"block","kind":"exact_domain","pattern":"admin.example.org"}`} {
		if code, out := h.do(t, "POST", "/api/tasks/"+task.ID+"/intercept-rules", r); code >= 300 {
			t.Fatalf("rule %s: %d %v", r, code, out)
		}
	}
	// Turbo is on, so this row of an agent counts as approved, but not as a person's.
	if _, err := assets.AddAgentScope(hunt, "root_domain", "example.com", "in scope: *.example.com", "agent"); err != nil {
		t.Fatal(err)
	}
	h.call(hunt, "id.example.net", "the login")
	h.decide(h.open(hunt)[0].ID, "allowed")
	h.call(hunt, "api-1.example.info", "the order list") // waits for a person

	h.s.autoar = testAutoARMode(autoar.URL)
	res, err := h.s.scanTool(agent.RunInfo{TaskID: hunt, IntentID: 7}, 5).Call(t.Context(), json.RawMessage(`{"type":"urls","domain":"example.org","scope":[{"kind":"root_domain","value":"evil.example.info"}]}`), &actool.ToolContext{})
	if err != nil || res.IsError || len(asked) != 1 {
		t.Fatalf("scan: %s %v, asked %v", res.Flatten(), err, asked)
	}
	want := "[map[kind:subdomain reason:program value:shop.example.com] map[kind:root_domain reason:the operator added it value:example.org] map[kind:exact_host reason:in scope: alone.example.net value:alone.example.net] map[kind:exact_host reason: value:id.example.net]]"
	if got := fmt.Sprint(asked[0]["scope"]); got != want {
		t.Errorf("the scope:\n%s\nwant\n%s", got, want)
	}
	if out := res.Flatten(); !strings.Contains(out, `"urls":["https://shop.example.com/a?b=&c="]`) || !strings.Contains(out, `"out_of_scope":4`) {
		t.Errorf("the answer: %s", out)
	}
}

// The host it is asked about is looked up, and nothing connects to it.
func TestAutoARRecordsNamesNoTarget(t *testing.T) {
	for tool, in := range map[string]string{"autoar_records": `{"action":"tests","host":"https://www.acme.test/"}`, "autoar_scan": `{"type":"urls","domain":"acme.test"}`} {
		if targets := intercept.ExtractTargets(tool, []byte(in)); len(targets) != 0 {
			t.Errorf("targets of %s: %v", tool, targets)
		}
	}
}
