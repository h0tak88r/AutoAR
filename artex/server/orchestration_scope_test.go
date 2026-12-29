package server

import (
	"context"
	"encoding/json"
	"iter"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

func TestDelegateToTaskEnforcesCallerTaskScope(t *testing.T) {
	t.Parallel()
	t1 := &Task{ID: "1"}
	t2 := &Task{ID: "2"}
	t3 := &Task{ID: "3", SourceTaskIDs: []int64{1}}
	s := &Server{
		m: &Manager{
			tasks: map[string]*Task{
				"1": t1,
				"2": t2,
				"3": t3,
			},
		},
	}

	readTools := []struct {
		name  string
		tool  actool.CoreTool
		input func(taskID string) string
	}{
		{"get_task_graph", s.toolGetTaskGraph(), func(id string) string { return `{"task_id":"` + id + `"}` }},
		{"list_task_findings", s.toolListTaskFindings(), func(id string) string { return `{"task_id":"` + id + `"}` }},
		{"get_task_node_detail", s.toolGetTaskNodeDetail(), func(id string) string { return `{"task_id":"` + id + `","id":1}` }},
		{"list_task_worker_traces", s.toolListWorkerTraces(), func(id string) string { return `{"task_id":"` + id + `"}` }},
		{"get_task_worker_trace", s.toolGetWorkerTrace(), func(id string) string { return `{"task_id":"` + id + `","intent_id":1}` }},
		{"search_task_worker_traces", s.toolSearchWorkerTraces(), func(id string) string { return `{"task_id":"` + id + `","q":"token"}` }},
	}
	domainReg := s.buildDomainReg()
	writeTools := []struct {
		name  string
		tool  actool.CoreTool
		input func(taskID string) string
	}{
		{"add_task_hint", s.toolAddHint(), func(id string) string { return `{"task_id":"` + id + `","text":"hint"}` }},
		{"set_goals", domainReg["set_goals"], func(id string) string { return `{"task_id":"` + id + `","text":"goal"}` }},
		{"set_constraints", domainReg["set_constraints"], func(id string) string { return `{"task_id":"` + id + `","text":"constraint"}` }},
	}

	// 1. Triggered reporter scoped to task 2: refused on task 1 and nonexistent task 999
	// across all 6 read tools and 3 write tools, allowed on task 2.
	reporterTask2Ctx := agent.WithSourceTasks(
		agent.WithRunInfo(context.Background(), agent.RunInfo{SessionID: "conv-2", AgentKey: "reporter", Triggered: true}),
		[]int64{2},
	)
	for _, target := range []string{"1", "999"} {
		for _, rt := range readTools {
			res, err := rt.tool.Call(reporterTask2Ctx, json.RawMessage(rt.input(target)), nil)
			if err != nil {
				t.Fatalf("%s(%s): unexpected err %v", rt.name, target, err)
			}
			if !res.IsError || !strings.Contains(res.Flatten(), "cannot access task "+target) {
				t.Errorf("reporter(task2) %s(task %s) = isErr=%v out=%q, want refusal", rt.name, target, res.IsError, res.Flatten())
			}
		}
		for _, wt := range writeTools {
			res, err := wt.tool.Call(reporterTask2Ctx, json.RawMessage(wt.input(target)), nil)
			if err != nil {
				t.Fatalf("%s(%s): unexpected err %v", wt.name, target, err)
			}
			if !res.IsError || !strings.Contains(res.Flatten(), "cannot access task "+target) {
				t.Errorf("reporter(task2) %s(task %s) = isErr=%v out=%q, want refusal", wt.name, target, res.IsError, res.Flatten())
			}
		}
	}
	if err := s.taskAccessAllowedByCaller(reporterTask2Ctx, "2", false); err != nil {
		t.Errorf("reporter(task2) read task 2: %v", err)
	}
	if err := s.taskAccessAllowedByCaller(reporterTask2Ctx, "2", true); err != nil {
		t.Errorf("reporter(task2) write task 2: %v", err)
	}

	// 2. Direct source task provenance: task 3 inherits task 1 read-only.
	reporterTask3Ctx := agent.WithSourceTasks(
		agent.WithRunInfo(context.Background(), agent.RunInfo{SessionID: "conv-3", AgentKey: "reporter", Triggered: true}),
		[]int64{3},
	)
	if err := s.taskAccessAllowedByCaller(reporterTask3Ctx, "1", false); err != nil {
		t.Errorf("reporter(task3) read direct source task 1: %v", err)
	}
	if err := s.taskAccessAllowedByCaller(reporterTask3Ctx, "1", true); err == nil || !strings.Contains(err.Error(), "read-only source task") {
		t.Errorf("reporter(task3) write direct source task 1 = %v, want read-only refusal", err)
	}
	if err := s.taskAccessAllowedByCaller(reporterTask3Ctx, "2", false); err == nil {
		t.Error("reporter(task3) read unrelated task 2 should fail closed")
	}

	// 3. Unscoped / non-auto / triggered-without-sources contexts must all fail closed.
	unscopedContexts := map[string]context.Context{
		"empty_ctx":                context.Background(),
		"manual_reporter":          agent.WithRunInfo(context.Background(), agent.RunInfo{SessionID: "conv-r", AgentKey: "reporter"}),
		"custom_agent":             agent.WithRunInfo(context.Background(), agent.RunInfo{SessionID: "conv-c", AgentKey: "custom"}),
		"scheduled_triggered_auto": agent.WithRunInfo(context.Background(), agent.RunInfo{SessionID: "conv-s", AgentKey: "auto", Triggered: true}),
	}
	for name, ctx := range unscopedContexts {
		for _, target := range []string{"1", "2"} {
			for _, write := range []bool{false, true} {
				if err := s.taskAccessAllowedByCaller(ctx, target, write); err == nil {
					t.Errorf("%s accessing task %s (write=%v) succeeded, want fail-closed error", name, target, write)
				}
			}
		}
	}

	// 4. Manual non-triggered "auto" retains cross-task read and write access.
	manualAutoCtx := agent.WithRunInfo(context.Background(), agent.RunInfo{SessionID: "conv-auto", AgentKey: "auto", Triggered: false})
	for _, target := range []string{"1", "2", "3"} {
		for _, write := range []bool{false, true} {
			if err := s.taskAccessAllowedByCaller(manualAutoCtx, target, write); err != nil {
				t.Errorf("manual auto accessing task %s (write=%v): %v", target, write, err)
			}
		}
	}
}

type probeRunInfoProvider struct {
	called bool
}

func (p *probeRunInfoProvider) Complete(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	var usage llm.Usage
	if !p.called {
		p.called = true
		msg := llm.Message{
			Role: llm.RoleAssistant,
			Content: []llm.ContentBlock{{
				Type:  llm.BlockToolUse,
				ID:    "call_1",
				Name:  "probe_run_info",
				Input: json.RawMessage(`{}`),
			}},
		}
		return msg, "tool_use", usage, nil
	}
	msg := llm.Message{
		Role:    llm.RoleAssistant,
		Content: []llm.ContentBlock{llm.TextBlock("done")},
	}
	return msg, "end_turn", usage, nil
}

func (p *probeRunInfoProvider) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "done"}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
	}
}

func TestChatAgentPreservesTriggeredRunInfo(t *testing.T) {
	var seen []agent.RunInfo
	probeTool := roTool("probe_run_info", "records RunInfo", objSchema(map[string]any{}), func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
		seen = append(seen, agent.RunInfoFrom(ctx))
		return actool.Text("ok"), nil
	})
	prevAugment := agent.ToolAugment()
	agent.SetToolAugment(func(ctx context.Context, _ string) ([]actool.CoreTool, agent.DeferredInfo, func()) {
		tools := []actool.CoreTool{probeTool}
		var def agent.DeferredInfo
		return tools, def, func() {}
	})
	t.Cleanup(func() { agent.SetToolAugment(prevAugment) })

	for _, tc := range []struct {
		name      string
		agentKey  string
		inCtx     context.Context
		wantTrig  bool
		wantKey   string
		sessionID string
	}{
		{
			name:      "manual_auto",
			agentKey:  "auto",
			inCtx:     context.Background(),
			wantTrig:  false,
			wantKey:   "auto",
			sessionID: "conv-101",
		},
		{
			name:      "triggered_reporter",
			agentKey:  "reporter",
			inCtx:     agent.WithRunInfo(context.Background(), agent.RunInfo{AgentKey: "reporter", Triggered: true}),
			wantTrig:  true,
			wantKey:   "reporter",
			sessionID: "conv-102",
		},
		{
			name:      "triggered_auto_without_sources",
			agentKey:  "auto",
			inCtx:     agent.WithRunInfo(context.Background(), agent.RunInfo{AgentKey: "auto", Triggered: true}),
			wantTrig:  true,
			wantKey:   "auto",
			sessionID: "conv-103",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seen = nil
			ca := agent.NewChatAgent(&probeRunInfoProvider{}, "test-model", t.TempDir(), nil, 32000)
			ca.SetNonStreaming(func() bool { return true })
			if _, err := ca.Chat(tc.inCtx, tc.agentKey, tc.sessionID, "hi", 3, 0, false, nil); err != nil {
				t.Fatalf("Chat: %v", err)
			}
			if len(seen) != 1 {
				t.Fatalf("probe called %d times, want 1", len(seen))
			}
			ri := seen[0]
			if ri.SessionID != tc.sessionID || ri.AgentKey != tc.wantKey || ri.Triggered != tc.wantTrig {
				t.Fatalf("RunInfo = %+v, want SessionID=%q AgentKey=%q Triggered=%v", ri, tc.sessionID, tc.wantKey, tc.wantTrig)
			}
		})
	}
}

func TestDelegateToTaskEnforcesCallerTaskScopePG(t *testing.T) {
	s, f1, _ := trafficEvidenceServer(t)
	task1ID := findingTaskID(t, s, f1.FindingID)
	task1 := s.m.ResolveTask(strconv.FormatInt(task1ID, 10))
	if task1 == nil {
		t.Fatalf("missing task %d", task1ID)
	}
	// Plant a distinctive secret token in task 1's finding node and worker trace.
	const secretToken = "CLIENT1-PRIVATE-TOKEN-998877"
	secretNodeID, err := task1.Store.AddNode(db.KindFinding, map[string]any{
		"vulnclass": "XSS", "severity": "high", "summary": "Secret " + secretToken,
	}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	intent1ID, err := task1.Store.AddNode(db.KindIntent, map[string]any{"summary": "probe task 1"}, 0, "done", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := task1.Store.AppendActivity(db.Activity{
		NodeID: &intent1ID, Worker: "worker-1", Kind: "text", Summary: "observed " + secretToken, Detail: secretToken,
	}); err != nil {
		t.Fatal(err)
	}

	// Create a second independent task 2.
	task2, err := s.m.CreateTaskWithOptions("client 2 engagement", "assess client 2", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	task2ID, _ := strconv.ParseInt(task2.ID, 10, 64)
	t.Cleanup(func() { _ = s.m.pg.DeleteTask(task2ID) })
	node2ID, err := task2.Store.AddNode(db.KindFinding, map[string]any{
		"vulnclass": "IDOR", "severity": "medium", "summary": "Client 2 finding",
	}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	intent2ID, err := task2.Store.AddNode(db.KindIntent, map[string]any{"summary": "probe task 2"}, 0, "done", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := task2.Store.AppendActivity(db.Activity{
		NodeID: &intent2ID, Worker: "worker-2", Kind: "text", Summary: "client 2 trace", Detail: "client 2 detail",
	}); err != nil {
		t.Fatal(err)
	}

	reporterCtx := agent.WithSourceTasks(
		agent.WithRunInfo(context.Background(), agent.RunInfo{SessionID: "conv-rep-2", AgentKey: "reporter", Triggered: true}),
		[]int64{task2ID},
	)
	autoCtx := agent.WithRunInfo(context.Background(), agent.RunInfo{SessionID: "conv-auto-1", AgentKey: "auto", Triggered: false})

	callsFor := func(taskID string, nodeID, intentID int64) []struct {
		name string
		tool actool.CoreTool
		args map[string]any
	} {
		return []struct {
			name string
			tool actool.CoreTool
			args map[string]any
		}{
			{"get_task_graph", s.toolGetTaskGraph(), map[string]any{"task_id": taskID}},
			{"list_task_findings", s.toolListTaskFindings(), map[string]any{"task_id": taskID}},
			{"get_task_node_detail", s.toolGetTaskNodeDetail(), map[string]any{"task_id": taskID, "id": nodeID}},
			{"list_task_worker_traces", s.toolListWorkerTraces(), map[string]any{"task_id": taskID}},
			{"get_task_worker_trace", s.toolGetWorkerTrace(), map[string]any{"task_id": taskID, "intent_id": intentID}},
			{"search_task_worker_traces", s.toolSearchWorkerTraces(), map[string]any{"task_id": taskID, "q": "CLIENT1"}},
		}
	}

	// Reporter scoped to task 2 cannot read task 1 via any of the 6 read tools.
	for _, c := range callsFor(task1.ID, secretNodeID, intent1ID) {
		raw, _ := json.Marshal(c.args)
		res, err := c.tool.Call(reporterCtx, raw, nil)
		if err != nil {
			t.Fatalf("reporter %s(task1): %v", c.name, err)
		}
		if !res.IsError || strings.Contains(res.Flatten(), secretToken) {
			t.Fatalf("reporter(task2) %s(task1) leaked or succeeded: isErr=%v out=%s", c.name, res.IsError, res.Flatten())
		}
	}

	// Reporter scoped to task 2 CAN read task 2 via all 6 read tools.
	for _, c := range callsFor(task2.ID, node2ID, intent2ID) {
		raw, _ := json.Marshal(c.args)
		res, err := c.tool.Call(reporterCtx, raw, nil)
		if err != nil || res.IsError {
			t.Fatalf("reporter(task2) %s(task2) failed: err=%v out=%s", c.name, err, res.Flatten())
		}
	}

	// Manual non-triggered auto CAN read both task 1 and task 2.
	for _, c := range callsFor(task1.ID, secretNodeID, intent1ID) {
		raw, _ := json.Marshal(c.args)
		res, err := c.tool.Call(autoCtx, raw, nil)
		if err != nil || res.IsError {
			t.Fatalf("manual auto %s(task1) failed: err=%v out=%s", c.name, err, res.Flatten())
		}
	}
	for _, c := range callsFor(task2.ID, node2ID, intent2ID) {
		raw, _ := json.Marshal(c.args)
		res, err := c.tool.Call(autoCtx, raw, nil)
		if err != nil || res.IsError {
			t.Fatalf("manual auto %s(task2) failed: err=%v out=%s", c.name, err, res.Flatten())
		}
	}
}

func TestSeedTaskCredentialDomainFilterMigrationPG(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	pg := s.m.pg
	const flag = "task_credential_domain_filter_v1"

	for _, key := range []string{"list_task_credentials", "save_task_credential"} {
		old, err := pg.GetTool(key)
		if err != nil || old == nil {
			t.Fatalf("missing seeded tool %s: %v", key, err)
		}
		orig := old
		t.Cleanup(func() {
			bindings, _ := json.Marshal(orig.Agents)
			_ = pg.UpdateTool(key, orig.Description, orig.Schema, bindings, orig.Enabled)
		})
	}
	t.Cleanup(func() { _ = pg.SetSetting(flag, "true") })

	// 1. Legacy rows with unchanged legacy descriptions and parameterless list schema:
	// migration adds optional domain property and updates descriptions while preserving bindings/enabled.
	legacyListSchema := json.RawMessage(`{"type":"object","properties":{}}`)
	saveRow, _ := pg.GetTool("save_task_credential")
	if err := pg.UpdateTool("list_task_credentials", oldListTaskCredentialsDescription, legacyListSchema, json.RawMessage(`["custom-worker"]`), false); err != nil {
		t.Fatal(err)
	}
	if err := pg.UpdateTool("save_task_credential", oldSaveTaskCredentialDescription, saveRow.Schema, json.RawMessage(`["custom-saver"]`), false); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetSetting(flag, "false"); err != nil {
		t.Fatal(err)
	}

	s.seedTaskCredentialDomainFilter()

	migratedList, err := pg.GetTool("list_task_credentials")
	if err != nil || migratedList == nil {
		t.Fatal(err)
	}
	if migratedList.Enabled || len(migratedList.Agents) != 1 || migratedList.Agents[0] != "custom-worker" {
		t.Fatalf("migration altered list_task_credentials bindings/enabled: enabled=%v agents=%v", migratedList.Enabled, migratedList.Agents)
	}
	if !strings.Contains(migratedList.Description, "DOMAIN-BINDING RULE") {
		t.Fatalf("list_task_credentials legacy description was not upgraded: %q", migratedList.Description)
	}
	var listSchema map[string]any
	if err := json.Unmarshal(migratedList.Schema, &listSchema); err != nil {
		t.Fatal(err)
	}
	props, _ := listSchema["properties"].(map[string]any)
	if _, ok := props["domain"]; !ok {
		t.Fatalf("list_task_credentials schema missing domain property after migration: %s", string(migratedList.Schema))
	}

	migratedSave, err := pg.GetTool("save_task_credential")
	if err != nil || migratedSave == nil {
		t.Fatal(err)
	}
	if migratedSave.Enabled || len(migratedSave.Agents) != 1 || migratedSave.Agents[0] != "custom-saver" {
		t.Fatalf("migration altered save_task_credential bindings/enabled: enabled=%v agents=%v", migratedSave.Enabled, migratedSave.Agents)
	}
	if !strings.Contains(migratedSave.Description, "operator-provided passwords cannot be overwritten") {
		t.Fatalf("save_task_credential legacy description was not upgraded: %q", migratedSave.Description)
	}

	// 2. Operator-edited descriptions and custom domain schema survive a re-run.
	customSchema := json.RawMessage(`{"type":"object","properties":{"domain":{"type":"string","description":"OPERATOR DOMAIN DESC"}}}`)
	if err := pg.UpdateTool("list_task_credentials", "OPERATOR LIST DESC", customSchema, json.RawMessage(`["custom-worker"]`), false); err != nil {
		t.Fatal(err)
	}
	if err := pg.UpdateTool("save_task_credential", "OPERATOR SAVE DESC", saveRow.Schema, json.RawMessage(`["custom-saver"]`), false); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetSetting(flag, "false"); err != nil {
		t.Fatal(err)
	}

	s.seedTaskCredentialDomainFilter()

	editedList, _ := pg.GetTool("list_task_credentials")
	editedSave, _ := pg.GetTool("save_task_credential")
	if editedList.Description != "OPERATOR LIST DESC" || !strings.Contains(string(editedList.Schema), "OPERATOR DOMAIN DESC") {
		t.Fatalf("migration overwrote operator list_task_credentials edits: desc=%q schema=%s", editedList.Description, string(editedList.Schema))
	}
	if editedSave.Description != "OPERATOR SAVE DESC" {
		t.Fatalf("migration overwrote operator save_task_credential description: %q", editedSave.Description)
	}
}
