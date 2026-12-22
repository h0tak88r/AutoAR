package server

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func TestTraceSearchCatalogUpgrade(t *testing.T) {
	isolateTimeoutTestDB(t)
	restore := agent.ToolResolve()
	t.Cleanup(func() { agent.SetToolResolve(restore) })
	m, s := runtimeGuardServer(t)
	const key = "search_all_worker_traces"
	const legacy = "Keyword-search (q) across the execution traces of this task's other intents - use when task_brief and recorded facts are missing a raw detail (a path, token, or error) that an earlier worker observed. " +
		"Your own intent's steps are automatically excluded (those are already in your context)." +
		"Returns only the matching steps' summaries (summary≤100 chars), each with its intent_id; then fetch full content via get_worker_trace(intent_id, step_ids=[...])."
	const schema = `{"type":"object","required":["q"],"properties":{
		"q":{"type":"string","description":"keyword (searched in all work steps' summaries + full output)"},
		"limit":{"type":"integer","description":"return cap, default 100 (optional)","default":12}}}`
	if err := m.pg.UpdateTool(key, legacy, json.RawMessage(schema), json.RawMessage(`["worker"]`), true); err != nil {
		t.Fatal(err)
	}
	version := func() string {
		var v string
		if err := m.pg.QueryRow("SELECT xmin::text FROM tools WHERE key=$1", key).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	before := version()
	s.seedOrchestrationTools()
	resolved := names(agent.ToolResolve()(t.Context(), "worker", agent.NewToolSet(nil, "").WorkerTools()))[key]
	if resolved == nil {
		t.Fatal("lost existing binding")
	}
	props := resolved.InputSchema()["properties"].(map[string]any)
	detail, _ := props["include_detail"].(map[string]any)
	if detail["type"] != "boolean" || !strings.Contains(resolved.Description(), "summaries only") ||
		!strings.Contains(props["q"].(map[string]any)["description"].(string), "include_detail") ||
		!strings.Contains(props["limit"].(map[string]any)["description"].(string), "max 100") ||
		props["limit"].(map[string]any)["default"] != float64(12) {
		t.Errorf("unexpected upgraded catalog: %s %+v", resolved.Description(), props)
	}

	if version() != before {
		t.Error("startup or resolution rewrote the legacy catalog row")
	}

	// Legacy defaults must not corrupt the displayed schema. A rejected save
	// must leave the entire row untouched, including its binding and description.
	save := func(raw string) int {
		req := httptest.NewRequest("PUT", "/api/tools/"+key, strings.NewReader(`{"schema":`+raw+`,"description":"edited"}`))
		req.SetPathValue("key", key)
		rec := httptest.NewRecorder()
		s.pgUpdateTool(rec, req)
		return rec.Code
	}
	for _, bad := range []string{"1.5", "5.0000000000000001", "99.9999999999999999", "9223372036854775808", "0", "101", `"12"`} {
		raw := strings.Replace(schema, `"default":12`, `"default":`+bad, 1)
		if err := m.pg.UpdateTool(key, legacy, json.RawMessage(raw), json.RawMessage(`["worker"]`), true); err != nil {
			t.Fatal(err)
		}
		before := version()
		row, err := m.pg.GetTool(key)
		if err != nil || row == nil {
			t.Fatalf("read catalog: %v", err)
		}
		applyTraceSearchDefaults(row)
		var view struct {
			Properties map[string]map[string]any `json:"properties"`
		}
		if err := json.Unmarshal(row.Schema, &view); err != nil {
			t.Fatal(err)
		}
		limit := view.Properties["limit"]
		if _, present := limit["default"]; present || limit["type"] != "integer" {
			t.Errorf("expected only invalid default %s to be omitted, got %v", bad, limit)
		}
		if code := save(raw); code != 400 || version() != before {
			t.Errorf("invalid default %s: expected 400 and no write, got %d", bad, code)
		}
	}
	for _, valid := range []string{"1", "5.0", "100"} {
		raw := strings.Replace(schema, `"default":12`, `"default":`+valid, 1)
		if code := save(raw); code != 200 {
			t.Fatalf("valid default %s: got %d", valid, code)
		}
	}

	custom := strings.Replace(schema, "keyword (searched in all work steps' summaries + full output)", "local search", 1)
	if err := m.pg.UpdateTool(key, "local description", json.RawMessage(custom), json.RawMessage(`["custom"]`), false); err != nil {
		t.Fatal(err)
	}
	before = version()
	s.seedOrchestrationTools()
	s.seedOrchestrationTools()
	rec := httptest.NewRecorder()
	s.pgListTools(rec, httptest.NewRequest("GET", "/api/tools", nil))
	var body struct {
		Tools []db.Tool `json:"tools"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if version() != before {
		t.Error("repeated startup or listing rewrote the customized row")
	}
	for _, row := range body.Tools {
		if row.Key == key {
			if row.Description != "local description" || row.Enabled || len(row.Agents) != 1 || row.Agents[0] != "custom" ||
				!strings.Contains(string(row.Schema), "local search") || !strings.Contains(string(row.Schema), `"include_detail"`) {
				t.Error("catalog lost operator settings or the optional field")
			}
			return
		}
	}
	t.Fatal("missing trace search tool")
}
