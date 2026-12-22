package agent

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestTraceKeywordDeadlineIncludesNodeLookup(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	d.SetMaxOpenConns(1)
	conn, err := d.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Hold the only connection. Release it as a backstop if the lookup
	// ignores the caller's deadline so a regression cannot hang the suite.
	release := time.AfterFunc(2*time.Second, func() { conn.Close() })
	defer release.Stop()
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	tool := NewToolSet(d.Exploration(1), "worker").getWorkerTrace()
	res, err := tool.Call(ctx, json.RawMessage(`{"intent_id":1,"q":"sample"}`), nil)
	if !release.Stop() || err != nil || !strings.Contains(res.Flatten(), "keyword search timed out") {
		t.Fatalf("lookup did not honor the search deadline: %q, %v", res.Flatten(), err)
	}
}

func TestSearchAllWorkerTracesSummaryFirst(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })

	task, err := d.CreateTask("trace search", "trace search goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)

	owner, err := store.AddIntent(map[string]any{"summary": "owner work"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AppendActivity(db.Activity{
		NodeID: &owner, Worker: "work#1", Kind: "tool_result",
		Summary: "owner excluded summary needle", Detail: "owner excluded detail needle",
	}); err != nil {
		t.Fatal(err)
	}
	other, err := store.AddIntent(map[string]any{"summary": "other work"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetIntentState(other, "done"); err != nil {
		t.Fatal(err)
	}
	summaryID, err := store.AppendActivity(db.Activity{
		NodeID: &other, Worker: "work#1", Kind: "tool_result",
		Summary: "trace summary needle", Detail: "unrelated detail",
	})
	if err != nil {
		t.Fatal(err)
	}
	detailID, err := store.AppendActivity(db.Activity{
		NodeID: &other, Worker: "work#1", Kind: "tool_result",
		Summary: "plain summary", Detail: "trace detail-only needle",
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 101 {
		summary := "bulk cap needle"
		if i < 100 {
			summary += " exact cap"
		}
		if _, err := store.AppendActivity(db.Activity{
			NodeID: &other, Worker: "work#1", Kind: "tool_result",
			Summary: summary, Detail: "unrelated detail",
		}); err != nil {
			t.Fatal(err)
		}
	}

	tools := NewToolSet(store, "worker")
	tools.SetOwnerNode(owner)
	tools.SetAssetStore(d.Assets(), d.Companies())

	// Default: summary-only search finds summary matches and advertises that detail was not searched.
	search := callReadJSON(t, tools.searchAllWorkerTraces(), `{"q":"trace summary needle"}`).(map[string]any)
	if fields, ok := search["searched_fields"].([]any); !ok || len(fields) != 1 || fields[0] != "summary" {
		t.Fatalf("default searched_fields=%#v", search["searched_fields"])
	}
	if notice, _ := search["notice"].(string); notice == "" {
		t.Fatal("default summary search did not include notice about include_detail")
	}
	hits := search["hits"].([]any)
	if len(hits) != 1 || int64(hits[0].(map[string]any)["step_id"].(float64)) != summaryID {
		t.Fatalf("default summary hits=%#v", hits)
	}

	// A detail-only keyword must not match in the default mode.
	search = callReadJSON(t, tools.searchAllWorkerTraces(), `{"q":"trace detail-only needle"}`).(map[string]any)
	if hits := search["hits"].([]any); len(hits) != 0 {
		t.Fatalf("summary-only search unexpectedly matched detail: %#v", hits)
	}

	// Opt-in detail search restores the full summary OR detail behavior.
	search = callReadJSON(t, tools.searchAllWorkerTraces(), `{"q":"trace detail-only needle","include_detail":true}`).(map[string]any)
	if fields, ok := search["searched_fields"].([]any); !ok || len(fields) != 2 || fields[0] != "summary" || fields[1] != "detail" {
		t.Fatalf("detail searched_fields=%#v", search["searched_fields"])
	}
	if _, hasNotice := search["notice"]; hasNotice {
		t.Fatalf("detail search should not include summary-only notice: %#v", search["notice"])
	}
	hits = search["hits"].([]any)
	if len(hits) != 1 || int64(hits[0].(map[string]any)["step_id"].(float64)) != detailID {
		t.Fatalf("detail hits=%#v", hits)
	}

	// The caller's own intent is always excluded, including detail-only matches.
	search = callReadJSON(t, tools.searchAllWorkerTraces(), `{"q":"owner excluded summary needle"}`).(map[string]any)
	if hits := search["hits"].([]any); len(hits) != 0 {
		t.Fatalf("owner summary leaked into search: %#v", hits)
	}
	search = callReadJSON(t, tools.searchAllWorkerTraces(), `{"q":"owner excluded detail needle","include_detail":true}`).(map[string]any)
	if hits := search["hits"].([]any); len(hits) != 0 {
		t.Fatalf("owner detail leaked into search: %#v", hits)
	}

	// Reaching the effective limit does not prove there is another row.
	for _, tc := range []struct {
		input   string
		count   int
		reached bool
	}{
		{`{"q":"bulk cap needle","limit":101}`, 100, true},
		{`{"q":"bulk cap needle","limit":500}`, 100, true},
		{`{"q":"bulk cap needle"}`, 100, true},
		{`{"q":"exact cap"}`, 100, true},
		{`{"q":"bulk cap needle","limit":2,"include_detail":true}`, 2, true},
		{`{"q":"trace summary needle","limit":1}`, 1, true},
		{`{"q":"trace summary needle","limit":2}`, 1, false},
		{`{"q":"no matches"}`, 0, false},
	} {
		result := callReadJSON(t, tools.searchAllWorkerTraces(), tc.input).(map[string]any)
		if n := len(result["hits"].([]any)); n != tc.count || result["limit_reached"] != tc.reached {
			t.Errorf("%s: got %d hits, limit_reached=%v, want %d and %t", tc.input, n, result["limit_reached"], tc.count, tc.reached)
		}
	}

	// Malformed include_detail must be rejected instead of silently treated as false.
	badRes, badErr := tools.searchAllWorkerTraces().Call(context.Background(), json.RawMessage(`{"q":"trace summary needle","include_detail":"true"}`), nil)
	if badErr != nil {
		t.Fatalf("invalid include_detail returned transport error: %v", badErr)
	}
	if out := strings.ToLower(badRes.Flatten()); !strings.Contains(out, "invalid arguments") || !strings.Contains(out, "include_detail") {
		t.Fatalf("invalid include_detail result=%q", badRes.Flatten())
	}

	// Explicit null include_detail is rejected too; omission keeps the default.
	nullRes, nullErr := tools.searchAllWorkerTraces().Call(context.Background(), json.RawMessage(`{"q":"trace summary needle","include_detail":null}`), nil)
	if nullErr != nil {
		t.Fatalf("null include_detail returned transport error: %v", nullErr)
	}
	if out := strings.ToLower(nullRes.Flatten()); !strings.Contains(out, "invalid arguments") {
		t.Fatalf("null include_detail result=%q", nullRes.Flatten())
	}

	// The timeout is also used by callers with different tool catalogs.
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	res, callErr := tools.searchAllWorkerTraces().Call(ctx, json.RawMessage(`{"q":"trace summary needle"}`), nil)
	if callErr != nil {
		t.Fatalf("timed-out tool call returned transport error: %v", callErr)
	}
	if out := res.Flatten(); out != "Trace search timed out while reading summaries." {
		t.Fatalf("expired deadline result=%q, want timeout notice", out)
	}
}

func TestTraceDetailCatalogDefault(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	base := NewToolSet(d.Exploration(1), "worker").searchAllWorkerTraces()
	schema := base.InputSchema()
	schema["properties"].(map[string]any)["include_detail"].(map[string]any)["default"] = true
	tool := DecorateTool(base, "", schema)
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	res, err := tool.Call(ctx, json.RawMessage(`{"q":"sample"}`), nil)
	if err != nil || res.Flatten() != "Trace search timed out while reading summaries and details." {
		t.Errorf("unexpected timeout with detail enabled by default: %q, %v", res.Flatten(), err)
	}
	for _, input := range []string{`{"q":"sample","include_detail":null}`, `{"q":"sample","include_detail":""}`} {
		res, err := tool.Call(t.Context(), json.RawMessage(input), nil)
		if err != nil || !strings.Contains(res.Flatten(), "invalid arguments: include_detail") {
			t.Errorf("catalog default masked invalid input %s: %q, %v", input, res.Flatten(), err)
		}
	}
	for input, want := range map[string][]any{
		`{"q":"sample"}`:                        {"summary", "detail"},
		`{"q":"sample","include_detail":false}`: {"summary"},
	} {
		got := callReadJSON(t, tool, input).(map[string]any)["searched_fields"]
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s searched %v, want %v", input, got, want)
		}
	}
}
