package agent

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// historyTask is a task with a store and the tools that read it.
func historyTask(t *testing.T, d *db.DB, name string, sources ...int64) (*db.Task, *db.ExplorationStore, *ToolSet) {
	t.Helper()
	task, err := d.CreateTaskWithOptions(name, "goal", db.TaskCreateOptions{SourceTaskIDs: sources})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)
	tools := NewToolSet(store, "planner")
	tools.SetTaskID(task.ID)
	return task, store, tools
}

func historyFact(t *testing.T, store *db.ExplorationStore, summary, detail string) int64 {
	t.Helper()
	id, err := store.AddNode(db.KindFact, map[string]any{"summary": summary, "detail": detail}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func idList(v any) []int64 {
	var out []int64
	list, _ := v.([]any)
	for _, raw := range list {
		if m, ok := raw.(map[string]any); ok {
			raw = m["id"]
		}
		out = append(out, int64(raw.(float64)))
	}
	return out
}

func readNodes(t *testing.T, tools *ToolSet, in map[string]any) map[string]any {
	t.Helper()
	raw, _ := json.Marshal(in)
	return callReadJSON(t, tools.nodeDetail(), string(raw)).(map[string]any)
}

// One call returns the nodes in the order asked for, each exactly as a call with
// id returns it, and names the ids this task cannot read.
func TestNodeDetailReadsSeveralNodes(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	grand, grandStore, _ := historyTask(t, d, "batch-grand")
	source, sourceStore, _ := historyTask(t, d, "batch-source", grand.ID)
	task, store, tools := historyTask(t, d, "batch-current", source.ID)

	first := historyFact(t, store, "first", "a <b> & c")
	second := historyFact(t, store, "second", "")
	finding := seedProvenFinding(t, d, task, "batch-read-1", "https://batch-read.example/x", nil).NodeID
	inherited := historyFact(t, sourceStore, "inherited", "")
	indirect := historyFact(t, grandStore, "indirect", "")
	done, err := sourceStore.AddIntent(map[string]any{"summary": "finished work"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := sourceStore.SetIntentState(done, "done"); err != nil {
		t.Fatal(err)
	}
	live, err := sourceStore.AddIntent(map[string]any{"summary": "live work"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}

	asked := []int64{second, inherited, indirect, first, second, 0, finding, live, done}
	got := readNodes(t, tools, map[string]any{"ids": asked})
	want := []int64{second, inherited, first, finding, done}
	if ids := idList(got["nodes"]); !slices.Equal(ids, want) {
		t.Fatalf("nodes = %v, want %v", ids, want)
	}
	for i, id := range want {
		if single := readNodes(t, tools, map[string]any{"id": id}); !reflect.DeepEqual(single, got["nodes"].([]any)[i]) {
			t.Errorf("node %d differs from the single read:\nbatch  %v\nsingle %v", id, got["nodes"].([]any)[i], single)
		}
	}
	proven := got["nodes"].([]any)[3].(map[string]any)
	if proven["finding_id"] == nil || proven["traffic_count"] != 1.0 {
		t.Errorf("the finding lost its record id or traffic count: %v", proven)
	}
	if ids := idList(got["not_found"]); !slices.Equal(ids, []int64{indirect, live}) {
		t.Errorf("not_found = %v, want the indirect fact %d and the live source intent %d", ids, indirect, live)
	}
	if notice, _ := got["notice"].(string); !strings.Contains(notice, "list_assets") || got["omitted_ids"] != nil {
		t.Errorf("notice = %q, omitted_ids = %v", notice, got["omitted_ids"])
	}

	// Nothing to report: only the nodes. id next to ids is one more id.
	got = readNodes(t, tools, map[string]any{"id": first, "ids": []string{strconv.FormatInt(second, 10)}})
	if ids := idList(got["nodes"]); !slices.Equal(ids, []int64{first, second}) || len(got) != 1 {
		t.Errorf("id with ids = %v", got)
	}
	got = readNodes(t, tools, map[string]any{"ids": []int64{indirect}})
	if nodes, ok := got["nodes"].([]any); !ok || len(nodes) != 0 {
		t.Errorf("nothing found = %v, want an empty list of nodes", got)
	}
}

// The call with id keeps its shape and its errors.
func TestNodeDetailWithOneIDIsUnchanged(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	_, store, tools := historyTask(t, d, "single-read")
	fact := historyFact(t, store, "big", strings.Repeat("x", 2*maxHistoryReadBytes))

	for _, in := range []string{fmt.Sprintf(`{"id":%d}`, fact), fmt.Sprintf(`{"id":"%d","ids":[]}`, fact)} {
		got := callReadJSON(t, tools.nodeDetail(), in).(map[string]any)
		payload, _ := got["payload"].(map[string]any)
		if int64(got["id"].(float64)) != fact || got["nodes"] != nil || len(payload["detail"].(string)) != 2*maxHistoryReadBytes {
			t.Errorf("%s does not return the whole node itself", in)
		}
	}
	for in, want := range map[string]string{
		`{}`:                             "id is required",
		`{"ids":[0,"x"]}`:                "id is required",
		fmt.Sprintf(`{"id":%d}`, fact+1): "not found",
	} {
		res, err := tools.nodeDetail().Call(t.Context(), json.RawMessage(in), nil)
		if err != nil || !res.IsError || !strings.Contains(res.Flatten(), want) {
			t.Errorf("%s: error=%v %q, want %q", in, res.IsError, res.Flatten(), want)
		}
	}
}

// Both bounds of a batch leave out whole nodes and name them, and asking again
// for those reaches every node.
func TestNodeDetailBatchIsBounded(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	_, store, tools := historyTask(t, d, "bounded-read")

	var small []int64
	for i := range maxNodeDetailIDs + 2 {
		small = append(small, historyFact(t, store, fmt.Sprintf("small %d", i), ""))
	}
	got := readNodes(t, tools, map[string]any{"ids": append([]int64{small[0]}, small...)})
	if ids := idList(got["nodes"]); !slices.Equal(ids, small[:maxNodeDetailIDs]) {
		t.Errorf("nodes = %v, want the first %d of %v", ids, maxNodeDetailIDs, small)
	}
	if ids := idList(got["omitted_ids"]); !slices.Equal(ids, small[maxNodeDetailIDs:]) || got["notice"] == nil {
		t.Errorf("omitted_ids = %v, notice = %v", ids, got["notice"])
	}

	// "<" takes six bytes in the result, so 2500 of them take 15000.
	markup := strings.Repeat("<", 2500)
	bigA, bigB := historyFact(t, store, "big a", markup), historyFact(t, store, "big b", markup)
	huge := historyFact(t, store, "huge", strings.Repeat("x", 2*maxHistoryReadBytes))
	left := []int64{bigA, bigB, huge, small[0]}
	for i, want := range [][]int64{{bigA, small[0]}, {bigB}, {huge}} {
		raw, _ := json.Marshal(map[string]any{"ids": left})
		res, err := tools.nodeDetail().Call(t.Context(), raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		if n := len(res.Flatten()); i == 0 && n > maxHistoryReadBytes+1000 {
			t.Errorf("result of %d bytes", n)
		}
		var page map[string]any
		if err := json.Unmarshal([]byte(res.Flatten()), &page); err != nil {
			t.Fatal(err)
		}
		if ids := idList(page["nodes"]); !slices.Equal(ids, want) {
			t.Fatalf("call %d: nodes = %v, want %v", i, ids, want)
		}
		left = idList(page["omitted_ids"])
	}
	if len(left) != 0 {
		t.Errorf("never returned: %v", left)
	}
}

// Steps read together share one byte bound: short ones stay whole, long ones are
// cut and marked, and a step alone comes in full.
func TestWorkerTraceDetailsShareOneBound(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	_, store, tools := historyTask(t, d, "trace-bytes")
	intent, err := store.AddIntent(map[string]any{"summary": "long outputs"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	details := []string{"short", strings.Repeat("<p>\u00e9</p>\n", 4000), "HTTP/1.1 200 OK\n" + strings.Repeat("y", 40000), strings.Repeat("z", 3000)}
	var steps []int64
	for _, detail := range details {
		id, err := store.AppendActivity(db.Activity{NodeID: &intent, Worker: "w", Kind: "result", Tool: "HTTP", Summary: "s", Detail: detail})
		if err != nil {
			t.Fatal(err)
		}
		steps = append(steps, id)
	}
	read := func(ids ...int64) (map[string]any, int) {
		t.Helper()
		raw, _ := json.Marshal(map[string]any{"intent_id": intent, "step_ids": ids})
		res, err := tools.getWorkerTrace().Call(t.Context(), raw, nil)
		if err != nil || res.IsError {
			t.Fatalf("read %v: %v %s", ids, err, res.Flatten())
		}
		var out map[string]any
		if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
			t.Fatal(err)
		}
		return out, len(res.Flatten())
	}

	got, size := read(steps...)
	if size > maxHistoryReadBytes+1500 || size < maxHistoryReadBytes-1500 {
		t.Errorf("result of %d bytes, want about %d", size, maxHistoryReadBytes)
	}
	for i, raw := range got["steps"].([]any) {
		step := raw.(map[string]any)
		detail, long := step["detail"].(string), i == 1 || i == 2
		if (step["detail_cut"] == true) != long || !strings.HasPrefix(details[i], detail) || (len(detail) < len(details[i])) != long {
			t.Errorf("step %d: %d of %d bytes, detail_cut=%v", i, len(detail), len(details[i]), step["detail_cut"])
		}
		if long && step["detail_bytes"] != float64(len(details[i])) {
			t.Errorf("step %d: detail_bytes=%v, want %d", i, step["detail_bytes"], len(details[i]))
		}
	}
	if notice, _ := got["notice"].(string); !strings.Contains(notice, fmt.Sprint(steps[1:3])) || got["omitted_step_ids"] != nil {
		t.Errorf("notice = %q, omitted_step_ids = %v", notice, got["omitted_step_ids"])
	}

	got, _ = read(steps[2])
	step := got["steps"].([]any)[0].(map[string]any)
	if step["detail"] != details[2] || step["detail_cut"] != nil || got["notice"] != nil {
		t.Errorf("a step alone was cut or announced: cut=%v notice=%v", step["detail_cut"], got["notice"])
	}
}

// The bound counts what the result holds: markup takes six bytes a character
// there. A cut never leaves half a character.
func TestStepDetailsAreMeasuredInTheResult(t *testing.T) {
	t.Parallel()
	steps := []map[string]any{
		{"step_id": int64(1), "detail": strings.Repeat("<", 5000)},
		{"step_id": int64(2), "detail": strings.Repeat("y", 5000)},
	}
	if cut := shortenStepDetails(steps); !slices.Equal(cut, []int64{1}) {
		t.Errorf("cut = %v, want the step with markup", cut)
	}
	if total := jsonLen(steps[0]["detail"].(string)) + jsonLen(steps[1]["detail"].(string)); total > maxHistoryReadBytes {
		t.Errorf("details take %d bytes, want at most %d", total, maxHistoryReadBytes)
	}
	text := strings.Repeat("\u20ac", 400)
	for limit := 20; limit < 200; limit++ {
		if head := headWithin(text, limit); !strings.HasPrefix(text, head) || jsonLen(head) > limit || jsonLen(head) < limit-3 {
			t.Fatalf("limit %d: head of %d bytes: %q", limit, jsonLen(head), head)
		}
	}
}

func TestFairShareKeepsShortItemsWhole(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		sizes  []int
		budget int
		want   int
	}{
		{[]int{10, 20, 30}, 100, 1 << 40},
		{[]int{50, 50}, 100, 1 << 40},
		{[]int{100, 10, 100}, 100, 45},
		{[]int{90, 80, 70}, 90, 30},
	} {
		got := fairShare(tc.sizes, tc.budget)
		if tc.want == 1<<40 {
			if got < slices.Max(tc.sizes) {
				t.Errorf("%v in %d: share %d cuts an item that fits", tc.sizes, tc.budget, got)
			}
			continue
		}
		if got != tc.want {
			t.Errorf("%v in %d: share %d, want %d", tc.sizes, tc.budget, got, tc.want)
		}
	}
}

// Existing databases hold the earlier texts and a schema that requires id: the
// agent must still see ids, be allowed to send it alone, and not be held at 5
// steps. What an operator wrote stays.
func TestStoredHistoryToolsAreUpgraded(t *testing.T) {
	t.Parallel()
	stored := func(raw string) map[string]any {
		var schema map[string]any
		if err := json.Unmarshal([]byte(raw), &schema); err != nil {
			t.Fatal(err)
		}
		return schema
	}
	field := func(tool actool.CoreTool, name string) string {
		props, _ := tool.InputSchema()["properties"].(map[string]any)
		prop, _ := props[name].(map[string]any)
		desc, _ := prop["description"].(string)
		return desc
	}
	tools := NewToolSet(nil, "")

	const oldNode = `{"type":"object","required":["id"],"properties":{"id":{"type":"integer","description":"operator id text"}}}`
	input := stored(oldNode)
	for _, desc := range []string{legacyNodeDetailDescription, legacyNodeDetailDescriptionAssets} {
		node := DecorateTool(tools.nodeDetail(), desc, input)
		if node.Description() != nodeDetailDescription {
			t.Errorf("description not upgraded: %q", node.Description())
		}
		if err := actool.ValidateInput(node.InputSchema(), json.RawMessage(`{"ids":[1,2]}`)); err != nil {
			t.Errorf("ids alone refused: %v", err)
		}
		if err := actool.ValidateInput(node.InputSchema(), json.RawMessage(`{"ids":"1,2"}`)); err == nil {
			t.Error("the upgraded schema does not describe ids")
		}
		if field(node, "id") != "operator id text" {
			t.Errorf("operator text of id lost: %q", field(node, "id"))
		}
	}
	if !reflect.DeepEqual(input, stored(oldNode)) {
		t.Errorf("the stored schema was changed in place: %v", input)
	}
	current := nodeDetailSchema()
	current["properties"].(map[string]any)["ids"].(map[string]any)["description"] = "operator ids text"
	custom := DecorateTool(tools.nodeDetail(), "operator description", current)
	if custom.Description() != "operator description" || field(custom, "ids") != "operator ids text" {
		t.Errorf("operator texts lost: %q, %q", custom.Description(), field(custom, "ids"))
	}

	const oldTrace = `{"type":"object","required":["intent_id"],"properties":{"intent_id":{"type":"integer"},"q":{"type":"string","description":"operator q"},
		"step_ids":{"type":"array","items":{"type":"integer"},"description":"step_ids to fetch (at most 5 per call - extras beyond the first 5 are listed in omitted_step_ids)"}}}`
	input = stored(oldTrace)
	trace := DecorateTool(tools.getWorkerTrace(), "operator intro; at most 5 per call - extras are dropped after the first 5 and reported", input)
	if want := "operator intro; at most 12 per call - extras are dropped after the first 12 and reported"; trace.Description() != want {
		t.Errorf("trace description = %q", trace.Description())
	}
	if want := "step_ids to fetch (at most 12 per call - extras beyond the first 12 are listed in omitted_step_ids)"; field(trace, "step_ids") != want {
		t.Errorf("step_ids text = %q", field(trace, "step_ids"))
	}
	if field(trace, "q") != "operator q" || !reflect.DeepEqual(input, stored(oldTrace)) {
		t.Error("the stored trace schema was changed in place or lost an operator text")
	}
	if err := actool.ValidateInput(trace.InputSchema(), json.RawMessage(`{"step_ids":[1]}`)); err == nil {
		t.Error("intent_id is no longer required")
	}
	if fresh := tools.getWorkerTrace(); !strings.Contains(fresh.Description(), "at most 12 per call") || !strings.Contains(field(fresh, "step_ids"), "at most 12 per call") {
		t.Error("the default texts do not name the step limit")
	}
}

// The planner is told to batch by a code-owned rule that an edited prompt body
// cannot drop, that names the real limits and forbids no read.
func TestPlannerIsToldToBatchReads(t *testing.T) {
	prev := PromptOverride()
	t.Cleanup(func() { SetPromptOverride(prev) })
	SetPromptOverride(func(string) (string, bool) { return "BARE BODY", true })
	for _, compact := range []bool{false, true} {
		if n := strings.Count(plannerSystemWithMode("goal", "/data", "/work", compact), plannerHistoryReadsRule); n != 1 {
			t.Errorf("compact=%v: rule rendered %d times, want 1", compact, n)
		}
	}
	if sys := workerSystem("", "", "/data", "/run"); strings.Contains(sys, plannerHistoryReadsRule) {
		t.Error("the worker prompt carries the planner's rule")
	}
	for _, want := range []string{
		fmt.Sprintf("ids=[...] takes up to %d nodes", maxNodeDetailIDs),
		fmt.Sprintf("step_ids=[...] up to %d steps", maxTraceStepIDs),
		"get_worker_output", "never a ban",
	} {
		if !strings.Contains(plannerHistoryReadsRule, want) {
			t.Errorf("the rule does not say %q", want)
		}
	}
}
