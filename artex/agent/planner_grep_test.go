package agent

import (
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

func TestPlannerDefaultToolsDescribeConfinedGrep(t *testing.T) {
	t.Parallel()
	tools := plannerDefaultTools(t.TempDir())
	var grep actool.CoreTool
	for _, tool := range tools {
		if tool.Name() == "Grep" {
			grep = tool
		}
	}
	if grep == nil {
		t.Fatal("planner default tools missing Grep")
	}
	if _, ok := grep.(*confinedFileTool); !ok {
		t.Fatalf("planner Grep is %T, want *confinedFileTool", grep)
	}
	desc := grep.Description()
	for _, want := range []string{"current working directory", "relative path", "(?m)"} {
		if !strings.Contains(desc, want) {
			t.Errorf("planner Grep description missing %q: %q", want, desc)
		}
	}
	if strings.Contains(desc, "ripgrep") {
		t.Errorf("planner Grep description still describes ripgrep: %q", desc)
	}
	if !reflect.DeepEqual(grep.InputSchema(), actool.NewGrep().InputSchema()) || !grep.IsReadOnly(json.RawMessage(`{}`)) {
		t.Error("planner Grep must keep the SDK schema and read-only flag")
	}
}

func TestPlannerSearchNoticeConditionalAndDeduplicated(t *testing.T) {
	t.Parallel()
	tools := append(plannerDefaultTools(t.TempDir()), NewToolSet(nil, "").PlannerTools()...)
	note := plannerSearchNotice("base prompt", tools)
	for _, want := range []string{
		"Prefer the confined Grep tool over Bash",
		"Grep reaches only the current working directory (the task's main directory)",
		`relative paths or "."`, "task root", "worker intent directories", "persisted-output message", "spill files of other tasks",
		"get_worker_output", "get_worker_trace", "node_detail", "Before workers start", "limited initial probes",
	} {
		if !strings.Contains(note, want) {
			t.Errorf("planner notice missing %q: %q", want, note)
		}
	}
	if plannerSearchNotice("base prompt"+note, tools) != "" {
		t.Error("planner notice was duplicated")
	}
	if plannerSearchNotice("base prompt", nil) != "" {
		t.Error("planner notice advertised a missing Grep tool")
	}
	withoutGrep := slices.DeleteFunc(tools, func(t actool.CoreTool) bool { return t.Name() == "Grep" })
	if plannerSearchNotice("base prompt", withoutGrep) != "" {
		t.Error("planner notice advertised a filtered-out Grep tool")
	}
}

func TestPlannerSearchNoticeFilteredReaders(t *testing.T) {
	t.Parallel()
	grep := actool.NewGrep()
	const saved = "Grep reaches only the current working directory (the task's main directory)."
	note := plannerSearchNotice(saved, []actool.CoreTool{grep, NewToolSet(nil, "").nodeDetail()})
	if strings.Contains(note, saved) || !strings.Contains(note, `relative paths or "."`) || !strings.Contains(note, "node_detail") {
		t.Errorf("incomplete or duplicated stored guidance: %q", note)
	}
	for _, name := range []string{"get_worker_trace", "get_worker_output", "Bash"} {
		if strings.Contains(note, name) {
			t.Errorf("notice advertises unavailable %s", name)
		}
	}
	only := plannerSearchNotice("base", []actool.CoreTool{grep})
	if !strings.Contains(only, "task's main directory") || strings.Contains(only, "get_worker_") || strings.Contains(only, "node_detail") {
		t.Errorf("unexpected Grep-only guidance: %q", only)
	}
}

func TestPlannerGrepStoredPrompt(t *testing.T) {
	t.Setenv("ARTEX_TOOL_RAG", "1")
	t.Setenv("ARTEX_TOOL_RAG_TOPK", "1")
	d := testDB(t)
	defer d.Close()
	oldPrompt, oldResolve := PromptOverride(), ToolResolve()
	defer SetPromptOverride(oldPrompt)
	defer SetToolResolve(oldResolve)
	const saved = "Stored planner instructions for {{.DataDir}}\nHandle local notes."
	SetPromptOverride(func(key string) (string, bool) { return saved, key == "planner" })
	for _, enabled := range []bool{true, false} {
		SetToolResolve(func(_ context.Context, _ string, tools []actool.CoreTool) []actool.CoreTool {
			return slices.DeleteFunc(tools, func(t actool.CoreTool) bool { return !enabled && t.Name() == "Grep" })
		})
		task, err := d.CreateTaskWithOptions("planner grep guidance", "Inspect local notes", db.TaskCreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		ts := d.Exploration(task.ExplorationID)
		if _, err := ts.AddNode(db.KindGoal, map[string]any{"text": "Inspect local notes"}, 0, "open", "goals", nil); err != nil {
			t.Fatal(err)
		}
		prov := &scriptedAdversarialProvider{steps: []scriptedStep{func(llm.CompletionRequest) (llm.Message, string) {
			return progressTool("add_intent", map[string]any{"summary": "Inspect the local notes and report gaps"}), "tool_use"
		}}}
		pl := NewPlanner(prov, "test-model", t.TempDir(), nil, 0, 2)
		pl.SetNonStreaming(func() bool { return true })
		if _, _, err := pl.Plan(context.Background(), task.ID, nil, ts, "Inspect local notes", nil, nil, nil); err != nil {
			t.Fatalf("enabled=%t: %v", enabled, err)
		}
		if len(prov.reqs) == 0 {
			t.Fatalf("enabled=%t: planner made no model request", enabled)
		}
		req := prov.reqs[0]
		offered := map[string]bool{}
		for _, tool := range req.Tools {
			offered[tool.Name] = true
			if tool.Name == "Grep" {
				if !strings.Contains(tool.Description, "current working directory") || !strings.Contains(tool.Description, "relative path") {
					t.Errorf("planner Grep tool description missing path guidance: %q", tool.Description)
				}
			}
		}
		sys := strings.Join(req.System, "\n")
		if offered["Grep"] != enabled {
			t.Fatalf("enabled=%t but Grep present=%t", enabled, offered["Grep"])
		}
		if !strings.Contains(sys, "Stored planner instructions for ") || !strings.Contains(sys, "Handle local notes.") {
			t.Errorf("stored planner prompt was not preserved")
		}
		_, notice, present := strings.Cut(sys, "Grep reaches only the current working directory (the task's main directory)")
		if present != enabled {
			t.Errorf("enabled=%t: planner prompt confinement notice mismatch (present=%t)", enabled, present)
		}
		for _, name := range []string{"get_worker_output", "get_worker_trace", "node_detail"} {
			if strings.Contains(notice, name) != (enabled && offered[name]) {
				t.Errorf("Grep enabled=%t: notice and projected tools disagree on %s", enabled, name)
			}
		}
		if err := d.DeleteTask(task.ID); err != nil {
			t.Fatal(err)
		}
	}
}
