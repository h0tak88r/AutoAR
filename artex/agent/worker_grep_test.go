package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

func TestWorkerDefaultToolsIncludeBoundedGrep(t *testing.T) {
	t.Parallel()
	got := map[string]bool{}
	tools := workerDefaultTools(t.TempDir())
	for _, tl := range tools {
		got[tl.Name()] = true
		if tl.Name() == "Grep" {
			if _, ok := tl.(*confinedFileTool); !ok {
				t.Fatalf("worker Grep is %T, want *confinedFileTool", tl)
			}
			if !reflect.DeepEqual(tl.InputSchema(), actool.NewGrep().InputSchema()) || !tl.IsReadOnly(nil) {
				t.Error("worker Grep must keep the SDK schema and read-only flag")
			}
			if desc := tl.Description(); !strings.Contains(desc, "(?m)") || strings.Contains(desc, "ripgrep") ||
				!strings.Contains(desc, "current working directory") || !strings.Contains(desc, "relative path") {
				t.Errorf("expected confined search guidance with path boundaries and multiline anchors, got %q", desc)
			}
		}
	}
	for _, want := range []string{"Bash", "Read", "Write", "Edit", "LS", "Grep", "sleep"} {
		if !got[want] {
			t.Errorf("worker default tools missing %q: %v", want, got)
		}
	}
	for _, unwanted := range []string{"MultiEdit", "Glob"} {
		if got[unwanted] {
			t.Errorf("worker default tools should not include %q: %v", unwanted, got)
		}
	}
}

func TestWorkerPromptPrefersGrep(t *testing.T) {
	t.Parallel()
	tools := workerDefaultTools(t.TempDir())
	body, _ := workerSystemParts("", "", "/data", "/work")
	note := workerSearchNotice(body, tools)
	for _, want := range []string{
		"Prefer the confined Grep tool over Bash", "intent directory",
		"Grep reaches only the current working directory (your intent directory)", "relative paths", "task root", "persisted-output message", "spill files of other tasks",
		"head_limit/offset", "only to a reported offset", "Restart at offset 0", "before glob/type filters",
		"directory or exact path", "Bound shell pipelines", "incomplete coverage", "even without matches",
	} {
		if !strings.Contains(note, want) {
			t.Errorf("missing %q in resource guidance: %q", want, note)
		}
	}
	legacy := "**File search**: Use head_limit/offset."
	extra := workerSearchNotice(legacy, tools)
	if !strings.Contains(extra, "Grep tool") || !strings.Contains(extra, "Grep reaches only the current working directory (your intent directory)") ||
		!strings.Contains(extra, "directory or exact path") || !strings.Contains(extra, "incomplete coverage") ||
		strings.Contains(extra, "head_limit") || workerSearchNotice(legacy+extra, tools) != "" || workerSearchNotice(legacy, nil) != "" {
		t.Fatalf("stored guidance: %q", extra)
	}
	if workerSearchNotice(body+note, tools) != "" || workerSearchNotice(body, nil) != "" {
		t.Error("duplicated guidance or advertised a missing tool")
	}
}

func TestWorkerSearchNoticeWithoutBash(t *testing.T) {
	t.Parallel()
	const saved = "Grep reaches only the current working directory (your intent directory)."
	tools := []actool.CoreTool{actool.NewGrep()}
	note := workerSearchNotice(saved, tools)
	if strings.Contains(note, "Bash") || strings.Contains(note, saved) || !strings.Contains(note, `relative paths or "."`) ||
		!strings.Contains(note, "incomplete coverage") || workerSearchNotice(saved+note, tools) != "" {
		t.Errorf("unexpected Grep-only guidance: %q", note)
	}
}

func TestWorkerGrepStoredPrompt(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("worker prompt", "check local documents", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := d.Exploration(task.ExplorationID)
	oldPrompt, oldResolve := PromptOverride(), ToolResolve()
	defer SetPromptOverride(oldPrompt)
	defer SetToolResolve(oldResolve)
	const saved = "Stored instructions for {{.DataDir}}\n**File search**: Keep local edits."
	base := t.TempDir()
	SetPromptOverride(func(key string) (string, bool) { return saved, key == "worker" })
	for _, enabled := range []bool{true, false} {
		SetToolResolve(func(_ context.Context, _ string, tools []actool.CoreTool) []actool.CoreTool {
			return slices.DeleteFunc(tools, func(t actool.CoreTool) bool { return !enabled && t.Name() == "Grep" })
		})
		id, err := ts.AddNode("intent", map[string]any{"summary": "review local documents"}, 0, "running", "planner", nil)
		if err != nil {
			t.Fatal(err)
		}
		intent := &db.Node{ID: id, Payload: json.RawMessage(`{"summary":"review local documents"}`)}
		prov := &scriptedAdversarialProvider{}
		if enabled {
			dir := EnsureRunDir(base, task.ID, id)
			if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("sample first\nsample second\n"), 0644); err != nil {
				t.Fatal(err)
			}
			prov.steps = []scriptedStep{func(llm.CompletionRequest) (llm.Message, string) {
				return toolCallMsg(toolCall("search", "Grep", map[string]any{
					"pattern": "sample", "output_mode": "content", "head_limit": 1,
				}))
			}}
		}
		w := NewWorker(prov, "test-model", base, nil, 0, 4)
		w.SetNonStreaming(func() bool { return true })
		if _, _, err := w.Execute(t.Context(), "work#1", task.ID, d.Assets(), ts, intent, passHooks{}, nil, nil, nil); err != nil {
			t.Fatal(err)
		}
		if len(prov.reqs) == 0 {
			t.Fatal("worker made no model request")
		}
		if enabled {
			out := lastToolResultText(prov.reqs[len(prov.reqs)-1], "search")
			if !strings.Contains(out, "notes.txt:1:sample first") || strings.Contains(out, "sample second") || !strings.Contains(out, "offset=1") {
				t.Fatalf("worker did not receive a bounded page: %q", out)
			}
		}
		req := prov.reqs[0]
		got := false
		for _, tool := range req.Tools {
			if tool.Name == "Grep" {
				got = true
				if !strings.Contains(tool.Description, "(?m)") || !strings.Contains(tool.Description, "current working directory") {
					t.Error("worker Grep guidance missing from the model request")
				}
			}
		}
		sys := strings.Join(req.System, "\n")
		if got != enabled || !strings.Contains(sys, "Stored instructions for "+base+"\n**File search**: Keep local edits.") ||
			strings.Contains(sys, "head_limit/offset") != enabled || strings.Contains(sys, "incomplete coverage") != enabled ||
			strings.Contains(sys, "Grep reaches only the current working directory (your intent directory)") != enabled {
			t.Errorf("enabled=%t, Grep=%t, stored prompt or conditional guidance mismatch", enabled, got)
		}
	}
}
