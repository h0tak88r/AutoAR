package agent

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestIntentWorkspacePathReferences(t *testing.T) {
	for _, s := range []string{
		"/workspace/main", "Open `/workspace/main/notes.md`",
		"Check (/workspace/i42).", "Notes in /workspace/i12.",
		"path=/workspace/i2/report.txt", "Read:\n/workspace/main",
		"Read /workspace/main/uploads/../notes.md",
		"Read /workspace/main/uploads/..",
		"Read /workspace/main/uploads/..,",
		"Read /workspace/main/uploads/...",
		"Read /workspace/main/uploads/sub/../../notes.md",
		`Read /workspace/main/uploads\..\notes.md`,
		"Read /workspace/main/uploads_other/test.txt",
		"Read /workspace/main/uploads/test.txt and /workspace/main/notes.md",
		"Read /workspace/main/uploads/a.txt,/workspace/main/notes.md",
		"Read /workspace/main/uploads/a.txt;/workspace/i2/n.md",
		"Read /workspace/main/uploads/a.txt|/workspace/i2/n.md",
		"Read /workspace/main/uploads/a.txt,(/workspace/main/notes.md)",
		"Read /workspace/main/uploads/..,/workspace/main/uploads/b.txt",
		"Compare /workspace/main/uploads/a.txt:/workspace/main/notes.md",
		"Copy /workspace/main/uploads/a.txt->/workspace/i2/n.md",
		"Read /workspace/main/uploads/workspace/main/../../../notes.md",
		`Read /workspace/main/uploads/workspace/main\..\notes.md`,
		"/workspace/main /workspace/i1",
	} {
		if !containsPrivateIntentWorkspace(s) {
			t.Errorf("missed private directory in %q", s)
		}
	}
	for _, s := range []string{
		"Read ../shared/notes.md", "Read reports/summary.txt", "/workspace/main.go",
		"/workspace/maintenance", "/workspace/i4200notes", "/workspace/i42.bak",
		"Read https://example.invalid/workspace/main/index", "/other/workspace/main",
		"Read /workspace/main/uploads/test.txt and report its contents.",
		"Check (/workspace/main/uploads/report.txt).",
		"List `/workspace/main/uploads`",
		"Inspect /workspace/main/uploads/sub/data.json, then record a fact.",
		"Read /workspace/main/uploads/a.txt,/workspace/main/uploads/b.txt",
		"Compare /workspace/main/uploads/a.txt:/workspace/main/uploads/b.txt",
		"Read /workspace/main/uploads/annual report (final), v2.txt",
	} {
		if containsPrivateIntentWorkspace(s) {
			t.Errorf("unexpected private directory in %q", s)
		}
	}
}

func TestAddOneIntentRejectsPrivateWorkspaceWithSharedHint(t *testing.T) {
	t.Parallel()
	ts := NewToolSet(nil, "planner")
	for _, summary := range []string{
		"Read /workspace/main/notes.md",
		"Reuse helper from /workspace/i42/exploit.py",
		"Read /workspace/main/uploads/../notes.md",
	} {
		id, err := ts.addOneIntent(intentItem{Summary: summary})
		if err == nil || id != 0 {
			t.Fatalf("addOneIntent(%q) = (%d, %v), want error", summary, id, err)
		}
		if !strings.Contains(err.Error(), "private workspace") || !strings.Contains(err.Error(), "../shared/<file>") {
			t.Fatalf("addOneIntent(%q) error = %q, want private workspace and ../shared/<file> hint", summary, err.Error())
		}
	}
}

func TestAddIntentRejectsPrivateWorkspace(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("workspace path checks", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	tool := NewToolSet(d.Exploration(task.ExplorationID), "planner").addIntent()

	single := callGuardTool(t, tool, `{"summary":"Read /workspace/main/notes.md"}`)
	if !single.IsError || !strings.Contains(single.Flatten(), "private workspace") || !strings.Contains(single.Flatten(), "../shared/<file>") {
		t.Fatalf("private path returned %s", single.Flatten())
	}
	upload := callGuardTool(t, tool, `{"summary":"Read /workspace/main/uploads/test.txt and record its contents"}`)
	if upload.IsError {
		t.Fatalf("uploaded task file path was rejected: %s", upload.Flatten())
	}
	result := callGuardTool(t, tool, `{"intents":[{"summary":"Review ./local.md"},{"summary":"Read /workspace/i42/note.txt"},{"summary":"Read ../shared/notes.md"}]}`)
	var batch struct {
		IDs    []int64           `json:"ids"`
		Errors map[string]string `json:"errors"`
	}
	if err := json.Unmarshal([]byte(result.Flatten()), &batch); err != nil {
		t.Fatal(result.Flatten())
	}
	if len(batch.IDs) != 3 || batch.IDs[0] <= 0 || batch.IDs[1] != 0 || batch.IDs[2] <= 0 ||
		len(batch.Errors) != 1 || !strings.Contains(batch.Errors["1"], "private workspace") || !strings.Contains(batch.Errors["1"], "../shared/<file>") {
		t.Fatalf("unexpected batch result %s", result.Flatten())
	}
}

func TestPlannerPrivateWorkspaceNotice(t *testing.T) {
	for _, compact := range []bool{false, true} {
		prompt := plannerSystemWithMode("fixture", t.TempDir(), "/workspace/main", compact)
		if !strings.Contains(prompt, "/workspace/main directory is private") ||
			!strings.Contains(prompt, "another worker's /workspace/i<N>") ||
			!strings.Contains(prompt, "../shared/<file>") {
			t.Errorf("private workspace or shared handoff notice missing (compact=%t)", compact)
		}
	}
}
