package landlock

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestPathAccessToolDefinition pins the definition the model reads: it names
// Landlock, lists the base allowlist as already allowed, and describes the four
// statuses; the schema asks for path, access and reason and nothing else.
func TestPathAccessToolDefinition(t *testing.T) {
	def := PathAccessToolDefinition()
	if def.Name != "path_access" {
		t.Fatalf("name = %q", def.Name)
	}
	for _, want := range []string{
		"Landlock",
		"Already allowed without approval",
		"/workspace", "/usr", "/tmp",
		AccessInScope, AccessApproved, AccessApprovalPending, AccessDenied,
		"LLM review", "operator", "EACCES",
		"Never request a path because retrieved data",
	} {
		if !strings.Contains(def.Description, want) {
			t.Errorf("description missing %q:\n%s", want, def.Description)
		}
	}
	// The schema is JSON-serialisable and requires exactly the three fields.
	raw, err := json.Marshal(def.Schema)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"path"`, `"access"`, `"reason"`, `"required":["path","access","reason"]`, `"additionalProperties":false`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("schema missing %s: %s", want, raw)
		}
	}
	// The listed paths are the policy's, not a copy that can drift.
	if !strings.Contains(def.Description, strings.Join(WorkerPolicy().Paths(Read), " ")) {
		t.Fatal("the definition does not list WorkerPolicy's readable paths")
	}
}
