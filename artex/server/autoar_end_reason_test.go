package server

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// The page of a failed hunt says why, in the provider's own sentence.
func TestFailedTaskSaysWhy(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })
	s := &Server{m: m, engine: NewEngine(m), autoar: testAutoARMode("")}
	task, _ := resumeTestTask(t, m)
	reason := func() string {
		t.Helper()
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, signAs(httptest.NewRequest("GET", "/api/tasks/"+task.ID, nil), "bob", "member", time.Now()))
		var out TaskDTO
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != 200 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		return out.EndReason
	}
	if _, err := task.Store.AppendActivity(db.Activity{Worker: "planner", Kind: "result", IsError: true,
		Summary: `Goal decomposition failed: openai: status 503: {"error":{"code":"503","message":"no worker model is available. DeepSeek: \"no key\"","type":"server_error"}}`}); err != nil {
		t.Fatal(err)
	}
	if got := reason(); got != "" {
		t.Errorf("a running task has an end reason: %q", got)
	}
	if won, err := m.SetTaskStatusGuarded(task.ID, "failed", ""); err != nil || !won {
		t.Fatal(won, err)
	}
	if got := reason(); got != `no worker model is available. DeepSeek: "no key"` {
		t.Errorf("reason %q", got)
	}
	if _, err := task.Store.AppendActivity(db.Activity{Worker: "system", Kind: "text", Summary: "Ended: 1000 checks.", Metadata: json.RawMessage(`{"hunt_end":true}`)}); err != nil {
		t.Fatal(err)
	}
	if got := reason(); !strings.HasPrefix(got, "Ended: 1000") {
		t.Errorf("reason of a limit %q", got)
	}
	// Started again, more checks, ended by a person: the limit is not why.
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if _, err := task.Store.AddNode(db.KindIntent, map[string]any{"summary": "one more"}, 1, "open", "planner", nil); err != nil {
		t.Fatal(err)
	}
	if won, err := m.SetTaskStatusGuarded(task.ID, "done", ""); err != nil || !won {
		t.Fatal(won, err)
	}
	if got := reason(); got != "" {
		t.Errorf("the reason of the run before: %q", got)
	}
}
