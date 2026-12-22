package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// The first fact that says of a host that its sign-in needs a person sends the worker
// to the operator. A result about a second factor is no question.
func TestBlockedSignInGoesToTheOperator(t *testing.T) {
	was := HuntingRulesOn()
	SetHuntingRules(true)
	t.Cleanup(func() { SetHuntingRules(was) })
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("blocked sign-in", "Test the console", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)
	intent, err := store.AddIntent(map[string]any{"summary": "map the console signed in"}, 0, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	w := NewToolSet(store, "work#1")
	w.SetTaskID(task.ID)
	w.SetAssetStore(d.Assets(), d.Assets().Companies())
	w.SetOwnerNode(intent)
	for _, c := range []struct {
		summary, outcome, host string
		ask                    bool
	}{
		{"admin.example.test sign-in stops at a second-factor step, so no route was mapped", "blocked", "admin.example.test", true},
		{"admin.example.test still wants the second factor", "blocked", "admin.example.test", false},
		{"billing.example.test shows a sign-in behind an hCaptcha widget", "incomplete", "billing.example.test", true},
		{"partners.example.test sends everybody to a single sign-on page out of scope", "blocked", "partners.example.test", true},
		{"The second factor of app.example.test cannot be skipped", "negative", "app.example.test", false},
		{"portal.example.test answers 503", "incomplete", "portal.example.test", false},
	} {
		raw, _ := json.Marshal(map[string]any{"facts": []any{map[string]any{"summary": c.summary, "outcome": c.outcome, "observation_scope": map[string]any{"host": c.host}}}})
		got := false
		res, err := w.recordFact().Call(WithPersonSignIn(t.Context(), func() { got = true }), raw, nil)
		if err != nil || res.IsError {
			t.Fatal(err, res.Flatten())
		}
		if got != c.ask {
			t.Errorf("%s: asked %v, want %v", c.summary, got, c.ask)
		}
		if strings.Contains(res.Flatten(), "ask_operator") {
			t.Errorf("an instruction in tool output, which workers do not follow: %s", res.Flatten())
		}
	}
}
