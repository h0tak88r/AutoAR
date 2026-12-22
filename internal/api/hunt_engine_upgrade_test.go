package api

// What an agent that knew hunt_runs before the hunt engine sends after the update.

import (
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
)

func TestHuntRunsMCPOldCallers(t *testing.T) {
	r, tok := mcpTestSetup(t)
	huntTestDB(t)
	if err := db.SetSetting("mcp_token", tok); err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateRun(db.HuntRun{Target: "app.acme.example", Program: "acme", Platform: "h1", Status: db.RunDone}); err != nil {
		t.Fatal(err)
	}
	e := newFakeEngine(t)
	call := func(args map[string]any) (string, bool) {
		_, out := mcpCall(t, r, tok, "tools/call", map[string]any{"name": "hunt_runs", "arguments": args}, 1)
		return mcpRPCText(t, out)
	}
	create := map[string]any{"action": "create", "program": "acme", "platform": "h1", "target": "app.acme.example", "budget_tool_calls": 50, "start": false}
	if text, isErr := call(create); !isErr || len(e.created) != 0 {
		t.Errorf("start=false started a hunt: %s", text)
	}
	create["start"] = true
	if text, isErr := call(create); isErr || len(e.created) != 1 || !strings.Contains(text, "budget_tool_calls") {
		t.Errorf("the caller is not told that its budget has no effect: %s", text)
	}
	delete(create, "budget_tool_calls")
	delete(create, "start")
	if text, isErr := call(create); isErr || len(e.created) != 2 || strings.Contains(text, "budget_tool_calls") {
		t.Errorf("plain create: %s", text)
	}
	if text, isErr := call(map[string]any{"action": "list"}); isErr || !strings.Contains(text, "1 old") {
		t.Errorf("list hides the runs from before the engine without a word: %s", text)
	}
}
