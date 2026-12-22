package guard

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/hook"
)

// An agent can call an MCP tool through ExecuteExtraTool or by its own name.
func mcpCalls(tool string) []hook.Event {
	return []hook.Event{
		{ToolName: "ExecuteExtraTool", Input: []byte(`{"tool_name":"` + tool + `","params":{"country":"eg"}}`)},
		{ToolName: tool, Input: []byte(`{"country":"eg"}`)},
	}
}

func TestRulesMeetAnMCPToolCalledByItsOwnName(t *testing.T) {
	ic := intercept.New(nil)
	ic.SetRulesForTest([]db.InterceptRule{{ID: 1, Name: "no writes", Enabled: true, Priority: 50,
		MatchTarget: "tool_name", MatchType: "regex", Action: "deny", Pattern: `^mcp__tracker__write$`, Message: "read only"}})
	for _, ev := range mcpCalls("mcp__tracker__write") {
		if block, msg := pre(NewWithInterceptor(ic), context.Background(), ev.ToolName, string(ev.Input)); !block || !strings.Contains(msg, "read only") {
			t.Errorf("%s: block=%v msg=%q, want the deny", ev.ToolName, block, msg)
		}
	}
}

// A person approves every call to a connector its owner calls sensitive: whichever
// agent calls it, by whichever name, with Turbo on, and with any list of checked tools.
func TestSensitiveConnectorAlwaysAsks(t *testing.T) {
	rule := func(id int64, name, action string, priority int) db.InterceptRule {
		return db.InterceptRule{ID: id, Name: name, Enabled: true, Priority: priority, Message: "sensitive",
			MatchTarget: "tool_name", MatchType: "regex", Action: action, Pattern: `^mcp__sms__`}
	}
	rules := []db.InterceptRule{
		rule(3, "allow the connector", "allow", 2000),
		rule(1, intercept.ConnectorRulePrefix+"sms", "ask", 1000),
		rule(2, "AutoAR: never approve sms automatically", "deny", 999),
	}
	stopped, cancel := context.WithCancel(context.Background())
	cancel() // an ask answers at once then, and says so
	ctx := intercept.WithTargetScope(intercept.WithTaskContext(stopped, "7", "worker", nil), intercept.TargetScope{
		TaskID: "7", Turbo: func() bool { return true },
	})
	for _, enabled := range [][]string{nil, {"Bash"}} {
		ic := intercept.New(nil)
		ic.SetRulesForTest(rules, enabled...)
		if dec, ok := ic.MatchConnector("mcp__sms__buy", []byte(`{}`)); !ok || dec.Action != "ask" || !dec.HumanOnly {
			t.Fatalf("checked tools %q: decision %+v, %v; want an ask only a person answers", enabled, dec, ok)
		}
		for name, g := range map[string]*Guard{"worker and chats": NewWithInterceptor(ic), "planner and main agent": NewTargetOnly(ic)} {
			for _, ev := range mcpCalls("mcp__sms__buy") {
				if block, msg := pre(g, ctx, ev.ToolName, string(ev.Input)); !block || !strings.Contains(msg, "work cancelled") {
					t.Errorf("%s, checked tools %q, %s: block=%v msg=%q, want the question to a person", name, enabled, ev.ToolName, block, msg)
				}
			}
		}
	}
	// Other connectors work as before.
	ic := intercept.New(nil)
	ic.SetRulesForTest(rules, "Bash")
	for _, ev := range mcpCalls("mcp__notes__read") {
		if block, msg := pre(NewWithInterceptor(ic), ctx, ev.ToolName, string(ev.Input)); block {
			t.Errorf("%s of another connector is blocked: %s", ev.ToolName, msg)
		}
	}
}
