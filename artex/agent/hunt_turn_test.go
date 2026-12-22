package agent

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
)

// A changing call that fails, or that is refused after the guard let it through,
// does not keep the turn of its test account.
func TestFailedCallGivesItsTurnBack(t *testing.T) {
	intercept.SetHuntLeases(true)
	t.Cleanup(func() { intercept.SetHuntLeases(false) })
	for name, schema := range map[string]map[string]any{
		"it fails":   {"type": "object"},
		"is refused": {"type": "object", "properties": map[string]any{"why": map[string]any{"type": "string"}}, "required": []any{"why"}},
	} {
		sg := intercept.NewStatefulTargetGuard()
		now := time.Unix(1_800_000_000, 0)
		sg.SetClock(func() time.Time { return now })
		sg.RecordBaseline("1", "shop.acme.test")
		turn, ran := 0, false
		provider := captureUsageProvider{stream: func(_ context.Context, yield func(llm.StreamEvent, error) bool) {
			turn++
			events := []llm.StreamEvent{{Type: llm.SETextDelta, Text: "done"}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}}
			if turn == 1 {
				events = []llm.StreamEvent{
					{Type: llm.SEToolUseStart, ToolID: "c1", ToolName: "Bash"},
					{Type: llm.SEToolInputJSON, Text: `{"command":"curl -X POST https://shop.acme.test/api/me -d name=x"}`},
					{Type: llm.SEMessageDelta, StopReason: "tool_use"},
				}
			}
			for _, event := range events {
				if !yield(event, nil) {
					return
				}
			}
		}}
		bash := tool.Build(tool.Spec{Name: "Bash", Schema: schema, Run: func(context.Context, json.RawMessage, *tool.ToolContext) (tool.Result, error) {
			ran = true
			return tool.Errorf("no route to host"), nil
		}})
		ctx := intercept.WithStatefulActor(intercept.WithStatefulGuard(t.Context(), sg), "1", 7)
		if _, _, err := captureRun(ctx, agentcore.Options{Provider: provider, Tools: []tool.CoreTool{bash}, Hooks: guard.New().Hooks(),
			PermissionMode: permission.ModeBypass, WorkingDir: t.TempDir(), MaxTurns: 2}, "go", nil); err != nil {
			t.Fatal(err)
		}
		if st := sg.LeaseStatuses("1", "shop.acme.test"); len(st) != 1 || ran != (name == "it fails") {
			t.Fatalf("%s: the call held %+v, ran %v", name, st, ran)
		}
		now = now.Add(31 * time.Second)
		if ok, by := sg.AcquireMutationLease("1", "shop.acme.test", 8); !ok {
			t.Errorf("%s: still held by #%d", name, by)
		}
	}
}
