package server

import (
	"context"
	"encoding/json"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func TestSharedBrowserToolPanelBoundary(t *testing.T) {
	for _, tc := range []struct {
		name    string
		blocked bool
	}{
		{"browser_run_code_unsafe", true},
		{"mcp__playwright__browser_run_code_unsafe", true},
		{"mcp__playwright__browser_file_upload", true},
		{"mcp__playwright__browser_drop", true},
		{"mcp__playwright__browser_snapshot", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			inner := actool.Build(actool.Spec{Name: tc.name, Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
				called = true
				return actool.Text("fixture"), nil
			}})
			if exposed := filterSharedBrowserTools([]actool.CoreTool{inner}); (len(exposed) == 0) != tc.blocked {
				t.Fatalf("unexpected visibility for %s", tc.name)
			}
			tool := &sharedBrowserTool{CoreTool: inner}
			res, err := tool.Call(t.Context(), json.RawMessage(`{}`), nil)
			if err != nil || res.IsError != tc.blocked || called == tc.blocked {
				t.Errorf("blocked=%t: called=%t result=%+v err=%v", tc.blocked, called, res, err)
			}
		})
	}
}
