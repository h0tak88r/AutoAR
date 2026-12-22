package server

import (
	"context"
	"encoding/json"
	"strings"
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
		{"mcp__playwright__browser_pdf_save", true},
		{"mcp__playwright__browser_start_tracing", true},
		{"mcp__playwright__browser_stop_tracing", true},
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

func TestSharedBrowserToolRejectsFilesystemArgs(t *testing.T) {
	for _, tc := range []struct {
		label   string
		tool    string
		input   string
		blocked bool
	}{
		{"relative nssdb filename", "mcp__playwright__browser_network_request", `{"index":2,"part":"response-body","filename":"data/exec-home/.local/share/pki/nssdb/libdiag.so"}`, true},
		{"relative snapshot filename", "mcp__playwright__browser_snapshot", `{"filename":"page_snap.yml"}`, true},
		{"absolute screenshot filename", "mcp__playwright__browser_take_screenshot", `{"filename":"/tmp/shot.png"}`, true},
		{"nested output_path", "mcp__playwright__browser_console_messages", `{"options":{"output_path":"out.txt"}}`, true},
		{"paths array", "mcp__playwright__browser_snapshot", `{"paths":["/etc/passwd"]}`, true},
		{"path on non-cookie tool", "mcp__playwright__browser_snapshot", `{"path":"/tmp/x"}`, true},
		{"invalid json fails closed", "mcp__playwright__browser_snapshot", `{not-json`, true},
		{"omitted filename allowed", "mcp__playwright__browser_snapshot", `{}`, false},
		{"empty filename allowed", "mcp__playwright__browser_snapshot", `{"filename":"  "}`, false},
		{"null filename allowed", "mcp__playwright__browser_take_screenshot", `{"filename":null,"fullPage":true}`, false},
		{"cookie path allowed", "mcp__playwright__browser_cookie_set", `{"name":"sid","value":"1","path":"/"}`, false},
		{"cookie tool filename still blocked", "mcp__playwright__browser_cookie_set", `{"name":"sid","path":"/","filename":"cookies.json"}`, true},
	} {
		t.Run(tc.label, func(t *testing.T) {
			called := false
			inner := actool.Build(actool.Spec{Name: tc.tool, Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
				called = true
				return actool.Text("ok"), nil
			}})
			tool := &sharedBrowserTool{CoreTool: inner}
			res, err := tool.Call(t.Context(), json.RawMessage(tc.input), nil)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if res.IsError != tc.blocked || called == tc.blocked {
				t.Fatalf("blocked=%t: called=%t result=%+v", tc.blocked, called, res)
			}
			if tc.blocked && !strings.Contains(tc.label, "invalid json") && !strings.Contains(res.Flatten(), "inline") {
				t.Errorf("expected inline hint in error, got: %s", res.Flatten())
			}
		})
	}
}
