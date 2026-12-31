package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

func TestSharedBrowserToolPanelBoundary(t *testing.T) {
	prev := agent.CurrentSandboxExecutor()
	agent.SetSandboxExecutor(nil)
	t.Cleanup(func() { agent.SetSandboxExecutor(prev) })

	for _, tc := range []struct {
		name    string
		blocked bool
	}{
		{"browser_run_code", true},
		{"mcp__playwright__browser_run_code", true},
		{"browser_run_code_unsafe", true},
		{"mcp__playwright__browser_run_code_unsafe", true},
		{"mcp__playwright__browser_file_upload", true},
		{"mcp__playwright__browser_drop", true},
		{"mcp__playwright__browser_pdf_save", true},
		{"mcp__playwright__browser_start_tracing", true},
		{"mcp__playwright__browser_stop_tracing", true},
		{"mcp__playwright__browser_install", true},
		{"mcp__playwright__browser_evaluate", false},
		{"mcp__playwright__browser_add_init_script", false},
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
	t.Parallel()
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

func TestSharedBrowserBlocksEvaluateInRequiredSandbox(t *testing.T) {
	prev := agent.CurrentSandboxExecutor()
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { agent.SetSandboxExecutor(prev) })

	const internalURL = "http://127.0.0.1:18080/internal-panel-api"
	codes := make([]string, 0, len(internalURL))
	for i := 0; i < len(internalURL); i++ {
		codes = append(codes, strconv.Itoa(int(internalURL[i])))
	}
	charCodePayload, err := json.Marshal(map[string]any{
		"function": fmt.Sprintf("() => { location.href = String.fromCharCode(%s); return 'navigating'; }", strings.Join(codes, ",")),
	})
	if err != nil {
		t.Fatal(err)
	}
	joinPayload, err := json.Marshal(map[string]any{
		"function": "() => { setTimeout(() => { location.href = ['http:', '', '127.0.0.1:20602', 'secret'].join('/'); }, 50); return 'scheduled'; }",
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := agent.WithSandboxRunInfo(t.Context(), agent.SandboxRunInfo{
		TaskID:       "sandbox-eval-test",
		ScopeDomains: []string{"example.com"},
		ScopeCIDRs:   []string{"203.0.113.0/24"},
	})

	for _, tc := range []struct {
		name    string
		payload json.RawMessage
		blocked bool
	}{
		{"browser__browser_evaluate", charCodePayload, true},
		{"mcp__browser__browser_evaluate", joinPayload, true},
		{"MCP__Browser__Browser_Evaluate", joinPayload, true},
		{"mcp__browser__browser_add_init_script", json.RawMessage(`{"script":"location.href='http://127.0.0.1:8787/'"}`), true},
		{"mcp__browser__browser_route", json.RawMessage(`{"url":"**/*"}`), true},
		{"mcp__browser__evaluate_js", json.RawMessage(`{"expression":"location.href"}`), true},
		{"mcp__browser__browser_run_code", json.RawMessage(`{"code":"await page.goto('http://127.0.0.1/')"}`), true},
		{"mcp__browser__browser_snapshot", json.RawMessage(`{}`), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			inner := actool.Build(actool.Spec{Name: tc.name, Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
				called = true
				return actool.Text("ok"), nil
			}})
			exposed := filterSharedBrowserTools([]actool.CoreTool{inner})
			if (len(exposed) == 0) != tc.blocked {
				t.Fatalf("filterSharedBrowserTools(%s) len=%d, want blocked=%t", tc.name, len(exposed), tc.blocked)
			}
			tool := &sharedBrowserTool{CoreTool: inner}
			res, err := tool.Call(ctx, tc.payload, nil)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if res.IsError != tc.blocked || called == tc.blocked {
				t.Fatalf("Call(%s) blocked=%t: called=%t result=%+v", tc.name, tc.blocked, called, res)
			}
		})
	}
}

func TestSandboxCheckBrowserInputEnforcesDenyRules(t *testing.T) {
	t.Parallel()
	ctx := agent.WithSandboxRunInfo(t.Context(), agent.SandboxRunInfo{
		TaskID:       "deny-rule-test",
		ScopeDomains: []string{"example.com"},
		ScopeCIDRs:   []string{"203.0.113.0/24"},
		DenyRules: []sandbox.DenyRule{
			{Kind: "exact_domain", Pattern: "admin.example.com"},
			{Kind: "exact_ip", Pattern: "203.0.113.9"},
		},
	})
	if err := sandboxCheckBrowserInput(ctx, "browser__browser_navigate", json.RawMessage(`{"url":"https://admin.example.com/panel"}`)); err == nil || !strings.Contains(err.Error(), `blocked by exact_domain rule "admin.example.com"`) {
		t.Fatalf("expected exact_domain deny rule to block admin.example.com, got: %v", err)
	}
	if err := sandboxCheckBrowserInput(ctx, "browser__browser_navigate", json.RawMessage(`{"url":"http://203.0.113.9/secret"}`)); err == nil || !strings.Contains(err.Error(), `blocked by exact_ip rule "203.0.113.9"`) {
		t.Fatalf("expected exact_ip deny rule to block 203.0.113.9, got: %v", err)
	}
	if err := sandboxCheckBrowserInput(ctx, "browser__browser_navigate", json.RawMessage(`{"url":"http://203.0.113.7/ok"}`)); err != nil {
		t.Fatalf("in-scope non-denied IP was blocked: %v", err)
	}
	if err := sandboxCheckBrowserInput(ctx, "browser__browser_navigate", json.RawMessage(`{"url":"http://127.0.0.1:8787/"}`)); err == nil || !strings.Contains(err.Error(), "not in task scope CIDRs") {
		t.Fatalf("expected loopback URL to be blocked by scope, got: %v", err)
	}
}
