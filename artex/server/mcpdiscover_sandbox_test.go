package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

func withSandboxRequired(t *testing.T) {
	t.Helper()
	prev := agent.CurrentSandboxExecutor()
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { agent.SetSandboxExecutor(prev) })
}

// The panel must never start a stdio MCP process in required mode. The canary
// command would create a file if connectMCP reached it; the guard returns before
// the process is spawned.
func TestSandboxSkipsStdioMCPDiscovery(t *testing.T) {
	withSandboxRequired(t)
	dir := t.TempDir()
	canary := filepath.Join(dir, "stdio-mcp-ran")
	args, _ := json.Marshal([]string{"-c", "touch " + canary})
	m := &db.MCPServer{Name: "t-sandbox-stdio", Transport: "stdio", Command: "sh", Args: args, Enabled: true}
	s := &Server{}
	err := s.discoverAndCacheMCP(context.Background(), m)
	if err == nil || !strings.Contains(err.Error(), "ARTEX_SANDBOX=required") {
		t.Fatalf("discovery error = %v, want the sandbox refusal", err)
	}
	if _, statErr := os.Stat(canary); statErr == nil {
		t.Fatal("stdio MCP command ran on the panel in required mode")
	}
}

// The only panel-side stdio exception in required mode is a prepared,
// per-run Playwright MCP pointed at the shared browser's authenticated
// loopback CDP endpoint. Arbitrary stdio MCPs still go through the runner.
func TestSandboxPreparedSharedBrowserMCPIsNarrowlyAllowlisted(t *testing.T) {
	withSandboxRequired(t)
	ctx := t.Context()
	prepared := &db.MCPServer{
		Name: "browser", Transport: "stdio", Command: filepath.Join(t.TempDir(), "playwright-mcp"),
		Args: json.RawMessage(`["--cdp-endpoint","ws://127.0.0.1:9222/cdp/test-token/devtools/browser"]`),
	}
	if !isPreparedSharedBrowserMCP(prepared) {
		t.Fatal("prepared loopback shared-browser MCP was not recognized")
	}
	if _, err := connectMCP(ctx, prepared, ExecPrivilege{}); err == nil || !strings.Contains(err.Error(), "task-scoped stdio MCP requires task context") {
		t.Fatalf("generic stdio dispatch bypassed the sandbox runner: %v", err)
	}
	for name, row := range map[string]*db.MCPServer{
		"ordinary stdio":     {Name: "other", Transport: "stdio", Command: "playwright-mcp", Args: prepared.Args},
		"unprepared browser": {Name: "browser", Transport: "stdio", Command: "playwright-mcp", Args: json.RawMessage(`[]`)},
		"remote CDP":         {Name: "browser", Transport: "stdio", Command: "playwright-mcp", Args: json.RawMessage(`["--cdp-endpoint","ws://example.com:9222/cdp/token/devtools/browser"]`)},
		"wrong path":         {Name: "browser", Transport: "stdio", Command: "playwright-mcp", Args: json.RawMessage(`["--cdp-endpoint","ws://127.0.0.1:9222/devtools/browser"]`)},
	} {
		t.Run(name, func(t *testing.T) {
			if isPreparedSharedBrowserMCP(row) {
				t.Fatal("untrusted row was accepted as a prepared shared browser")
			}
			if _, err := connectPreparedSharedBrowserMCP(ctx, row, ExecPrivilege{}); err == nil {
				t.Fatal("unprepared or non-browser MCP was allowed to run on the panel")
			}
		})
	}
	// A valid prepared row takes the local stdio path rather than the task-runner
	// path (which would fail here because this context has no task).
	client, err := connectPreparedSharedBrowserMCP(ctx, prepared, ExecPrivilege{})
	if err == nil && client != nil {
		_, err = client.Tools(ctx) // command is intentionally absent from PATH
		_ = client.Close()
	}
	if err == nil || strings.Contains(err.Error(), "task-scoped stdio MCP requires task context") {
		t.Fatalf("prepared shared-browser connection did not use the local MCP path: %v", err)
	}
}

func TestSandboxMCPToolGuardsStdioOnly(t *testing.T) {
	withSandboxRequired(t)
	for _, tc := range []struct {
		transport string
		blocked   bool
	}{
		{"", true},
		{"stdio", true},
		{"http", false},
		{"sse", false},
	} {
		if got := sandboxBlocksStdioMCP(&db.MCPServer{Transport: tc.transport}); got != tc.blocked {
			t.Errorf("transport %q blocked=%v, want %v", tc.transport, got, tc.blocked)
		}
	}
}

func TestSandboxCreateMCPRejectsStdio(t *testing.T) {
	withSandboxRequired(t)
	tool := (&Server{}).toolCreateMCP()
	res, err := tool.Call(context.Background(), json.RawMessage(`{"name":"t-stdio","transport":"stdio","command":"sh"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "ARTEX_SANDBOX=required") {
		t.Fatalf("create_mcp result = %q, want the sandbox refusal", res.Flatten())
	}
}
