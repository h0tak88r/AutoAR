package server

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/traffic"
)

func TestPrepareSharedBrowserMCPRejectsHeadedWithoutDisplay(t *testing.T) {
	t.Setenv("DISPLAY", "")
	b := newSharedBrowser(context.Background(), sharedBrowserConfig{ProfileDir: t.TempDir(), Headed: true})
	m := &db.MCPServer{
		Name:      browserMCPName,
		Transport: "stdio",
		Command:   "npx",
		Args:      []byte(`["@playwright/mcp"]`),
	}
	dial, shared, revoke := prepareSharedBrowserMCP(context.Background(), b, m, agent.RunInfo{TaskID: 1}, "t1/worker")
	if dial != nil || shared || revoke != nil {
		t.Fatalf("headed mode without DISPLAY must not return a browser MCP fallback: dial=%v shared=%v revoke=%v", dial, shared, revoke != nil)
	}
}

func TestPrepareSharedBrowserMCPHeadedStartFailureDoesNotFallBack(t *testing.T) {
	t.Setenv("DISPLAY", ":99")
	b := newSharedBrowser(context.Background(), sharedBrowserConfig{
		ProfileDir: t.TempDir(),
		Headed:     true,
		Executable: filepath.Join(t.TempDir(), "missing-chromium"),
	})
	m := &db.MCPServer{
		Name:      browserMCPName,
		Transport: "stdio",
		Command:   "npx",
		Args:      []byte(`["@playwright/mcp"]`),
	}
	dial, shared, revoke := prepareSharedBrowserMCP(context.Background(), b, m, agent.RunInfo{TaskID: 2}, "t2/worker")
	if dial != nil || shared || revoke != nil {
		t.Fatalf("headed start failure must not return a headless browser MCP fallback: dial=%v shared=%v revoke=%v", dial, shared, revoke != nil)
	}
}

// With the sandbox required, a text that is an address of any kind is checked, not only
// one in a field for an address.
func TestBrowserInputAddresses(t *testing.T) {
	want := []string{"https://example.com/a", "JavaScript:alert(1)", "vbscript:x", "data:text/html,x"}
	got := extractBrowserInputURLs("browser_click", []byte(`{"texts":["https://example.com/a","JavaScript:alert(1)","vbscript:x"," data:text/html,x","my data: 5","hello"]}`))
	if !slices.Equal(got, want) {
		t.Errorf("addresses: %q", got)
	}
}

func TestPrepareSharedBrowserMCPFailsClosedInRequiredSandbox(t *testing.T) {
	prev := agent.CurrentSandboxExecutor()
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { agent.SetSandboxExecutor(prev) })

	m := &db.MCPServer{
		Name:      browserMCPName,
		Transport: "stdio",
		Command:   "npx",
		Args:      []byte(`["@playwright/mcp"]`),
	}

	// Missing task ID must fail closed without falling back to m.
	bWithFactory := newSharedBrowser(context.Background(), sharedBrowserConfig{
		ProfileDir: t.TempDir(),
		TaskProxy: func(string) (*traffic.BrowserProxy, error) {
			return nil, errors.New("should not be reached")
		},
	})
	if dial, shared, revoke := prepareSharedBrowserMCP(context.Background(), bWithFactory, m, agent.RunInfo{}, "chat/s1"); dial != nil || shared || revoke != nil {
		t.Fatalf("missing taskID fell back: dial=%v shared=%v revoke=%v", dial, shared, revoke != nil)
	}

	// Missing TaskProxy factory must fail closed.
	bNoFactory := newSharedBrowser(context.Background(), sharedBrowserConfig{ProfileDir: t.TempDir()})
	if dial, shared, revoke := prepareSharedBrowserMCP(context.Background(), bNoFactory, m, agent.RunInfo{TaskID: 7}, "t7/worker"); dial != nil || shared || revoke != nil {
		t.Fatalf("missing TaskProxy factory fell back: dial=%v shared=%v revoke=%v", dial, shared, revoke != nil)
	}

	// TaskProxy returning (nil, nil) must fail closed.
	bNilProxy := newSharedBrowser(context.Background(), sharedBrowserConfig{
		ProfileDir: t.TempDir(),
		TaskProxy:  func(string) (*traffic.BrowserProxy, error) { return nil, nil },
	})
	if dial, shared, revoke := prepareSharedBrowserMCP(context.Background(), bNilProxy, m, agent.RunInfo{TaskID: 7}, "t7/worker"); dial != nil || shared || revoke != nil {
		t.Fatalf("nil TaskProxy result fell back: dial=%v shared=%v revoke=%v", dial, shared, revoke != nil)
	}

	// TaskProxy returning error must fail closed (no fallback to stock m).
	if dial, shared, revoke := prepareSharedBrowserMCP(context.Background(), bWithFactory, m, agent.RunInfo{TaskID: 7}, "t7/worker"); dial != nil || shared || revoke != nil {
		t.Fatalf("TaskProxy error fell back: dial=%v shared=%v revoke=%v", dial, shared, revoke != nil)
	}
}
