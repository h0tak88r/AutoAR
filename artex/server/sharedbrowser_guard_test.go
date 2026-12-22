package server

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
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
