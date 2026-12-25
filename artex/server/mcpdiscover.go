package server

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mcphttp"
	"github.com/Autumn-27/norma/mcp"
	actool "github.com/Autumn-27/norma/tool"
)

// mcpClient is the shared surface of a connected MCP server (stdio, Streamable HTTP,
// or legacy SSE),
// so tools/list and cleanup are handled uniformly regardless of transport.
type mcpClient interface {
	Tools(context.Context) ([]actool.CoreTool, error)
	Close() error
}

// connectMCP dials one MCP server per its transport. Callers must Close the client.
func connectMCP(ctx context.Context, m *db.MCPServer, priv ExecPrivilege) (mcpClient, error) {
	if sandboxBlocksStdioMCP(m) {
		return connectTaskMCP(ctx, m)
	}
	switch m.Transport {
	case "stdio":
		return connectLocalStdioMCP(ctx, m, priv)
	case "http":
		if m.URL == "" {
			return nil, fmt.Errorf("http transport is missing a URL")
		}
		// env map doubles as HTTP headers (e.g. Authorization).
		return mcphttp.New(ctx, m.Name, m.URL, jsonStrMap(m.Env), m.Insecure, m.TimeoutSeconds)
	case "sse":
		if m.URL == "" {
			return nil, fmt.Errorf("sse transport is missing a URL")
		}
		return mcphttp.NewSSE(ctx, m.Name, m.URL, jsonStrMap(m.Env), m.Insecure)
	default:
		return nil, fmt.Errorf("unknown transport %q", m.Transport)
	}
}

// sandboxBlocksStdioMCP reports whether this stdio MCP must not run on the
// panel. In ARTEX_SANDBOX=required the panel never starts agent-controlled
// local processes: task stdio calls go to the runner; global discovery has no
// task workspace and stays refused. HTTP and SSE are platform-owned transports and
// keep their existing checks.
func sandboxBlocksStdioMCP(m *db.MCPServer) bool {
	return agent.SandboxRequired() && (m.Transport == "" || m.Transport == "stdio")
}

// connectPreparedSharedBrowserMCP is the sole exception to the required-mode
// panel stdio ban. It accepts only the seeded Playwright MCP after its arguments
// have been rewritten to an authenticated loopback CDP endpoint by
// prepareSharedBrowserMCP. Browser calls are still wrapped by sharedBrowserTool,
// which applies task-scope checks and the shared-browser operator gate.
func connectPreparedSharedBrowserMCP(ctx context.Context, m *db.MCPServer, priv ExecPrivilege) (mcpClient, error) {
	if !isPreparedSharedBrowserMCP(m) {
		return nil, fmt.Errorf("refusing to start a panel shared-browser MCP without its authenticated loopback CDP endpoint")
	}
	return connectLocalStdioMCP(ctx, m, priv)
}

// connectLocalStdioMCP starts an explicitly selected stdio MCP under the
// configured executor identity. Ordinary calls reach this only outside
// required sandbox mode; the prepared shared-browser path is separately
// allowlisted above.
func connectLocalStdioMCP(ctx context.Context, m *db.MCPServer, priv ExecPrivilege) (mcpClient, error) {
	if m == nil || m.Command == "" {
		return nil, fmt.Errorf("stdio transport is missing a command")
	}
	priv = priv.forRun(ctx)
	command, args, err := execDropCommand(priv, m.Command, jsonStrSlice(m.Args))
	if err != nil {
		return nil, err
	}
	return mcp.NewStdioClient(ctx, m.Name, command, withExecKeep(priv, trustRecorder(priv, jsonStrMap(m.Env))), args...)
}

// discoverAndCacheMCP connects to one MCP, lists its tools, and persists the tool
// names to mcp_tools_cache so the UI shows them without a live connection.
func (s *Server) discoverAndCacheMCP(ctx context.Context, m *db.MCPServer) error {
	if sandboxBlocksStdioMCP(m) {
		return fmt.Errorf("stdio MCP servers are not started on the panel while ARTEX_SANDBOX=required; configure an administrator MCP runtime profile on the runner; discovery takes place in a task")
	}
	ctx = asMCPTester(ctx)
	cl, err := connectMCP(ctx, m, s.execPriv)
	if err != nil {
		_ = s.m.pg.UpdateMCPHealth(m.ID, false, err.Error())
		return err
	}
	defer cl.Close()
	ts, err := cl.Tools(ctx)
	if err != nil {
		_ = s.m.pg.UpdateMCPHealth(m.ID, false, err.Error())
		return err
	}
	_ = s.m.pg.UpdateMCPHealth(m.ID, true, "")
	tools := make([]db.MCPTool, 0, len(ts))
	for _, t := range ts {
		tools = append(tools, db.MCPTool{Name: t.Name(), Description: t.Description()})
	}
	if err := s.m.pg.SaveMCPTools(m.ID, tools); err != nil {
		return err
	}
	log.Printf("[mcp] %s discovered %d tools and cached them", m.Name, len(tools))
	return nil
}

// discoverEmptyMCPsOnStartup fills the tool cache for any enabled MCP that has none
// yet (notably the seeded browser MCP on first run). Runs sequentially in one
// goroutine so we never spawn many stdio servers at once, and never blocks
// startup. Best-effort: a failure leaves the cache empty to retry next start.
func (s *Server) discoverEmptyMCPsOnStartup() {
	servers, err := s.m.pg.ListMCP()
	if err != nil {
		log.Printf("[mcp] startup auto-discovery: failed to read the list: %v", err)
		return
	}
	for _, m := range servers {
		if !m.Enabled || len(m.Tools) > 0 || sandboxBlocksStdioMCP(m) {
			continue
		}
		ctx, cancel := context.WithTimeout(s.ctx, 90*time.Second)
		if err := s.discoverAndCacheMCP(ctx, m); err != nil {
			log.Printf("[mcp] startup auto-discovery of %s failed: %v", m.Name, err)
		}
		cancel()
	}
}
