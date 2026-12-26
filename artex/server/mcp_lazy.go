package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mcphttp"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// mcpClients closes the MCP connections of one run. A connection attempt can
// outlast the run that started it: what arrives after the end is closed at once.
type mcpClients struct {
	mu     sync.Mutex
	closed bool
	list   []io.Closer
}

// add takes over cl and reports whether the run can still use it.
func (c *mcpClients) add(cl io.Closer) bool {
	c.mu.Lock()
	closed := c.closed
	if !closed {
		c.list = append(c.list, cl)
	}
	c.mu.Unlock()
	if closed {
		_ = cl.Close()
	}
	return !closed
}

func (c *mcpClients) closeAll() {
	c.mu.Lock()
	list := c.list
	c.closed, c.list = true, nil
	c.mu.Unlock()
	for _, cl := range list {
		_ = cl.Close()
	}
}

// lazyMCP is a skill-gated MCP server that a run connects when the skill is
// used. The tool registry of a session is fixed at its start, so the tools are
// registered from the names that the last connection left in the cache.
type lazyMCP struct {
	ctx     context.Context // of the run, cancelled by its cleanup
	pg      *db.DB
	row     *db.MCPServer        // as it was when the run started
	current func() *db.MCPServer // as it is now, nil when it cannot be used
	connect func(context.Context, *db.MCPServer) (mcpClient, error)
	clients *mcpClients
	tools   []*lazyMCPTool

	mu     sync.Mutex // held while connecting: one connection per server and run
	tried  bool
	opened bool
	names  []string // tools that are registered and live, once opened
}

// newLazyMCP returns nil when the cache does not name the tools: it is empty, or
// it is older than a rename of the server.
func newLazyMCP(ctx context.Context, pg *db.DB, m *db.MCPServer, priv ExecPrivilege, clients *mcpClients) *lazyMCP {
	cached, err := pg.MCPToolsDetailed(m.ID)
	if err != nil || len(cached) == 0 || slices.ContainsFunc(cached, func(t db.MCPTool) bool {
		return !strings.HasPrefix(t.Name, mcphttp.ToolName(m.Name, ""))
	}) {
		return nil
	}
	l := &lazyMCP{ctx: ctx, pg: pg, row: m, clients: clients,
		current: func() *db.MCPServer { return currentMCP(pg, m) },
		connect: func(ctx context.Context, m *db.MCPServer) (mcpClient, error) { return connectMCPInTime(ctx, m, priv) }}
	for _, t := range cached {
		l.tools = append(l.tools, newLazyMCPTool(t))
	}
	return l
}

// currentMCP reads the row of m again. It returns nil when the server is gone,
// disabled, or renamed, which leaves none of its registered tool names valid.
func currentMCP(pg *db.DB, m *db.MCPServer) *db.MCPServer {
	all, err := pg.ListMCP()
	if err != nil {
		log.Printf("[mcp] %s: read the server row: %v", m.Name, err)
	}
	for _, now := range all {
		if now.ID == m.ID && now.Enabled && now.Name == m.Name {
			return now
		}
	}
	return nil
}

// open connects the server on first use and returns the names of its tools that
// the run can call. After a failure only a caller with retry set tries again.
func (l *lazyMCP) open(retry bool) ([]string, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.opened && l.ctx.Err() == nil && (retry || !l.tried) {
		l.tried = true
		l.opened = l.dial()
	}
	return l.names, l.opened
}

func (l *lazyMCP) dial() bool {
	// A run can last hours, and the operator can disable or move the server meanwhile.
	row := l.current()
	if row == nil {
		return false
	}
	// Loading a skill has no time limit of its own.
	ctx, cancel := context.WithTimeout(l.ctx, time.Duration(max(row.TimeoutSeconds, 120))*time.Second)
	defer cancel()
	cl, err := l.connect(ctx, row)
	if err != nil {
		if l.ctx.Err() == nil { // the end of the run says nothing about the server
			logMCPFailure(row.Name, "connect", err)
			_ = l.pg.UpdateMCPHealth(row.ID, false, "connect: "+err.Error())
		}
		return false
	}
	ts, err := cl.Tools(ctx)
	if err != nil {
		_ = cl.Close()
		if l.ctx.Err() == nil {
			handleMCPToolsListError(row, err, l.pg.UpdateMCPHealth, logMCPFailure, log.Printf)
		}
		return false
	}
	if !l.clients.add(cl) {
		return false
	}
	_ = l.pg.UpdateMCPHealth(row.ID, true, "")
	syncMCPToolCache(l.pg.SaveMCPTools, row, ts)
	live := make(map[string]actool.CoreTool, len(ts))
	for _, t := range ts {
		live[t.Name()] = agent.DecorateTool(agent.WithRefusals(t), t.Description()+mcpUntrustedNote, nil)
	}
	for _, p := range l.tools {
		if t, ok := live[p.Name()]; ok {
			p.live.Store(&t)
			l.names = append(l.names, p.Name())
		}
	}
	if n := len(live) - len(l.names); n > 0 {
		log.Printf("[mcp] %s has %d new tools; they are available from the next run on", row.Name, n)
	}
	return true
}

// lazyMCPTool is one tool of a lazyMCP: a placeholder that refuses every call,
// then the live tool. Name, permission and scheduling stay those of the
// placeholder, which are the ones that the MCP clients give their tools.
type lazyMCPTool struct {
	actool.CoreTool
	live atomic.Pointer[actool.CoreTool]
}

func newLazyMCPTool(t db.MCPTool) *lazyMCPTool {
	return &lazyMCPTool{CoreTool: actool.Build(actool.Spec{
		Name:        t.Name,
		Description: t.Description + mcpUntrustedNote,
		Schema:      map[string]any{"type": "object"},
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.AskUser("call MCP tool " + t.Name + "?")
		},
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Errorf("Error: tool " + t.Name + " is not connected: load the skill that provides it first."), nil
		},
	})}
}

func (t *lazyMCPTool) current() actool.CoreTool {
	if live := t.live.Load(); live != nil {
		return *live
	}
	return t.CoreTool
}

func (t *lazyMCPTool) Description() string         { return t.current().Description() }
func (t *lazyMCPTool) InputSchema() map[string]any { return t.current().InputSchema() }

func (t *lazyMCPTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	return t.current().Call(ctx, in, tc)
}

// mcpDownNote tells the agent about a server that a skill could not connect. It
// never carries the error, which can hold text of the remote server.
func mcpDownNote(server string) string {
	return fmt.Sprintf("MCP server %q could not be connected, so its tools stay locked: go on without them, or load this skill again later to retry.", server)
}
