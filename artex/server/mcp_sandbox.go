package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

type taskMCPClient struct {
	runner        sandbox.MCPRunner
	taskID        string
	name          string
	timeout       int
	onUnavailable func(string, error)
}

func connectTaskMCP(ctx context.Context, m *db.MCPServer) (mcpClient, error) {
	info, ok := agent.SandboxRunInfoFromContext(ctx)
	if !ok {
		return nil, fmt.Errorf("task-scoped stdio MCP requires task context (no panel fallback)")
	}
	ex := agent.CurrentSandboxExecutor()
	if ex == nil {
		return nil, fmt.Errorf("MCP runner is not configured")
	}
	r, ok := ex.Runner.(sandbox.MCPRunner)
	if !ok {
		return nil, fmt.Errorf("runner does not support task-scoped stdio MCP")
	}
	timeout := m.TimeoutSeconds * 1000
	if timeout <= 0 {
		timeout = 120000
	}
	if timeout > sandbox.MaxTimeoutMS-10000 {
		timeout = sandbox.MaxTimeoutMS - 10000
	}
	return &taskMCPClient{runner: r, taskID: info.TaskID, name: m.Name, timeout: timeout, onUnavailable: ex.OnUnavailable}, nil
}

// The runner owns the persistent container; an individual agent run cannot
// close a session still used by another agent in the same task.
func (c *taskMCPClient) Close() error { return nil }

func (c *taskMCPClient) request(ctx context.Context, req sandbox.MCPRequest) (sandbox.MCPResponse, error) {
	info, ok := agent.ResolveSandboxRunInfo(ctx)
	if !ok || info.TaskID != c.taskID {
		return sandbox.MCPResponse{}, fmt.Errorf("MCP client cannot cross task boundary")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(c.timeout)*time.Millisecond)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return sandbox.MCPResponse{}, err
	}
	req.Server, req.TimeoutMS = c.name, c.timeout
	req.ScopeDomains, req.ScopeCIDRs, req.DenyRules = info.ScopeDomains, info.ScopeCIDRs, info.DenyRules
	out, err := c.runner.MCP(ctx, c.taskID, req)
	if ctx.Err() != nil {
		return out, ctx.Err()
	}
	if sandbox.IsUnavailable(err) && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) && c.onUnavailable != nil {
		c.onUnavailable(c.taskID, err)
	}
	if err == nil && out.Error != "" {
		err = fmt.Errorf("MCP: %s", out.Error)
	}
	return out, err
}

func (c *taskMCPClient) Tools(ctx context.Context) ([]actool.CoreTool, error) {
	out, err := c.request(ctx, sandbox.MCPRequest{Method: "list"})
	if err != nil {
		return nil, err
	}
	var tools []actool.CoreTool
	seen := map[string]bool{}
	for _, d := range out.Tools {
		if !strings.HasPrefix(d.Name, "mcp__"+c.name+"__") || seen[d.Name] {
			return nil, fmt.Errorf("invalid MCP tool name")
		}
		seen[d.Name] = true
		tools = append(tools, actool.Build(actool.Spec{Name: d.Name, Description: d.Description, Schema: d.Schema,
			Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
				return permission.AskUser("call MCP tool " + d.Name + "?")
			},
			Run: func(ctx context.Context, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
				out, err := c.request(ctx, sandbox.MCPRequest{Method: "call", Name: d.Name, Input: input})
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				var result actool.Result
				if json.Unmarshal(out.Result, &result) != nil {
					return actool.Errorf("invalid MCP result"), nil
				}
				result.Extra = nil // remote output never becomes a privileged host message
				return result, nil
			}}))
	}
	return tools, nil
}
