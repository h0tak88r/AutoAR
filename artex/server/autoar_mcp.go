package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// mcpStartLimit is how long a server may take to start and to name its tools. A run
// waits for that, and does without the server afterwards.
const mcpStartLimit = time.Minute

// connectMCPInTime is connectMCP for a run, with a limit on everything the server does.
// ARTEX has one for calls over HTTP only: a command that hangs held up its run for good.
func connectMCPInTime(ctx context.Context, m *db.MCPServer, priv ExecPrivilege) (mcpClient, error) {
	start, cancel := context.WithTimeout(ctx, mcpStartLimit)
	defer cancel()
	cl, err := connectMCP(start, m, priv)
	if err != nil {
		return nil, err
	}
	limit := time.Duration(m.TimeoutSeconds) * time.Second
	if limit <= 0 {
		limit = 2 * time.Minute
	}
	return timedMCP{cl, limit}, nil
}

// discoverStoredMCP is discoverAndCacheMCP for a server that was just saved. It reads it back,
// so that the server that is tried is the one that hunts get, whatever the request said.
func (s *Server) discoverStoredMCP(ctx context.Context, id int64) error {
	servers, err := s.m.pg.ListMCP()
	if err != nil {
		return err
	}
	i := slices.IndexFunc(servers, func(m *db.MCPServer) bool { return m.ID == id })
	if i < 0 {
		return errors.New("MCP does not exist")
	}
	return s.discoverAndCacheMCP(ctx, servers[i])
}

type timedMCP struct {
	mcpClient
	limit time.Duration
}

func (c timedMCP) Tools(ctx context.Context) ([]actool.CoreTool, error) {
	ctx, cancel := context.WithTimeout(ctx, mcpStartLimit)
	defer cancel()
	ts, err := c.mcpClient.Tools(ctx)
	// As in the browser of a run (run_browser.go): a second one has it too.
	ts = slices.DeleteFunc(ts, func(t actool.CoreTool) bool { return strings.HasSuffix(t.Name(), "__"+runBrowserWithheld) })
	for i, t := range ts {
		ts[i] = timedTool{t, c.limit}
	}
	return ts, err
}

type timedTool struct {
	actool.CoreTool
	limit time.Duration
}

func (t timedTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	timed, cancel := context.WithTimeout(ctx, t.limit)
	defer cancel()
	res, err := t.CoreTool.Call(timed, in, tc)
	if ctx.Err() == nil && errors.Is(timed.Err(), context.DeadlineExceeded) {
		return actool.Errorf(fmt.Sprintf("Error: the MCP server did not answer within %d seconds.", int(t.limit.Seconds()))), nil
	}
	return res, err
}

// mcpAbout tells an agent what the operator says its MCP servers are for. The list of
// the tools has only their names.
func mcpAbout(servers []*db.MCPServer) string {
	var b strings.Builder
	for _, m := range servers {
		if d := strings.Join(strings.Fields(m.Description), " "); d != "" {
			fmt.Fprintf(&b, "\n- mcp__%s__*: %s", m.Name, d)
		}
	}
	if b.Len() == 0 {
		return ""
	}
	return "\n\n[What the operator's MCP servers are for]" + b.String()
}

// recorderCA is the func() string with the certificate of the recording proxy, "" while
// nothing is recorded.
var recorderCA atomic.Value

// trustRecorder makes an MCP command accept the recording proxy, through which the scope
// guard leads its connections, as agent.proxyEnv does for a shell.
func trustRecorder(p ExecPrivilege, env map[string]string) map[string]string {
	f, _ := recorderCA.Load().(func() string)
	if f == nil || p.NetGID == 0 {
		return env
	}
	ca := f()
	if ca == "" {
		return env
	}
	for _, k := range []string{"SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "GIT_SSL_CAINFO", "NODE_EXTRA_CA_CERTS"} {
		if env[k] == "" {
			env[k] = ca
		}
	}
	return env
}
