package server

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/scopeguard"
	"github.com/Autumn-27/norma/mcp"
	actool "github.com/Autumn-27/norma/tool"
)

// A command may still have to download itself when it starts.
const connectorTestTimeout, commandTestTimeout = 8 * time.Second, 45 * time.Second

var mcpHTTPStatus = regexp.MustCompile(`\bmcp (?:sse )?http (\d{3})\b`)

// commandTester is the owner of a command that is only tested. For the scope guard it is a
// chat without approvals: it reaches the hosts every hunt may reach, no target. The number
// is the last that has a user of its own (scopeguard.Owner.UID); no chat gets there.
var commandTester = scopeguard.Owner{ConversationID: 1<<26 - 1}

// testConnector connects to an MCP server the way a hunt does, under the same
// address rules, reads the names of its tools and disconnects. A server that is saved
// keeps them. The answer repeats neither the token nor anything else the server sent.
func (s *Server) testConnector(w http.ResponseWriter, r *http.Request) {
	var m db.MCPServer
	if err := decode(w, r, &m); err != nil {
		writeErr(w, 400, "bad request body") // the decoder's error can quote the token
		return
	}
	if m.Name == "" {
		m.Name = "test"
	}
	limit, start := connectorTestTimeout, time.Now()
	if m.Transport == "stdio" {
		limit = commandTestTimeout
	}
	ctx, cancel := context.WithTimeout(agent.WithRunInfo(r.Context(), agent.RunInfo{SessionID: commandTester.ID()}), limit)
	defer cancel()
	ts, err := s.mcpTools(ctx, &m)
	if err != nil {
		problem := connectorProblem(err, &m)
		if hosts := s.refusedToTester(start); m.Transport == "stdio" && hosts != "" {
			problem += " The scope guard did not let it reach " + hosts + ". To allow that, list the host in AUTOAR_HUNT_ALLOW_HOSTS in AutoAR's .env."
		}
		writeJSON(w, 200, map[string]any{"ok": false, "error": problem})
		return
	}
	s.keepMCPTools(&m, ts)
	names := []string{}
	for _, t := range ts {
		names = append(names, strings.TrimPrefix(t.Name(), mcp.ToolName(m.Name, "")))
	}
	writeJSON(w, 200, map[string]any{"ok": true, "tools": names})
}

func (s *Server) mcpTools(ctx context.Context, m *db.MCPServer) ([]actool.CoreTool, error) {
	cl, err := connectMCP(ctx, m, s.execPriv)
	if err != nil {
		return nil, err
	}
	defer cl.Close()
	return cl.Tools(ctx)
}

func (s *Server) refusedToTester(since time.Time) string {
	if s.scopeGuard == nil {
		return ""
	}
	var hosts []string
	for _, r := range s.scopeGuard.Refusals(commandTester, since) {
		if !r.Unreached && !slices.Contains(hosts, r.Host) {
			hosts = append(hosts, r.Host)
		}
	}
	return strings.Join(hosts, ", ")
}

// keepMCPTools remembers the tools of a tested server that is also saved.
func (s *Server) keepMCPTools(m *db.MCPServer, ts []actool.CoreTool) {
	if s.m == nil {
		return
	}
	all, _ := s.m.PG().ListMCP()
	for _, o := range all {
		if o.Name == m.Name && o.Transport == m.Transport && o.URL == m.URL && o.Command == m.Command && canonicalMCPArgs(o.Args) == canonicalMCPArgs(m.Args) {
			syncMCPToolCache(s.m.PG().SaveMCPTools, o, ts)
		}
	}
}

// connectorProblem says in plain words why an MCP server could not be used.
func connectorProblem(err error, m *db.MCPServer) string {
	if m.Transport == "stdio" {
		switch {
		case errors.Is(err, exec.ErrNotFound), errors.Is(err, syscall.ENOENT):
			return "This command does not exist in the hunt engine's container."
		case errors.Is(err, context.DeadlineExceeded):
			return "The command started, but did not answer as an MCP server within 45 seconds."
		}
		return "The command does not exist in the hunt engine's container, or ended without answering as an MCP server."
	}
	text := err.Error()
	if status := mcpHTTPStatus.FindStringSubmatch(text); status != nil {
		switch code := status[1]; code {
		case "401", "403":
			if jsonStrMap(m.Env)["Authorization"] == "" {
				return "The server wants a token (HTTP " + code + ")."
			}
			return "The server refused the token (HTTP " + code + ")."
		case "404", "405":
			return "The server has no MCP at this path (HTTP " + code + "). The path is often /mcp or /sse."
		default:
			return "The server answered with an error (HTTP " + code + ")."
		}
	}
	var dns *net.DNSError
	var cert *tls.CertificateVerificationError
	var timeout net.Error
	switch {
	case strings.Contains(text, "refusing to dial"):
		return "Hunts may not connect to this address: it is a loopback, link-local or cloud metadata address."
	case strings.Contains(text, "refusing a redirect"):
		return "The server redirects to another address. Enter that one."
	case errors.As(err, &dns):
		return "This host name was not found."
	case errors.Is(err, syscall.ECONNREFUSED):
		return "Nothing listens at this address (connection refused)."
	case errors.As(err, &cert):
		return "The server's TLS certificate is not valid for this address."
	case strings.Contains(text, "server gave HTTP response to HTTPS client"):
		return "The server speaks http, not https."
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		return "No answer within 8 seconds."
	case errors.As(err, &timeout), errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return "The connection failed."
	}
	return "The server answered, but not as an MCP server."
}
