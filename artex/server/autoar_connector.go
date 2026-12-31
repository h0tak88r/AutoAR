package server

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/scopeguard"
	"github.com/Autumn-27/norma/mcp"
)

// mcpTestTimeout is long, because a command may have to download itself when it starts.
const mcpTestTimeout = 45 * time.Second

var mcpHTTPStatus = regexp.MustCompile(`\bmcp (?:sse )?http (\d{3})\b`)

// commandTester is the owner of a command that is only tested. For the scope guard it is a
// chat without approvals: it reaches the hosts every hunt may reach, no target. The number
// is the last that has a user of its own (scopeguard.Owner.UID); no chat gets there.
var commandTester = scopeguard.Owner{ConversationID: 1<<26 - 1}

// asMCPTester runs an MCP server that is only asked for its tools as commandTester.
func asMCPTester(ctx context.Context) context.Context {
	return agent.WithRunInfo(ctx, agent.RunInfo{SessionID: commandTester.ID()})
}

// mcpFailure is connectorProblem with the hosts that a command was kept from since start.
func (s *Server) mcpFailure(err error, m *db.MCPServer, start time.Time) string {
	if sandboxBlocksStdioMCP(m) {
		return err.Error()
	}
	problem := connectorProblem(err, m)
	if hosts := s.refusedToTester(start); m.Transport == "stdio" && hosts != "" {
		problem += " The scope guard did not let it reach " + hosts + ". To allow that for every AutoAi run, an admin adds the host in AutoAR under Settings, AutoAi."
	}
	return problem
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

// connectorProblem says in plain words why an MCP server could not be used.
func connectorProblem(err error, m *db.MCPServer) string {
	if m.Transport == "stdio" {
		switch {
		case errors.Is(err, exec.ErrNotFound), errors.Is(err, syscall.ENOENT):
			return "This command does not exist in the AutoAi engine's container."
		case errors.Is(err, context.DeadlineExceeded):
			return "The command started, but did not answer as an MCP server within 45 seconds."
		}
		return "The command does not exist in the AutoAi engine's container, or ended without answering as an MCP server."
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
		return "AutoAi runs may not connect to this address: it is a loopback, link-local or cloud metadata address."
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
		return "No answer within 45 seconds."
	case errors.As(err, &timeout), errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return "The connection failed."
	}
	return "The server answered, but not as an MCP server."
}

// ── Servers that ask first ───────────────────────────────────────────────────

const askFirstMessage = "This MCP server asks before every call. An admin has to approve it."

// askingMCPs are the names of the servers whose every call waits for a person: those with an
// interception rule for it (intercept.MatchConnector).
func askingMCPs(rules []db.InterceptRule) map[string]bool {
	out := map[string]bool{}
	for _, r := range rules {
		if name, ok := strings.CutPrefix(r.Name, intercept.ConnectorRulePrefix); ok && r.Enabled && r.Action != "allow" {
			out[name] = true
		}
	}
	return out
}

// mcpAsk puts the rule for m in place before the server is saved, when it is to ask, and
// returns what is left to do afterwards: to take away the rule of a server that no longer
// asks, or of its old name. Whoever does not say whether it asks changes nothing.
func (s *Server) mcpAsk(pg *db.DB, m *db.MCPServer) (after func() error, err error) {
	rules, err := pg.ListInterceptRules()
	if err != nil {
		return nil, err
	}
	servers, err := pg.ListMCP()
	if err != nil {
		return nil, err
	}
	asking, before := askingMCPs(rules), m.Name
	for _, o := range servers {
		if m.ID != 0 && o.ID == m.ID {
			before = o.Name
		}
	}
	ask := asking[before]
	if m.Ask != nil {
		ask = *m.Ask
	}
	if ask {
		if err := s.setMCPAsk(pg, rules, m.Name, true); err != nil {
			return nil, err
		}
	}
	return func() error {
		for _, name := range []string{before, m.Name} {
			if ask && name == m.Name {
				continue
			}
			if err := s.setMCPAsk(pg, rules, name, false); err != nil {
				return err
			}
		}
		return nil
	}, nil
}

func (s *Server) setMCPAsk(pg *db.DB, rules []db.InterceptRule, server string, ask bool) error {
	defer s.m.interceptor.Invalidate()
	name, pattern := intercept.ConnectorRulePrefix+server, "^"+regexp.QuoteMeta(mcp.ToolName(server, ""))
	there := false
	for _, r := range rules {
		var err error
		switch {
		// The second one is how AutoAR up to v7.11 kept Turbo from answering.
		case r.Name != name && r.Name != "AutoAR: never approve "+server+" automatically":
		case !ask:
			err = pg.DeleteInterceptRule(r.ID)
		case r.Name == name && !there:
			there = true
			_, err = pg.UpdateInterceptRule(r.ID, name, "tool_name", "regex", pattern, "ask", askFirstMessage, 1000, true, false, 0, "deny")
		}
		if err != nil {
			return err
		}
	}
	if !ask || there {
		return nil
	}
	_, err := pg.CreateInterceptRule(name, "tool_name", "regex", pattern, "ask", askFirstMessage, 1000, true, false, 0, "deny")
	return err
}
