package server

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"os/exec"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/db"
)

const connectorTestTimeout = 8 * time.Second

var mcpHTTPStatus = regexp.MustCompile(`\bmcp (?:sse )?http (\d{3})\b`)

// testConnector connects to an MCP server the way a hunt does, under the same
// address rules, counts its tools and disconnects. Nothing is saved, and the answer
// repeats neither the token nor anything the server sent.
func (s *Server) testConnector(w http.ResponseWriter, r *http.Request) {
	var m db.MCPServer
	if err := decode(w, r, &m); err != nil {
		writeErr(w, 400, "bad request body") // the decoder's error can quote the token
		return
	}
	if m.Name == "" {
		m.Name = "test"
	}
	ctx, cancel := context.WithTimeout(r.Context(), connectorTestTimeout)
	defer cancel()
	tools, err := s.countMCPTools(ctx, &m)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": connectorProblem(err, &m)})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "tools": tools})
}

func (s *Server) countMCPTools(ctx context.Context, m *db.MCPServer) (int, error) {
	cl, err := connectMCP(ctx, m, s.execPriv)
	if err != nil {
		return 0, err
	}
	defer cl.Close()
	tools, err := cl.Tools(ctx)
	return len(tools), err
}

// connectorProblem says in plain words why an MCP server could not be used.
func connectorProblem(err error, m *db.MCPServer) string {
	if m.Transport == "stdio" {
		switch {
		case errors.Is(err, exec.ErrNotFound), errors.Is(err, syscall.ENOENT):
			return "This command does not exist in the hunt engine's container."
		case errors.Is(err, context.DeadlineExceeded):
			return "The command started, but did not answer as an MCP server within 8 seconds."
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
