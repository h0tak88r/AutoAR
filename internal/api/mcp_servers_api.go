package api

// HTTP API + agent seam for external MCP servers — the MCP servers an operator
// configures for AutoAR's agent to use (imported from their OpenCode/Claude
// config, or added by hand). Management (list / add / enable / delete / import /
// test) is admin-only: it reaches external services and carries secret
// references. The agent passthrough (mcp_list / mcp_call) is gated two ways: the
// per-server `enabled` flag (nothing is reachable until an admin enables it) and
// the caller's trust tier — mcp_list / mcp_call are in aiagent.memberBlockedTools,
// so a member's chat can't reach them, only an admin's can. An enabled server may
// expose money / credentials / submit tools. Hunts do not use these servers:
// theirs are the Hunt Connectors in Settings.
//
// Secrets: env / header values are stored verbatim, including {file:...} /
// {env:...} references, and resolved only at connect time by the mcpclient
// package. The list endpoint redacts any env / header value that is not such a
// reference, and strips credentials embedded in a remote URL's userinfo. Command
// args are returned verbatim (admin-only) — pass secrets as {env:}/{file:} refs
// in env, not inline on the command line.

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/aiagent"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/mcpclient"
)

func init() {
	// Wire the agent's mcp_list / mcp_call tools to the configured servers. The
	// executors below enforce the gate (enabled servers only), so this is safe
	// to expose to every caller the agent serves.
	aiagent.WireMCP(mcpPassthroughList, mcpPassthroughCall)
}

// mcpToClientServer maps a stored server to the mcpclient config used to connect.
func mcpToClientServer(s *db.MCPServer) mcpclient.Server {
	return mcpclient.Server{
		Name:    s.Name,
		Type:    s.Transport,
		Command: s.Command,
		Env:     s.Env,
		URL:     s.URL,
		Headers: s.Headers,
		Enabled: s.Enabled,
	}
}

// mcpPassthroughList lists every enabled server and the tools it exposes. A
// server that fails to answer is reported inline, never fatal.
func mcpPassthroughList() string {
	_ = db.Init()
	servers, err := db.ListMCPServers(true)
	if err != nil {
		return "error: " + err.Error()
	}
	if len(servers) == 0 {
		return "No MCP servers are enabled. An operator can import and enable them in Settings → MCP (/ui/mcp/)."
	}
	var b strings.Builder
	for _, s := range servers {
		sess, err := mcpconnect(s)
		if err != nil {
			fmt.Fprintf(&b, "## %s (%s) — unavailable: %s\n", s.Name, s.Transport, clip1(err.Error()))
			continue
		}
		tools, lerr := sess.ListTools(mcpctx())
		sess.Close()
		if lerr != nil {
			fmt.Fprintf(&b, "## %s (%s) — unavailable: %s\n", s.Name, s.Transport, clip1(lerr.Error()))
			continue
		}
		fmt.Fprintf(&b, "## %s (%s)\n", s.Name, s.Transport)
		if len(tools) == 0 {
			b.WriteString("  (no tools)\n")
		}
		for _, t := range tools {
			fmt.Fprintf(&b, "- %s: %s\n", t.Name, clip1(t.Description))
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

// mcpPassthroughCall runs one tool on one enabled server.
func mcpPassthroughCall(server, tool string, args map[string]any) string {
	_ = db.Init()
	servers, err := db.ListMCPServers(true)
	if err != nil {
		return "error: " + err.Error()
	}
	var target *db.MCPServer
	for _, s := range servers {
		if strings.EqualFold(s.Name, server) {
			target = s
			break
		}
	}
	if target == nil {
		return fmt.Sprintf("error: MCP server %q is not enabled (enable it in /ui/mcp/)", server)
	}
	sess, err := mcpconnect(target)
	if err != nil {
		return fmt.Sprintf("error: connect %s: %s", server, clip1(err.Error()))
	}
	defer sess.Close()
	res, err := sess.CallTool(mcpctx(), tool, args)
	if err != nil {
		return fmt.Sprintf("error: call %s/%s: %s", server, tool, clip1(err.Error()))
	}
	if res.IsError {
		return "tool error: " + res.Text
	}
	return res.Text
}

func mcpctx() context.Context { return context.Background() }

func mcpconnect(s *db.MCPServer) (*mcpclient.Session, error) {
	return mcpclient.Connect(mcpctx(), mcpToClientServer(s))
}

// clip1 trims a message to one short line for the agent-facing catalog.
func clip1(s string) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if len(s) > 160 {
		return s[:157] + "…"
	}
	return s
}

// ── HTTP handlers (admin only) ──────────────────────────────────────────────

// mcpServerView is the API shape of a stored server, with secrets redacted.
type mcpServerView struct {
	ID        string            `json:"id"`
	Name      string            `json:"name"`
	Transport string            `json:"transport"`
	Command   []string          `json:"command,omitempty"`
	Env       map[string]string `json:"env,omitempty"`
	URL       string            `json:"url,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`
	Enabled   bool              `json:"enabled"`
	CreatedAt int64             `json:"created_at"`
	UpdatedAt int64             `json:"updated_at"`
}

// redactURL masks credentials embedded in a URL's userinfo (user:pass@host) so a
// pasted secret in a remote endpoint is not echoed back. Non-URL input is
// returned unchanged.
func redactURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.User == nil {
		return raw
	}
	if _, hasPw := u.User.Password(); hasPw {
		u.User = url.UserPassword(u.User.Username(), "***")
	} else if u.User.Username() != "" {
		u.User = url.User("***")
	}
	return u.String()
}

// redactSecrets keeps {file:...} / {env:...} references (not secrets) and masks
// any other value, so a raw secret is never returned to the client.
func redactSecrets(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		t := strings.TrimSpace(v)
		if strings.HasPrefix(t, "{file:") || strings.HasPrefix(t, "{env:") || t == "" {
			out[k] = v
		} else {
			out[k] = "***"
		}
	}
	return out
}

func toMCPView(s *db.MCPServer) mcpServerView {
	return mcpServerView{
		ID:        s.ID,
		Name:      s.Name,
		Transport: s.Transport,
		Command:   s.Command,
		Env:       redactSecrets(s.Env),
		URL:       redactURL(s.URL),
		Headers:   redactSecrets(s.Headers),
		Enabled:   s.Enabled,
		CreatedAt: s.CreatedAt,
		UpdatedAt: s.UpdatedAt,
	}
}

// GET /api/mcp/servers
func apiMCPListServers(c *gin.Context) {
	_ = db.Init()
	servers, err := db.ListMCPServers(false)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	views := make([]mcpServerView, 0, len(servers))
	for _, s := range servers {
		views = append(views, toMCPView(s))
	}
	c.JSON(http.StatusOK, gin.H{"servers": views})
}

type mcpUpsertReq struct {
	Name      string            `json:"name"`
	Transport string            `json:"transport"`
	Command   []string          `json:"command"`
	Env       map[string]string `json:"env"`
	URL       string            `json:"url"`
	Headers   map[string]string `json:"headers"`
	Enabled   bool              `json:"enabled"`
}

// POST /api/mcp/servers — add or update a server by name.
func apiMCPUpsertServer(c *gin.Context) {
	_ = db.Init()
	var req mcpUpsertReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	saved, err := db.UpsertMCPServer(db.MCPServer{
		Name:      req.Name,
		Transport: req.Transport,
		Command:   req.Command,
		Env:       req.Env,
		URL:       req.URL,
		Headers:   req.Headers,
		Enabled:   req.Enabled,
	})
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"server": toMCPView(saved)})
}

type mcpEnableReq struct {
	Enabled bool `json:"enabled"`
}

// PATCH /api/mcp/servers/:id/enabled
func apiMCPSetServerEnabled(c *gin.Context) {
	_ = db.Init()
	var req mcpEnableReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	if err := db.SetMCPServerEnabled(c.Param("id"), req.Enabled); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// DELETE /api/mcp/servers/:id
func apiMCPDeleteServer(c *gin.Context) {
	_ = db.Init()
	if err := db.DeleteMCPServer(c.Param("id")); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

type mcpImportReq struct {
	Config string `json:"config"` // pasted opencode.json content
}

// POST /api/mcp/servers/import — import servers from a pasted OpenCode config.
// Every imported server is stored DISABLED. (Paste-only: we deliberately do not
// accept a server-side path, which would be an arbitrary host file-read.)
func apiMCPImportServers(c *gin.Context) {
	_ = db.Init()
	var req mcpImportReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	if strings.TrimSpace(req.Config) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "provide config (pasted JSON)"})
		return
	}
	servers, err := mcpclient.ParseOpenCode([]byte(req.Config))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	imported := make([]string, 0, len(servers))
	for _, s := range servers {
		s.Enabled = false // opt-in: an operator enables each one afterwards
		if _, uerr := db.UpsertMCPServer(db.MCPServer{
			Name:      s.Name,
			Transport: s.Type,
			Command:   s.Command,
			Env:       s.Env,
			URL:       s.URL,
			Headers:   s.Headers,
			Enabled:   false,
		}); uerr != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("%s: %s", s.Name, uerr.Error())})
			return
		}
		imported = append(imported, s.Name)
	}
	c.JSON(http.StatusOK, gin.H{"imported": imported, "count": len(imported)})
}

// POST /api/mcp/servers/:id/test — connect and list tools, to verify config.
func apiMCPTestServer(c *gin.Context) {
	_ = db.Init()
	s, err := db.GetMCPServer(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	sess, err := mcpconnect(s)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{"ok": false, "error": clip1(err.Error())})
		return
	}
	defer sess.Close()
	tools, err := sess.ListTools(mcpctx())
	if err != nil {
		c.JSON(http.StatusOK, gin.H{"ok": false, "error": clip1(err.Error())})
		return
	}
	names := make([]string, 0, len(tools))
	for _, t := range tools {
		names = append(names, t.Name)
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "tool_count": len(names), "tools": names})
}
