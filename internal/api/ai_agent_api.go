package api

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/aiagent"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// AI agent endpoints: the chat harness over the platform + container shell.

func init() {
	// The agent's platform tool = the MCP tool surface, in-process. A member's
	// agent gets exactly what a member MCP token gets: the member allowlist
	// (no settings, keys, secrets, credentials or money) and no private scans.
	aiagent.WireCaller(func(caller aiagent.Caller, name string, args map[string]any) string {
		role := mcpRoleMember
		if caller.IsAdmin() {
			role = mcpRoleAdmin
		}
		if !mcpToolAllowed(role, name) {
			return fmt.Sprintf("error: tool %q is not available to members", name)
		}
		res := mcpCallToolRole(role, name, args)
		return res["content"].([]map[string]any)[0]["text"].(string)
	})
}

// agentSessionIDValid accepts the ids the dashboard generates.
func agentSessionIDValid(id string) bool {
	return id != "" && len(id) <= 64 && !strings.ContainsAny(id, " /\\")
}

// agentCaller is the requesting user as the agent sees them.
func agentCaller(c *gin.Context) aiagent.Caller {
	if requestIsAdmin(c) {
		return aiagent.Caller{Role: "admin", User: currentUsername(c)}
	}
	return aiagent.Caller{Role: "member", User: currentUsername(c)}
}

// agentSessionAccessible: a chat is its owner's alone. Chats with no owner
// (from before ownership, and validation runs) are admins'. An id nobody has
// used yet is free.
func agentSessionAccessible(c *gin.Context, id string) bool {
	owner, claimed, err := db.AgentSessionOwner(id)
	if err != nil {
		return false
	}
	if claimed {
		return owner == currentUsername(c)
	}
	if requestIsAdmin(c) {
		return true
	}
	used, err := db.AgentSessionHasMessages(id)
	return err == nil && !used
}

type agentChatReq struct {
	SessionID string `json:"session_id"`
	Message   string `json:"message"`
}

// apiAgentChat (POST /api/ai/agent/chat) runs one turn (bounded tool loop).
func apiAgentChat(c *gin.Context) {
	var req agentChatReq
	if err := c.ShouldBindJSON(&req); err != nil || strings.TrimSpace(req.Message) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "message required"})
		return
	}
	if req.SessionID == "" {
		req.SessionID = "default"
	}
	if !agentSessionIDValid(req.SessionID) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid session id"})
		return
	}
	if !agentSessionAccessible(c, req.SessionID) {
		c.JSON(http.StatusNotFound, gin.H{"error": "chat not found"})
		return
	}
	// Claim it before the turn runs; a chat someone else claimed first is
	// theirs (two users racing on one new id).
	if _, claimed, _ := db.AgentSessionOwner(req.SessionID); !claimed {
		if owner, err := db.ClaimAgentSession(req.SessionID, currentUsername(c)); err != nil || owner != currentUsername(c) {
			c.JSON(http.StatusNotFound, gin.H{"error": "chat not found"})
			return
		}
	}
	reply, log, err := aiagent.ChatAs(context.WithoutCancel(c.Request.Context()), req.SessionID, req.Message, agentCaller(c))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"reply": reply, "tool_log": log, "session_id": req.SessionID})
}

// apiAgentReset (DELETE /api/ai/agent/session/:id) wipes history + workspace.
func apiAgentReset(c *gin.Context) {
	id := strings.TrimSpace(c.Param("id"))
	if !agentSessionIDValid(id) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid session id"})
		return
	}
	if !agentSessionAccessible(c, id) {
		c.JSON(http.StatusNotFound, gin.H{"error": "chat not found"})
		return
	}
	aiagent.Cleanup(id)
	c.JSON(http.StatusOK, gin.H{"status": "cleared"})
}

// apiAgentResetAll (DELETE /api/ai/agent/sessions) wipes every conversation
// the caller can see (history + each session's scratch workspace).
func apiAgentResetAll(c *gin.Context) {
	list, err := db.ListAgentSessionsFor(currentUsername(c), requestIsAdmin(c))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	for _, s := range list {
		aiagent.Cleanup(s.SessionID)
	}
	c.JSON(http.StatusOK, gin.H{"status": "cleared", "deleted": len(list)})
}

// apiAgentSessions (GET /api/ai/agent/sessions) lists the caller's past
// conversations.
func apiAgentSessions(c *gin.Context) {
	list, err := db.ListAgentSessionsFor(currentUsername(c), requestIsAdmin(c))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"sessions": list})
}

// apiAgentSessionHistory (GET /api/ai/agent/session/:id) returns one
// conversation's stored turns so a refresh restores the chat.
func apiAgentSessionHistory(c *gin.Context) {
	id := strings.TrimSpace(c.Param("id"))
	if !agentSessionIDValid(id) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid session id"})
		return
	}
	if !agentSessionAccessible(c, id) {
		c.JSON(http.StatusNotFound, gin.H{"error": "chat not found"})
		return
	}
	msgs, err := db.ListAgentMessages(id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"session_id": id, "messages": msgs})
}

// apiAgentSkills (GET /api/ai/agent/skills) lists the loaded skill guides.
func apiAgentSkills(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"skills": aiagentListSkills()})
}

// aiagentListSkills lists optional skill guides from the AutoAR root. The public
// runtime image creates an empty skills directory; deployments may mount public
// or user-provided guides there without making them a build dependency.
func aiagentListSkills() []string {
	entries, err := os.ReadDir(filepath.Join(utils.GetRootDir(), "skills"))
	if err != nil {
		return []string{}
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() {
			out = append(out, e.Name())
		}
	}
	return out
}
