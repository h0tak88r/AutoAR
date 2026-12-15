package api

// Chat export: one AI-agent conversation as a Markdown transcript (to read,
// attach to a report draft or paste elsewhere) or as JSON (to re-process).
// Built from the stored turns, so it includes what the chat view hides: every
// tool call the agent made and every tool result it read.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

const agentToolResultPrefix = "TOOL RESULT:"

// agentExportTurn is one stored message, classified for the export.
type agentExportTurn struct {
	Kind      string         `json:"kind"` // you | agent | tool_call | tool_result | note
	Role      string         `json:"role"`
	CreatedAt int64          `json:"created_at"`
	Text      string         `json:"text,omitempty"`
	Tool      string         `json:"tool,omitempty"`
	Args      map[string]any `json:"args,omitempty"`
}

var agentFenceRE = regexp.MustCompile("^```[A-Za-z0-9_-]*\\s*\\n?|\\n?```\\s*$")

// agentExportTurns classifies stored messages: the owner's messages, the
// agent's tool calls and answers ({"tool":…} / {"final":…} JSON or plain
// text), tool results, and the step-limit nudge the loop sends.
func agentExportTurns(msgs []db.AgentMessage) []agentExportTurn {
	out := make([]agentExportTurn, 0, len(msgs))
	for _, m := range msgs {
		t := agentExportTurn{Role: m.Role, CreatedAt: m.CreatedAt}
		content := m.Content
		switch {
		case m.Role == "user" && strings.HasPrefix(content, agentToolResultPrefix):
			t.Kind = "tool_result"
			t.Text = strings.TrimPrefix(strings.TrimPrefix(content, agentToolResultPrefix), "\n")
		case m.Role == "user" && strings.HasPrefix(content, "You've reached the step limit"):
			t.Kind, t.Text = "note", content
		case m.Role == "user":
			t.Kind, t.Text = "you", content
		default:
			t.Kind, t.Text = "agent", content
			var obj map[string]any
			raw := agentFenceRE.ReplaceAllString(strings.TrimSpace(content), "")
			if strings.HasPrefix(raw, "{") && json.Unmarshal([]byte(raw), &obj) == nil {
				if name, ok := obj["tool"].(string); ok && name != "" {
					t.Kind, t.Tool, t.Text = "tool_call", name, ""
					if a, ok := obj["args"].(map[string]any); ok {
						t.Args = a
					}
				} else if final, ok := obj["final"].(string); ok {
					t.Text = final
				}
			}
		}
		out = append(out, t)
	}
	return out
}

// mdFence wraps text in a code fence longer than any backtick run inside it,
// so tool output that itself contains ``` cannot close the block early.
func mdFence(text, lang string) string {
	longest, run := 0, 0
	for _, r := range text {
		if r == '`' {
			run++
			if run > longest {
				longest = run
			}
		} else {
			run = 0
		}
	}
	fence := strings.Repeat("`", max(3, longest+1))
	return fence + lang + "\n" + strings.TrimRight(text, "\n") + "\n" + fence
}

func agentExportTime(unix int64) string {
	if unix <= 0 {
		return ""
	}
	return time.Unix(unix, 0).UTC().Format("2006-01-02 15:04 UTC")
}

// agentTranscriptMarkdown renders a conversation as Markdown.
func agentTranscriptMarkdown(sessionID, title string, msgs []db.AgentMessage, now time.Time) string {
	turns := agentExportTurns(msgs)
	calls := 0
	for _, t := range turns {
		if t.Kind == "tool_call" {
			calls++
		}
	}
	var b strings.Builder
	if strings.TrimSpace(title) == "" {
		title = "AutoAR agent chat"
	}
	b.WriteString("# " + strings.TrimSpace(strings.ReplaceAll(title, "\n", " ")) + "\n\n")
	fmt.Fprintf(&b, "- Session: `%s`\n- Exported: %s\n- Messages: %d (%d tool call%s)\n\n---\n",
		sessionID, now.UTC().Format("2006-01-02 15:04 UTC"), len(turns), calls, map[bool]string{true: "", false: "s"}[calls == 1])
	for _, t := range turns {
		at := agentExportTime(t.CreatedAt)
		stamp := ""
		if at != "" {
			stamp = " · " + at
		}
		switch t.Kind {
		case "you":
			b.WriteString("\n### You" + stamp + "\n\n" + strings.TrimSpace(t.Text) + "\n")
		case "agent":
			b.WriteString("\n### Agent" + stamp + "\n\n" + strings.TrimSpace(t.Text) + "\n")
		case "note":
			b.WriteString("\n> **AutoAR:** " + strings.TrimSpace(t.Text) + "\n")
		case "tool_call":
			label := t.Tool
			if inner, ok := t.Args["tool"].(string); ok && t.Tool == "platform" && inner != "" {
				label = "platform → " + inner
			}
			args, _ := json.MarshalIndent(t.Args, "", "  ")
			if t.Args == nil {
				args = []byte("{}")
			}
			b.WriteString("\n#### Tool call: " + label + stamp + "\n\n" + mdFence(string(args), "json") + "\n")
		case "tool_result":
			b.WriteString("\n<details><summary>Tool result</summary>\n\n" + mdFence(t.Text, "text") + "\n\n</details>\n")
		}
	}
	return b.String()
}

// agentExportFilename names the download after the chat and its date.
func agentExportFilename(sessionID, ext string, now time.Time) string {
	safe := regexp.MustCompile(`[^A-Za-z0-9_-]`).ReplaceAllString(sessionID, "")
	if safe == "" {
		safe = "chat"
	}
	return fmt.Sprintf("autoar-agent-%s-%s.%s", safe, now.UTC().Format("20060102-1504"), ext)
}

// apiAgentSessionExport (GET /api/ai/agent/session/:id/export?format=md|json)
// downloads one conversation.
func apiAgentSessionExport(c *gin.Context) {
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
	if len(msgs) == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "chat not found"})
		return
	}
	now := time.Now()
	title := ""
	for _, m := range msgs {
		if m.Role == "user" && !strings.HasPrefix(m.Content, agentToolResultPrefix) {
			title = m.Content
			if r := []rune(title); len(r) > 90 {
				title = string(r[:90]) + "…"
			}
			break
		}
	}
	switch strings.ToLower(c.DefaultQuery("format", "md")) {
	case "json":
		c.Header("Content-Disposition", `attachment; filename="`+agentExportFilename(id, "json", now)+`"`)
		c.JSON(http.StatusOK, gin.H{
			"session_id":  id,
			"title":       title,
			"exported_at": now.UTC().Format(time.RFC3339),
			"turns":       agentExportTurns(msgs),
		})
	case "md", "markdown":
		c.Header("Content-Disposition", `attachment; filename="`+agentExportFilename(id, "md", now)+`"`)
		c.Data(http.StatusOK, "text/markdown; charset=utf-8", []byte(agentTranscriptMarkdown(id, title, msgs, now)))
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "format must be md or json"})
	}
}
