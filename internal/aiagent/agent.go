// Package aiagent is the in-product AI agent: a DeepSeek-driven chat agent
// with a cybersecurity harness — bash in a per-session workspace, the
// platform's own MCP tool surface, skill files, and Discord output.
//
// Protocol: JSON-mode ReAct. The system prompt offers tools; the model
// replies {"tool": "...", "args": {...}} or {"final": "text"}; the loop
// executes and appends results until a final answer or the iteration cap.
package aiagent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/h0tak88r/AutoAR/internal/brain"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

const (
	maxIterations = 12
	commandBudget = 40 // per session
	bashTimeout   = 180 * time.Second
	bashWaitDelay = 5 * time.Second
	outputCap     = 16 << 10
	skillsDir     = "/app/skills"
)

// capFinalNudge is sent on the last turn when the step cap is reached, so the
// agent commits to an answer from what it gathered instead of being cut off.
const capFinalNudge = "You've reached the step limit — no more tools are available. Based on everything you've gathered so far, give your FINAL answer now, in the exact format required above."

// ToolFunc executes one platform (MCP) tool by name — wired by the api
// package to the MCP tool surface, so the agent gets every platform
// capability for free. The caller says whose turn it is: a member's agent
// gets the member tool set only.
type ToolFunc func(caller Caller, name string, args map[string]any) string

// Caller is who started a turn. An admin's agent has the full tool menu; a
// member's agent has the platform tools a member may use and no shell or
// workspace files: the shell runs inside the server container, where scan
// output and other users' processes are readable. The validation agent
// (Validator) has the member platform tools plus the sandboxed shell.
type Caller struct {
	Role string // "admin" or "member"; anything else counts as member
	User string
	// Shell gives a non-admin caller the sandboxed shell and workspace files
	// (the validation agent: it must replay requests with curl) while its
	// platform tools stay the member set.
	Shell bool
}

// Admin is the caller for admin turns and internal runs.
var Admin = Caller{Role: "admin"}

// Validator is the finding-validation agent, which members start too: the
// member platform tools (no settings, keys, credentials or money) plus the
// sandboxed shell (no inherited environment, runs as nobody).
var Validator = Caller{Role: "member", User: "validator", Shell: true}

// hasShell reports whether the caller may use the shell and workspace files.
func (c Caller) hasShell() bool { return c.IsAdmin() || c.Shell }

// IsAdmin reports whether the caller has the full tool menu.
func (c Caller) IsAdmin() bool { return c.Role == "admin" }

// memberBlockedTools are agent tools a member's turn may not use. MCP passthrough
// (mcp_list / mcp_call) sits in the same trust tier as the shell: an admin can
// enable a server that exposes money / credentials / submit tools, so a plain
// member chat must not reach it. Shell-capable callers (admin, and the hunt
// worker which runs with Shell) bypass this set via hasShell(), so they keep MCP.
var memberBlockedTools = map[string]bool{"bash": true, "read_file": true, "write_file": true, "mcp_list": true, "mcp_call": true}

// Session is one agent conversation with its scratch workspace. Its fields
// belong to the turn that holds it (see begin).
type Session struct {
	ID        string
	Messages  []brain.Message
	CmdCount  int
	UpdatedAt time.Time

	turn chan struct{} // one token: a session runs one turn at a time

	wsMu sync.Mutex // Cleanup removes the workspace while a turn may be running
	ws   string
	gone bool // cleaned up: a turn still running must not bring it back
}

func newSession(id string) *Session {
	return &Session{ID: id, UpdatedAt: time.Now(), turn: make(chan struct{}, 1)}
}

// begin waits for the session's running turn to finish and takes its place.
// The returned func ends the turn.
func (s *Session) begin(ctx context.Context) (func(), error) {
	select {
	case s.turn <- struct{}{}:
		return func() { <-s.turn }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// LogEntry is one step of the tool log shown in the UI.
type LogEntry struct {
	Step    int    `json:"step"`
	Tool    string `json:"tool"`
	Summary string `json:"summary"`
	Output  string `json:"output,omitempty"`
}

var (
	sessionsMu sync.Mutex // guards sessions: chats, validations and hunt workers share it
	sessions   = map[string]*Session{}
	toolFn     ToolFunc
)

// Wire registers a platform tool executor that ignores the caller (tests).
func Wire(f func(name string, args map[string]any) string) {
	toolFn = func(_ Caller, name string, args map[string]any) string { return f(name, args) }
}

// WireCaller registers the role-aware platform tool executor (call once at
// boot).
func WireCaller(f ToolFunc) { toolFn = f }

// mcpListFn / mcpCallFn are the MCP passthrough seam: the api package wires them
// to the external MCP servers an operator has configured and enabled. Nil until
// wired, so the tools report "not configured" rather than panicking. The wired
// executors gate only on the per-server enabled flag — they do NOT know the
// caller's role — so mcp_list / mcp_call are kept out of a plain member chat by
// memberBlockedTools (shell-tier only). An admin-enabled server may expose
// money / credentials / submit tools, which a member must never reach.
var (
	mcpListFn func() string
	mcpCallFn func(server, tool string, args map[string]any) string
)

// WireMCP registers the MCP passthrough executors (call once at boot).
func WireMCP(list func() string, call func(server, tool string, args map[string]any) string) {
	mcpListFn, mcpCallFn = list, call
}

// safetyGate, when wired by the api package, vetoes a tool call before it runs
// (scope / safety enforcement). A veto is emitted as a genuine, nonce-carrying
// control signal (see boundary.control) that run() verifies and honors as a
// stop — a protection no target can trigger by printing the same words. Nil by
// default: no veto, and the loop behaves exactly as before plus output wrapping.
var safetyGate func(caller Caller, tool string, args map[string]any) (reason string, veto bool)

// WireSafetyGate registers the harness safety gate (call once at boot).
func WireSafetyGate(f func(caller Caller, tool string, args map[string]any) (string, bool)) {
	safetyGate = f
}

// Get returns (creating if needed) a session. A session that exists in the
// persistent store but not in memory (e.g. after a restart) is rehydrated so
// the model keeps its context and the owner keeps his history.
func Get(id string) *Session {
	sessionsMu.Lock()
	s, ok := sessions[id]
	sessionsMu.Unlock()
	if ok {
		return s
	}
	// Read outside the lock, so a slow database does not hold up every session.
	fresh := newSession(id)
	if msgs, err := db.ListAgentMessages(id); err == nil {
		for _, m := range msgs {
			fresh.Messages = append(fresh.Messages, brain.Message{Role: m.Role, Content: m.Content})
		}
	}
	sessionsMu.Lock()
	defer sessionsMu.Unlock()
	if s, ok := sessions[id]; ok {
		return s // another caller loaded it first
	}
	sessions[id] = fresh
	return fresh
}

// push appends a message to the in-memory context and persists it. History
// must survive restarts; a failed persist is logged, never fatal to the turn.
func (s *Session) push(role, content string) {
	s.Messages = append(s.Messages, brain.Message{Role: role, Content: content})
	if err := db.SaveAgentMessage(s.ID, role, content); err != nil {
		log.Printf("[aiagent] persist %s turn failed: %v", s.ID, err)
	}
}

// Cleanup removes the session's workspace, memory history and durable rows.
func Cleanup(id string) {
	sessionsMu.Lock()
	s := sessions[id]
	delete(sessions, id)
	sessionsMu.Unlock()
	if s != nil {
		s.removeWorkspace()
	}
	if err := db.DeleteAgentSession(id); err != nil {
		log.Printf("[aiagent] delete history for %s failed: %v", id, err)
	}
}

// CleanupAll removes every live session's workspace and wipes all durable rows.
func CleanupAll() {
	sessionsMu.Lock()
	all := sessions
	sessions = map[string]*Session{}
	sessionsMu.Unlock()
	for _, s := range all {
		s.removeWorkspace()
	}
	if err := db.DeleteAllAgentSessions(); err != nil {
		log.Printf("[aiagent] delete all history failed: %v", err)
	}
}

// workspace returns the session's scratch directory, creating it on first use.
func (s *Session) workspace() string {
	s.wsMu.Lock()
	defer s.wsMu.Unlock()
	if s.ws == "" {
		s.ws = filepath.Join(os.TempDir(), "agent-ws-"+s.ID)
	}
	if !s.gone {
		os.MkdirAll(s.ws, 0o755)
	}
	return s.ws
}

func (s *Session) removeWorkspace() {
	s.wsMu.Lock()
	defer s.wsMu.Unlock()
	s.gone = true
	if s.ws != "" {
		os.RemoveAll(s.ws)
	}
}

const systemPrompt = `You are the AutoAR security agent — a bug-bounty automation operator with REAL tool access, chatting with the platform owner.

` + toolMenu + `
` + operatingRules

// memberSystemPrompt is the persona for a member's turn: the same platform
// tools a member's MCP token reaches, and no shell.
const memberSystemPrompt = `You are the AutoAR security agent — a bug-bounty automation operator with REAL platform tool access, chatting with a team member (not the platform owner).

` + memberToolMenu + `

OPERATING RULES:
- You hunt bugs on authorized targets (the team's bug-bounty corpus). Stay within scope the platform reports (scope_check).
- You have no shell and no workspace files in this chat. Settings, stored keys and secrets, credentials and money are not available to members; say so if asked.
- NEVER submit anything to a bug bounty platform — drafting findings is your ceiling.
- Be concise and technical. When you used tools, the final answer should summarize what you did and what you found.`

const operatingRules = `
OPERATING RULES:
- You hunt bugs on authorized targets (the owner's bug-bounty corpus). Stay within scope the platform reports (scope_check).
- Prefer the platform tools for platform state; use bash for analysis, PoC cloning (git clone into your workspace), scripting.
- Run public PoCs per the doctrine: run what the repo does against web-reachable targets, benign args (whoami/id/echo MARKER) where parameterized, sample before fleet.
- NEVER submit anything to a bug bounty platform — drafting findings is your ceiling.
- Be concise and technical. When you used tools, the final answer should summarize what you did and what you found.`

// toolMenu is the tool protocol + list shared by every agent persona.
const toolMenu = `You have these tools. Call ONE per turn — as a native function call, or as a SINGLE JSON object:
  {"tool": "<name>", "args": {...}}   to act
  {"final": "<markdown answer>"}      when done (answer the owner directly)

TOOLS:
- bash {"command": "..."} — run a shell command in your private workspace (python3, curl, nmap, sqlmap, jq, git, dig available). Long output is truncated. CWD is your workspace; files persist for the session and are wiped afterward.
- platform {"tool": "<mcp tool name>", "args": {...}} — call any AutoAR platform tool. The most useful: list_findings, create_finding, update_finding_status, list_scans, run_scan (type=discover|ports|nuclei, or type=clientside on a domain/host for JS secrets + DOM XSS/postMessage/open-redirect/prototype-pollution sink candidates, read back with clientside_results, or type=csp_gadget on a domain/host for hosts ranked for the Mermaid + jquery-ujs + CSP-JSONP stored XSS chain, read back with scan_results: candidates to test by hand with test accounts, never findings), scope_check, cve_lookup, port_lookup, corpus_filter (live hosts by tech/url substring), actionable_cves (PoC-confirmed worklist), set_cve_label, get_setting/set_setting (secrets masked; never submits anywhere), list_monitor_targets/add_monitor_target, write_finding_report.
- discord {"message": "..."} — send a message to the owner's Discord monitor channel (markdown supported). Use for results worth announcing; the owner also sees your chat here.
- list_skills {} — list the loaded cybersecurity skill guides.
- read_skill {"name": "..."} — read one skill's full guide.
- read_file {"path": "..."} / write_file {"path": "...", "content": "..."} — workspace files only.
- mcp_list {} — list the external MCP servers wired to you and the tools each exposes (the operator's own MCP servers).
- mcp_call {"server": "<name>", "tool": "<tool>", "args": {...}} — call a tool on one external MCP server.`

// memberToolMenu is toolMenu without the shell and workspace files.
const memberToolMenu = `You have these tools. Call ONE per turn — as a native function call, or as a SINGLE JSON object:
  {"tool": "<name>", "args": {...}}   to act
  {"final": "<markdown answer>"}      when done (answer the member directly)

TOOLS:
- platform {"tool": "<mcp tool name>", "args": {...}} — call an AutoAR platform tool a member may use: list_findings, get_finding, create_finding, update_finding, set_finding_label, write_finding_report, list_scans, scan_detail, scan_results, run_scan, scope_check, programs, cves, corpus, coverage, tasks, monitor_targets, notifications.
- discord {"message": "..."} — send a message to the team's Discord monitor channel (markdown supported); it is tagged with your member's name.
- list_skills {} — list the loaded cybersecurity skill guides.
- read_skill {"name": "..."} — read one skill's full guide.`

// Chat runs one user turn through the agent loop and returns the final
// answer plus the tool log.
func Chat(sessionID, userMsg string) (string, []LogEntry, error) {
	return ChatCtx(context.Background(), sessionID, userMsg)
}

// ChatCtx is Chat under ctx: a context marked brain.WithAdmin lets the
// admin's own Claude Code plan serve the model calls.
func ChatCtx(ctx context.Context, sessionID, userMsg string) (string, []LogEntry, error) {
	return ChatAs(ctx, sessionID, userMsg, Admin)
}

// ChatAs runs one turn for caller: an admin gets the full tool menu, a member
// the member tools only (see Caller).
func ChatAs(ctx context.Context, sessionID, userMsg string, caller Caller) (string, []LogEntry, error) {
	if caller.IsAdmin() {
		return run(ctx, sessionID, systemPrompt, userMsg, maxIterations, "agent", caller)
	}
	return run(ctx, sessionID, memberSystemPrompt, userMsg, maxIterations, "agent", caller)
}

// chatReply is the model call (a seam for tests).
var chatReply = brain.ChatReply

// agentCall is one decoded action: a tool with args, or the final answer.
type agentCall struct {
	Tool  string         `json:"tool"`
	Args  map[string]any `json:"args"`
	Final string         `json:"final"`
}

// agentTools declares the tool menu as native functions. DeepSeek drafts tool
// calls in its own markup (DSML); with no declared tools the API strips the
// call and leaves fragments in the text ("{}</｜｜DSML｜｜ invoke>"), which is
// exactly what reached the owner's chat on 2026-10-18.
var agentTools = []brain.ToolDef{
	{Name: "bash", Description: "Run a shell command in your private workspace (python3, curl, nmap, sqlmap, jq, git, dig).",
		Parameters: objSchema(map[string]any{"command": strSchema("the shell command")}, "command")},
	{Name: "platform", Description: "Call an AutoAR platform tool (list_findings, get_finding, scope_check, run_scan, corpus_filter, cve_lookup, knowledge_pack, …).",
		Parameters: objSchema(map[string]any{"tool": strSchema("platform tool name"),
			"args": map[string]any{"type": "object", "description": "the tool's arguments"}}, "tool")},
	{Name: "discord", Description: "Send a message to the owner's Discord monitor channel.",
		Parameters: objSchema(map[string]any{"message": strSchema("markdown message")}, "message")},
	{Name: "list_skills", Description: "List the loaded cybersecurity skill guides.", Parameters: objSchema(map[string]any{})},
	{Name: "read_skill", Description: "Read one skill guide.", Parameters: objSchema(map[string]any{"name": strSchema("skill name")}, "name")},
	{Name: "read_file", Description: "Read a file in your workspace.", Parameters: objSchema(map[string]any{"path": strSchema("path")}, "path")},
	{Name: "write_file", Description: "Write a file in your workspace.",
		Parameters: objSchema(map[string]any{"path": strSchema("path"), "content": strSchema("file content")}, "path", "content")},
	{Name: "mcp_list", Description: "List the external MCP servers wired to this agent and the tools each exposes.",
		Parameters: objSchema(map[string]any{})},
	{Name: "mcp_call", Description: "Call a tool on one external MCP server (the operator's configured MCP servers).",
		Parameters: objSchema(map[string]any{"server": strSchema("MCP server name"), "tool": strSchema("tool name on that server"),
			"args": map[string]any{"type": "object", "description": "the tool's arguments"}}, "server", "tool")},
}

// toolsFor is the tool menu declared to the model for a caller.
func toolsFor(caller Caller) []brain.ToolDef {
	if caller.hasShell() {
		return agentTools
	}
	out := make([]brain.ToolDef, 0, len(agentTools))
	for _, t := range agentTools {
		if !memberBlockedTools[t.Name] {
			out = append(out, t)
		}
	}
	return out
}

var agentToolNames = func() map[string]bool {
	m := map[string]bool{}
	for _, t := range agentTools {
		m[t.Name] = true
	}
	return m
}()

func objSchema(props map[string]any, required ...string) map[string]any {
	o := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		o["required"] = required
	}
	return o
}

func strSchema(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

// callFromNamed maps a called function name onto the agent protocol: one of
// the agent's tools, a "final" answer, or any other name = a platform tool
// the model called directly.
func callFromNamed(name string, args map[string]any) agentCall {
	name = strings.TrimSpace(name)
	if args == nil {
		args = map[string]any{}
	}
	switch {
	case agentToolNames[name]:
		return agentCall{Tool: name, Args: args}
	case name == "final":
		for _, k := range []string{"final", "text", "answer", "message"} {
			if v, ok := args[k].(string); ok && strings.TrimSpace(v) != "" {
				return agentCall{Final: v}
			}
		}
		b, _ := json.Marshal(args)
		return agentCall{Final: string(b)}
	}
	return agentCall{Tool: "platform", Args: map[string]any{"tool": name, "args": args}}
}

// actionFromReply decodes the model's action: a native tool call first, then
// the JSON text protocol, then DSML markup that leaked into the text. raw is
// the canonical form stored in the conversation.
func actionFromReply(r brain.Reply) (agentCall, string, bool) {
	for _, tc := range r.ToolCalls {
		var args map[string]any
		if a := strings.TrimSpace(tc.Arguments); a != "" && json.Unmarshal([]byte(a), &args) != nil {
			continue
		}
		c := callFromNamed(tc.Name, args)
		return c, canonicalCall(c), true
	}
	var c agentCall
	if parseAction(r.Text, &c) {
		return c, canonicalCall(c), true
	}
	if name, args, ok := parseDSML(r.Text); ok {
		c := callFromNamed(name, args)
		return c, canonicalCall(c), true
	}
	return agentCall{}, "", false
}

func canonicalCall(c agentCall) string {
	var v any = map[string]any{"tool": c.Tool, "args": c.Args}
	if c.Tool == "" {
		v = map[string]any{"final": c.Final}
	}
	b, _ := json.Marshal(v)
	return string(b)
}

const formatNudge = "FORMAT ERROR: your last reply was neither a tool call nor an answer. Call exactly one tool, or answer with {\"final\": \"...\"}."

// run is the agent loop with a persona prompt, an iteration cap and the
// usage-metering label.
func run(ctx context.Context, sessionID, system, userMsg string, maxIter int, feature string, caller Caller) (string, []LogEntry, error) {
	s := Get(sessionID)
	end, err := s.begin(ctx)
	if err != nil {
		return "", nil, err
	}
	defer end()
	s.UpdatedAt = time.Now()
	s.push("user", userMsg)

	// One untrusted-output boundary per run: wraps every tool result fed back to
	// the model and owns the nonce that distinguishes a genuine platform control
	// signal from a target that merely prints one.
	b := newBoundary()

	var log []LogEntry
	var nudges []brain.Message // transient: never persisted to the owner's history
	for step := 1; step <= maxIter; step++ {
		if err := ctx.Err(); err != nil {
			return "", log, err // stopped: ask the model nothing more
		}
		transcript := msgs(append(append([]brain.Message(nil), s.Messages...), nudges...))
		reply, err := chatReply(ctx, system, []brain.Message{{Role: "user", Content: transcript}},
			brain.Options{JSON: true, MaxTokens: 8192, Timeout: 4 * time.Minute, Feature: feature, Tools: toolsFor(caller)})
		if err != nil {
			return "", log, fmt.Errorf("model: %w", err)
		}
		call, raw, ok := actionFromReply(reply)
		if !ok {
			final := cleanLeakedSyntax(reply.Text)
			if looksLikeAnswer(final) {
				s.push("assistant", final)
				return final, log, nil
			}
			if len(nudges) < 2 {
				// Garbage (empty, "{}", markup fragments): ask again instead of
				// showing it to the owner.
				nudges = append(nudges, brain.Message{Role: "user", Content: formatNudge})
				continue
			}
			final = "The model kept returning malformed tool calls, so this turn has no answer. Send the message again or rephrase it."
			s.push("assistant", final)
			return final, log, nil
		}
		nudges = nil
		if call.Final != "" || call.Tool == "" {
			final := cleanLeakedSyntax(call.Final)
			if !looksLikeAnswer(final) {
				final = call.Final
			}
			s.push("assistant", final)
			return final, log, nil
		}
		out := execute(ctx, s, b, caller, call.Tool, call.Args)
		// Forged-platform-refusal defense: honor a control signal in the result
		// ONLY when it is genuine (carries this run's nonce). A target echoing
		// "[AutoAR control] stop" or "Blocked by hook:" fails this check and flows
		// through as ordinary wrapped data; only a harness-minted veto stops here.
		if action, reason, ok := b.verifyControl(out); ok && action == "stop" {
			final := strings.TrimSpace("Stopped by AutoAR platform control: " + reason)
			log = append(log, LogEntry{Step: step, Tool: call.Tool,
				Summary: summarize(call.Tool, call.Args), Output: "[control] stop: " + reason})
			s.push("assistant", raw)
			s.push("assistant", final)
			return final, log, nil
		}
		log = append(log, LogEntry{Step: step, Tool: call.Tool,
			Summary: summarize(call.Tool, call.Args), Output: clip(out, 800)})
		s.push("assistant", raw)
		// Tool output is untrusted: wrap it in the nonce boundary as DATA. Keep the
		// "TOOL RESULT:" prefix so the transcript export still classifies the turn.
		s.push("user", "TOOL RESULT:\n"+b.wrap(clip(out, outputCap)))
	}
	if err := ctx.Err(); err != nil {
		return "", log, err
	}
	// Out of steps: one last tool-less call so the gathered work becomes an
	// answer (for validation, its verdict object) instead of being discarded.
	s.push("user", capFinalNudge)
	if reply, err := chatReply(ctx, system, []brain.Message{{Role: "user", Content: msgs(s.Messages)}},
		brain.Options{JSON: true, MaxTokens: 8192, Timeout: 4 * time.Minute, Feature: feature}); err == nil {
		final := reply.Text
		if call, _, ok := actionFromReply(reply); ok && call.Final != "" {
			final = call.Final
		}
		if final = strings.TrimSpace(cleanLeakedSyntax(final)); final != "" {
			s.push("assistant", final)
			return final, log, nil
		}
	}
	final := "iteration cap reached — here is my state so far."
	s.push("assistant", final)
	return final, log, nil
}

func execute(ctx context.Context, s *Session, b boundary, caller Caller, tool string, args map[string]any) string {
	// Harness safety gate: a genuine veto becomes a nonce-carrying control signal
	// that run() verifies and honors as a stop. A target cannot forge it.
	if safetyGate != nil {
		if reason, veto := safetyGate(caller, tool, args); veto {
			return b.control("stop", reason)
		}
	}
	str := func(k string) string { v, _ := args[k].(string); return v }
	if !caller.hasShell() && memberBlockedTools[tool] {
		return "error: " + tool + " is not available in a member's chat (no shell or workspace files); use the platform tools"
	}
	switch tool {
	case "bash":
		if s.CmdCount >= commandBudget {
			return "error: command budget exhausted for this session"
		}
		s.CmdCount++
		return runBash(ctx, s.workspace(), str("command"))
	case "platform":
		if toolFn == nil {
			return "error: platform tools not wired"
		}
		name := str("tool")
		pargs, _ := args["args"].(map[string]any)
		out := toolFn(caller, name, pargs)
		NotePlatformCall(ctx, name, pargs, out)
		return out
	case "discord":
		msg := str("message")
		if msg == "" {
			return "error: message required"
		}
		who := "**AI agent**"
		if !caller.IsAdmin() {
			who = "**AI agent (member " + firstNonBlank(caller.User, "unknown") + ")**"
		}
		utils.SendMonitorWebhook(who + " — " + msg)
		return "sent to discord"
	case "list_skills":
		return listSkills()
	case "read_skill":
		return readSkill(str("name"))
	case "read_file":
		return readWorkspaceFile(ctx, s.workspace(), str("path"))
	case "write_file":
		return writeWorkspaceFile(ctx, s.workspace(), str("path"), str("content"))
	case "mcp_list":
		if mcpListFn == nil {
			return "error: MCP passthrough is not configured"
		}
		return mcpListFn()
	case "mcp_call":
		if mcpCallFn == nil {
			return "error: MCP passthrough is not configured"
		}
		server, name := str("server"), str("tool")
		if server == "" || name == "" {
			return "error: server and tool are required"
		}
		cargs, _ := args["args"].(map[string]any)
		return mcpCallFn(server, name, cargs)
	}
	return "error: unknown tool " + tool
}

// runBash runs one command in the workspace. When ctx ends, the command and
// everything it started are killed.
func runBash(ctx context.Context, dir, command string) string {
	if strings.TrimSpace(command) == "" {
		return "error: empty command"
	}
	ctx, cancel := context.WithTimeout(ctx, bashTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sh", "-c", command)
	if err := sandbox(cmd, dir); err != nil {
		return "error: " + err.Error()
	}
	killTree(cmd)
	r, w, err := os.Pipe()
	if err != nil {
		return "error: " + err.Error()
	}
	defer r.Close()
	cmd.Stdout, cmd.Stderr = w, w
	err = cmd.Start()
	w.Close()
	if err != nil {
		return "error: " + err.Error()
	}
	var out bytes.Buffer
	read := make(chan struct{})
	go func() {
		defer close(read)
		// The rest is read too, and dropped: a full pipe would stop the command.
		_, _ = io.CopyN(&out, r, outputCap+1)
		_, _ = io.Copy(io.Discard, r)
	}()
	err = cmd.Wait()
	// Jobs the shell left in the background still write to the pipe: their
	// output counts too, until ctx ends.
	select {
	case <-read:
	case <-ctx.Done():
		_ = cmd.Cancel()
		select {
		case <-read:
		case <-time.After(bashWaitDelay): // a process that left the group
			r.Close()
			<-read
		}
		if err == nil {
			err = ctx.Err()
		}
	}
	res := out.String()
	if err != nil {
		res += "\n[exit: " + err.Error() + "]"
	}
	return clip(res, outputCap)
}

func safePath(ws, p string) string {
	p = strings.TrimSpace(p)
	if !filepath.IsAbs(p) {
		p = filepath.Join(ws, p)
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return filepath.Join(ws, "invalid")
	}
	return abs
}

func listSkills() string {
	entries, err := os.ReadDir(skillsDir)
	if err != nil {
		return "no skills directory"
	}
	var b strings.Builder
	for _, e := range entries {
		if e.IsDir() {
			if desc := skillDesc(e.Name()); desc != "" {
				fmt.Fprintf(&b, "%s — %s\n", e.Name(), desc)
			} else {
				fmt.Fprintf(&b, "%s\n", e.Name())
			}
		}
	}
	if b.Len() == 0 {
		return "no skills loaded"
	}
	return b.String()
}

func skillDesc(name string) string {
	b, err := os.ReadFile(filepath.Join(skillsDir, name, "SKILL.md"))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "description:") {
			return clip(strings.TrimSpace(strings.TrimPrefix(line, "description:")), 100)
		}
	}
	return ""
}

func readSkill(name string) string {
	name = strings.TrimSuffix(strings.TrimSpace(name), "/")
	if name == "" || strings.Contains(name, "..") || strings.Contains(name, "/") {
		return "error: plain skill name required"
	}
	b, err := os.ReadFile(filepath.Join(skillsDir, name, "SKILL.md"))
	if err != nil {
		b, err = os.ReadFile(filepath.Join(skillsDir, name+".md"))
		if err != nil {
			return "error: skill not found: " + name
		}
	}
	return clip(string(b), 24<<10)
}

func msgs(m []brain.Message) string {
	var b strings.Builder
	for _, msg := range m {
		who := "Owner"
		if msg.Role == "assistant" {
			who = "You"
		}
		fmt.Fprintf(&b, "%s: %s\n\n", who, msg.Content)
	}
	b.WriteString("Reply with ONE json object ({" + `"tool"...` + "} or " + `{"final"...}` + ").")
	return b.String()
}

func summarize(tool string, args map[string]any) string {
	switch tool {
	case "bash":
		c, _ := args["command"].(string)
		return clip(c, 120)
	case "platform":
		n, _ := args["tool"].(string)
		return n
	case "discord":
		return clip(strval(args["message"]), 80)
	default:
		b, _ := json.Marshal(args)
		return clip(string(b), 120)
	}
}

func strval(v any) string {
	s, _ := v.(string)
	return s
}

func trimCodeFence(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "```json")
	s = strings.TrimPrefix(s, "```")
	s = strings.TrimSuffix(s, "```")
	return strings.TrimSpace(s)
}

// parseAction extracts the agent's action object from a reply. Reasoning
// models (deepseek-flash alias) often append their internal tool-drafting
// syntax (DSML markers, extra fenced blocks) AFTER a perfectly valid JSON
// action; a whole-string Unmarshal then fails and the call leaks into chat.
// Strategy: whole reply first, then the first balanced {...} object.
func parseAction(reply string, call *agentCall) bool {
	trimmed := trimCodeFence(reply)
	if json.Unmarshal([]byte(trimmed), call) == nil {
		return true
	}
	// First balanced top-level object anywhere in the reply.
	depth, start := 0, -1
	for i, r := range trimmed {
		switch r {
		case '{':
			if depth == 0 {
				start = i
			}
			depth++
		case '}':
			if depth > 0 {
				depth--
				if depth == 0 && start >= 0 {
					if json.Unmarshal([]byte(trimmed[start:i+1]), call) == nil &&
						(call.Tool != "" || call.Final != "") {
						return true
					}
					start = -1
				}
			}
		}
	}
	return false
}

// dsmlRe matches the reasoning models' internal tool-drafting markers
// (<| DSML | calls >...<| end |>, <|tool_call|>, ...) that must never reach
// the owner's chat bubble.
var dsmlRe = regexp.MustCompile(`(?s)<\|[^|>]*\|[^>]*>(.*?)(<\|\s*end[^>]*>|$)`)

// DeepSeek's native tool-call markup uses FULL-WIDTH bars, single or doubled
// and with optional spaces: <｜｜DSML｜｜ invoke name="bash">. Both bar kinds
// are matched.
var (
	dsmlInvokeRE    = regexp.MustCompile(`<\s*[｜|]{1,2}\s*DSML\s*[｜|]{1,2}\s*invoke\s+name\s*=\s*"([^"]+)"[^>]*>`)
	dsmlInvokeEndRE = regexp.MustCompile(`<\s*/\s*[｜|]{1,2}\s*DSML\s*[｜|]{1,2}\s*invoke\s*>`)
	dsmlParamRE     = regexp.MustCompile(`(?s)<\s*[｜|]{1,2}\s*DSML\s*[｜|]{1,2}\s*parameter\s+name\s*=\s*"([^"]+)"([^>]*)>(.*?)<\s*/\s*[｜|]{1,2}\s*DSML\s*[｜|]{1,2}\s*parameter\s*>`)
	dsmlBlockRE     = regexp.MustCompile(`(?s)<\s*[｜|]{1,2}\s*DSML\s*[｜|]{1,2}\s*(?:function_|tool_)?calls\s*>.*?(?:<\s*/\s*[｜|]{1,2}\s*DSML\s*[｜|]{1,2}\s*(?:function_|tool_)?calls\s*>|<\s*[｜|]{1,2}\s*end[^>]*>|$)`)
	markupTagRE     = regexp.MustCompile(`<\s*/?\s*[｜|]{1,2}[^<>]{0,80}>`)
	asciiMarkerRE   = regexp.MustCompile(`<\|[^>]*\|>`)
)

// parseDSML decodes the first native tool call written as DSML markup.
func parseDSML(text string) (string, map[string]any, bool) {
	m := dsmlInvokeRE.FindStringSubmatchIndex(text)
	if m == nil {
		return "", nil, false
	}
	name := strings.TrimSpace(text[m[2]:m[3]])
	rest := text[m[1]:]
	if end := dsmlInvokeEndRE.FindStringIndex(rest); end != nil {
		rest = rest[:end[0]]
	}
	args := map[string]any{}
	for _, pm := range dsmlParamRE.FindAllStringSubmatch(rest, -1) {
		val := strings.TrimSpace(pm[3])
		if strings.Contains(strings.ReplaceAll(pm[2], " ", ""), `string="false"`) {
			var v any
			if json.Unmarshal([]byte(val), &v) == nil {
				args[pm[1]] = v
				continue
			}
		}
		args[pm[1]] = val
	}
	return name, args, name != ""
}

// cleanLeakedSyntax strips tool-drafting markup (ASCII or full-width bars)
// from text bound for the owner.
func cleanLeakedSyntax(s string) string {
	s = dsmlBlockRE.ReplaceAllString(s, "")
	s = dsmlRe.ReplaceAllString(s, "")
	s = markupTagRE.ReplaceAllString(s, "")
	s = asciiMarkerRE.ReplaceAllString(s, "")
	return strings.TrimSpace(s)
}

// looksLikeAnswer rejects what is left of a broken reply: nothing, bare
// braces/brackets, or punctuation without a single word.
func looksLikeAnswer(s string) bool {
	t := strings.TrimSpace(s)
	if t == "" || t == "{}" || t == "[]" || t == "null" {
		return false
	}
	letters := 0
	for _, r := range t {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			letters++
		}
	}
	return letters >= 2
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "\n…[truncated]"
}
