package aiagent

import "context"

// RunTask runs one agentic session with a caller-supplied system prompt and
// user message, returning the agent's final answer and its tool log. It is the
// exported seam the hunt engine's worker builds on: the worker supplies a
// scoped-check system prompt (embed ToolMenu() so the model knows its tools) and
// gets the full ReAct tool loop — bash in a sandbox plus the platform tools —
// for free. Pass brain.WithAdmin(ctx) to prefer the admin's Claude Code model;
// a plain ctx routes to the configured provider chain (the worker-rotation
// path: opencode / command-code / deepseek via AI_PROVIDER + AI_FALLBACK).
func RunTask(ctx context.Context, sessionID, system, userMsg string, maxIter int, feature string, caller Caller) (string, []LogEntry, error) {
	return run(ctx, sessionID, system, userMsg, maxIter, feature, caller)
}

// ToolMenu is the shared tool protocol + list every agent persona is given. The
// hunt worker embeds it in its own system prompt so the model calls the same
// bash + platform tools the chat and validation agents use.
func ToolMenu() string { return toolMenu }
