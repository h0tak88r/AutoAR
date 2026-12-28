import { approvalArgumentsPreview, approvalCommand, approvalReason, approvalTitle } from "./approval-presentation.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("promotes a structured title and removes it from the reason body", () => {
  const reason =
    "Title: Review HTTP request to api.example.test:443\nAction: Send an HTTP request.\nReason: Approval is required.";
  assert.equal(approvalTitle({ tool_name: "WebFetch", reason }), "Review HTTP request to api.example.test:443");
  assert.equal(approvalReason(reason), "Action: Send an HTTP request.\nReason: Approval is required.");
});

test("uses action-specific titles for legacy rows without changing their reasons", () => {
  assert.equal(approvalTitle({ tool_name: "Bash", reason: "rule requires approval" }), "Review shell command");
  assert.equal(approvalTitle({ tool_name: "bash", reason: "rule requires approval" }), "Review shell command");
  assert.equal(approvalTitle({ tool_name: "py_exec", reason: "rule requires approval" }), "Review Python code");
  assert.equal(approvalTitle({ tool_name: "WebFetch", reason: "manual review" }), "Review HTTP request");
  assert.equal(
    approvalTitle({ tool_name: "mcp__db__query", reason: "manual review" }),
    "Review mcp__db__query request",
  );
  assert.equal(approvalReason("rule requires approval"), "rule requires approval");
});

test("removes a promoted title before stripping the model preview prefix", () => {
  const reason = "Title: Review shell command\n[model] Approval is required.";
  assert.equal(approvalReason(reason).replace(/^\[model\]\s*/, ""), "Approval is required.");
});

test("approvalCommand prefers non-empty effective_command over raw tool_input fields", () => {
  // Case-colliding or wrapped command: server effective_command wins over raw tool_input.command.
  assert.equal(
    approvalCommand({
      tool_name: "Bash",
      tool_input: { command: "echo safe", Command: "rm -rf /srv/data" },
      effective_command: "rm -rf /srv/data",
    }),
    "rm -rf /srv/data",
  );
  // ExecuteExtraTool / shell_send where raw tool_input has no top-level command field.
  assert.equal(
    approvalCommand({
      tool_name: "ExecuteExtraTool",
      tool_input: { tool: "Bash", input: { command: "id" } },
      effective_command: "id",
    }),
    "id",
  );
  // Detail effective_command is used when the initial row predates or omits it.
  assert.equal(
    approvalCommand(
      { tool_name: "Bash", tool_input: { command: "echo safe" } },
      { tool_name: "Bash", effective_command: "id" },
    ),
    "id",
  );
});

test("approvalCommand falls back to raw tool_input extraction when effective_command is absent or empty", () => {
  assert.equal(approvalCommand({ tool_name: "Bash", tool_input: { command: "ls -la" } }), "ls -la");
  assert.equal(
    approvalCommand({ tool_name: "Bash", tool_input: { command: "ls -la" }, effective_command: "" }),
    "ls -la",
  );
  assert.equal(approvalCommand({ tool_name: "py_exec", tool_input: { code: "print(1)" } }), "print(1)");
  assert.equal(approvalCommand({ tool_name: "WebFetch", tool_input: { url: "https://example.test" } }), undefined);
});

test("approvalArgumentsPreview prefers effective_command and falls back to serialized tool_input", () => {
  assert.equal(
    approvalArgumentsPreview({
      tool_name: "Bash",
      tool_input: { command: "echo safe", Command: "id" },
      effective_command: "id",
    }),
    "id",
  );
  assert.equal(
    approvalArgumentsPreview({
      tool_name: "WebFetch",
      tool_input: { url: "https://example.test" },
    }),
    '{"url":"https://example.test"}',
  );
});
