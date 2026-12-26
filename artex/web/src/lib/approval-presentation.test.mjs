import { approvalReason, approvalTitle } from "./approval-presentation.ts";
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
