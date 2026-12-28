import { canChangeFile, canOpen, isAdmin } from "./roles.ts";
import assert from "node:assert/strict";
import { test } from "node:test";

test("members open every page except the MCP servers", () => {
  for (const path of [
    "/function/tasks/",
    "/function/sync/",
    "/chat/",
    "/dashboard",
    "/system/agents/detail/",
    "/system/tools",
    "/system/intercept/rules/",
    "/system/settings/",
    "/system/llm",
    "/system/notify/",
    "/system/chat-bridge/",
    "/system/logs/",
    "/system/mcpx",
  ]) {
    assert.equal(canOpen(path, "member"), true, path);
  }
  for (const path of ["/system/mcp", "/system/mcp/", "/system/mcp/detail/"]) {
    assert.equal(canOpen(path, "member"), false, path);
    assert.equal(canOpen(path, undefined), false, path);
    assert.equal(canOpen(path, "admin"), true, path);
    assert.equal(canOpen(path, "service"), true, path);
  }
});

test("members have the controls of the pages they open, an unknown role has none", () => {
  assert.equal(isAdmin("member"), true);
  assert.equal(isAdmin("admin"), true);
  assert.equal(isAdmin(undefined), false);
  assert.equal(canChangeFile("", "member"), true);
  assert.equal(canChangeFile("tasks", undefined), false);
  assert.equal(canChangeFile("tasks/1", undefined), true);
});
