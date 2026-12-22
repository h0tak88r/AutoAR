import { canChangeFile, canOpen, isAdmin, isAdminPage } from "./roles.ts";
import assert from "node:assert/strict";
import { test } from "node:test";

test("members open every page except the engine's settings", () => {
  for (const path of [
    "/function/tasks/",
    "/function/traffic",
    "/function/sync/",
    "/chat/",
    "/dashboard",
    "/systemic",
    "/system/agents/",
    "/system/agents/detail/",
    "/system/skills/",
    "/system/tools",
    "/system/intercept",
    "/system/intercept/approvals/",
    "/system/intercept/rules/",
    "/system/intercept/assets",
  ]) {
    assert.equal(canOpen(path, "member"), true, path);
  }
  for (const path of [
    "/system",
    "/system/settings/",
    "/system/llm",
    "/system/mcp/",
    "/system/notify/",
    "/system/chat-bridge/",
    "/system/logs/",
    "/system/toolsmith/",
  ]) {
    assert.equal(isAdminPage(path), true, path);
    assert.equal(canOpen(path, "member"), false, path);
    assert.equal(canOpen(path, "admin"), true, path);
    assert.equal(canOpen(path, "service"), true, path);
  }
});

test("an unknown role gets no admin page or control", () => {
  assert.equal(isAdmin(undefined), false);
  assert.equal(isAdmin("member"), false);
  assert.equal(isAdmin("admin"), true);
  assert.equal(canOpen("/system/settings", undefined), false);
  assert.equal(canOpen("/function/tasks", undefined), true);
});

test("members change files inside tasks and sessions only", () => {
  for (const path of ["", "new", "tasks", "sessions"]) {
    assert.equal(canChangeFile(path, "member"), false, path);
    assert.equal(canChangeFile(path, "admin"), true, path);
  }
  assert.equal(canChangeFile("tasks/1", "member"), true);
  assert.equal(canChangeFile("tasks/1/a.txt", "member"), true);
});
