import { canOpen, isAdminPage } from "./roles.ts";
import assert from "node:assert/strict";
import { test } from "node:test";

test("members open every page except the engine's settings", () => {
  for (const path of ["/function/tasks/", "/function/traffic", "/chat/", "/dashboard", "/systemic"]) {
    assert.equal(canOpen(path, "member"), true, path);
  }
  for (const path of ["/system/intercept", "/system/intercept/", "/system/intercept/approvals/"]) {
    assert.equal(canOpen(path, "member"), true, path);
  }
  for (const path of [
    "/system/settings/",
    "/system/llm",
    "/system/mcp/",
    "/system/skills/",
    "/system/agents/detail/",
    "/system/intercept/rules/",
    "/system/intercept/assets",
  ]) {
    assert.equal(isAdminPage(path), true, path);
    assert.equal(canOpen(path, "member"), false, path);
    assert.equal(canOpen(path, "admin"), true, path);
    assert.equal(canOpen(path, "service"), true, path);
  }
});

test("an unknown role gets no admin page", () => {
  assert.equal(canOpen("/system/settings", undefined), false);
  assert.equal(canOpen("/function/tasks", undefined), true);
});
