import { appPath, routePath } from "./autoar.ts";
import { taskAssetSourceLabel } from "./task-assets.ts";
import assert from "node:assert/strict";
import { test } from "node:test";

test("routePath is the exported route with its query and without the base path", () => {
  assert.equal(routePath("/function/tasks", ""), "/function/tasks/");
  assert.equal(routePath("/function/tasks/detail/", "id=3&tab=graph"), "/function/tasks/detail/?id=3&tab=graph");
  assert.equal(routePath("/chat", "?c=1"), "/chat/?c=1");
});

test("appPath accepts pages of this app", () => {
  assert.equal(appPath("/function/tasks/detail/?id=3"), "/function/tasks/detail/?id=3");
  assert.equal(appPath("/chat/?c=1#x"), "/chat/?c=1#x");
  assert.equal(appPath("/"), "/");
});

test("appPath refuses anything that could leave the origin", () => {
  for (const path of [
    undefined,
    null,
    7,
    {},
    "",
    "function/tasks",
    "//evil.example/x",
    "/\\evil.example",
    "\\\\evil.example",
    "/\t/evil.example",
    "/\n/evil.example",
    " //evil.example",
    "/..//evil.example",
    "/x/..//evil.example",
    "https://evil.example/",
    "javascript:alert(1)",
  ]) {
    assert.equal(appPath(path), null, String(path));
  }
});

test("an asset of a hunt that AutoAR knew says so", () => {
  assert.equal(taskAssetSourceLabel("autoar"), "AutoAR");
});
