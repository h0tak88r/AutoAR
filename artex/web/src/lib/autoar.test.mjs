import { AUTOAR_MENU_PATHS, appPath, inAutoarMenu, routePath } from "./autoar.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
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

test("the More menu leaves out exactly the pages AutoAR's menu has", () => {
  const html = readFileSync(new URL("../../../../internal/api/ui/index.html", import.meta.url), "utf8");
  const linked = [...html.matchAll(/data-hunt-path="([^"]+)"/g)].map((m) => m[1]);
  assert.deepEqual([...AUTOAR_MENU_PATHS].sort(), linked.sort());
  assert.equal(inAutoarMenu("/function/tasks"), true);
  assert.equal(inAutoarMenu("/system/intercept/rules"), false);
  assert.equal(inAutoarMenu("/dashboard"), false);
});
