import { appPath, gateNoticeMark, routePath, stillClosed } from "./autoar.ts";
import { serviceAddress, taskAssetSourceLabel } from "./task-assets.ts";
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

test("an asset of a hunt that AutoAR knew says so", () => {
  assert.equal(taskAssetSourceLabel("autoar"), "AutoAR");
});

test("a service shows where it is, and its name only when it is known", () => {
  const port = { service_type: "other", domain: "app.acme.example", port: 22 };
  // AutoAR knows open ports and not what listens there.
  assert.equal(serviceAddress({ ...port, service_name: "unknown" }), "app.acme.example:22");
  assert.equal(serviceAddress(port), "app.acme.example:22");
  assert.equal(serviceAddress({ ...port, ip: "192.0.2.7", service_name: "ssh" }), "192.0.2.7:22 (ssh)");
  assert.equal(serviceAddress({ service_type: "other", service_name: "ssh" }), "ssh");
  assert.equal(
    serviceAddress({ service_type: "http", url: "https://app.acme.example", service_name: "https" }),
    "https://app.acme.example",
  );
});

// The keys of a locale are the English texts of the pages.
test("the pages call a task of the engine a hunt", () => {
  const texts = Object.keys(JSON.parse(readFileSync(new URL("../i18n/locales/es.json", import.meta.url), "utf8")));
  const others = [
    // Tasks of a scanner that assets are synced from, and the commands of a chat bot.
    "By task",
    "Once the data source is ready, you can pick projects / tasks to sync.",
    "Search task names",
    "Select at least one task",
    "Task name",
  ];
  const wrong = texts.filter(
    (text) =>
      /\btasks?\b/i.test(text.replace(/\{\w+\}/g, "")) &&
      !others.includes(text) &&
      !text.startsWith("Commands: /tasks"),
  );
  assert.deepEqual(wrong, []);
});

test("a closed notice about approvals stays closed until there are more such hunts", () => {
  const closed = gateNoticeMark({ ungated: 1, turbo: 2 });
  assert.equal(stillClosed(closed, { ungated: 1, turbo: 2 }), closed);
  assert.equal(stillClosed(closed, { ungated: 2, turbo: 2 }), null);
  assert.equal(stillClosed(closed, { ungated: 0, turbo: 3 }), null);

  const fewer = stillClosed(closed, { ungated: 0, turbo: 1 });
  assert.equal(fewer, "0,1");
  assert.equal(stillClosed(fewer, { ungated: 0, turbo: 2 }), null, "a new hunt after one that ended");

  for (const mark of [null, "", "x", "1", "1,", "1,2,3", "-1,2"])
    assert.equal(stillClosed(mark, { ungated: 0, turbo: 0 }), null, String(mark));
});
