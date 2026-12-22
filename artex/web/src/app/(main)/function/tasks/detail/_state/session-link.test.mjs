import { createElement } from "react";

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { renderToStaticMarkup } from "react-dom/server";

import { linkedSession } from "./session-link.ts";
import assert from "node:assert/strict";
import test from "node:test";

const { SessionsTab } = await import("../_tabs/sessions-tab");

test("a link names a session by its id or by its store key", () => {
  for (const [id, key] of [
    ["s-planner", "plan"],
    ["s-main-0", "main:0"],
    ["s-main-12", "main:12"],
    ["9", "intent:9"],
  ]) {
    assert.deepEqual(linkedSession(id), { id, key });
    assert.deepEqual(linkedSession(key), { id, key });
  }
  for (const other of ["", "s-system", "main:x", "intent:", "intent:9/../8"]) {
    assert.deepEqual(linkedSession(other), { id: other, key: other });
  }
});

// sessionList maps the id of each entry in the tab's session list to what a click on it does.
function sessionList() {
  const clicks = {};
  const walk = (node) => {
    if (Array.isArray(node)) node.forEach(walk);
    if (node?.type?.name === "SessionItem") clicks[node.props.s.id] = node.props.onClick;
    if (node?.props) walk(node.props.children);
  };
  function Probe() {
    walk(SessionsTab({ taskId: "7", pendingIntercepts: [] }));
    return null;
  }
  renderToStaticMarkup(createElement(QueryClientProvider, { client: new QueryClient() }, createElement(Probe)));
  return clicks;
}

// Without a session and a tab in its address the page opens the graph.
test("a picked session is in the address together with its tab", () => {
  const pick = sessionList();
  const page = "https://autoar.example.com/hunt/function/tasks/detail";
  globalThis.window = {
    location: { href: `${page}?id=7&approval=5` },
    history: { replaceState: (_state, _title, url) => Object.assign(window.location, { href: String(url) }) },
    dispatchEvent: () => true,
  };
  try {
    pick["s-planner"]();
    assert.equal(window.location.href, `${page}?id=7&tab=sessions&session=s-planner`);
    pick["s-main-0"]();
    assert.equal(window.location.href, `${page}?id=7&tab=sessions`);
  } finally {
    delete globalThis.window;
  }
});
