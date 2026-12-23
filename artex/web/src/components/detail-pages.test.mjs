import { createElement } from "react";

import { renderToStaticMarkup } from "react-dom/server";

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import test from "node:test";

// AutoAR moves its frame from one hunt or finding straight to another. The page must
// start anew then: its buttons act on the id in the address, whatever it still shows.
const { SearchParamsContext } = createRequire(import.meta.url)(
  "next/dist/shared/lib/hooks-client-context.shared-runtime",
);
const { FIT_VIEW, nodeSummary } = await import("@/components/exploration-graph");
const { getViewportForBounds } = await import("@xyflow/react");
const pages = {
  hunt: (await import("@/app/(main)/function/tasks/detail/page")).default,
  finding: (await import("@/app/(main)/function/findings/detail/page")).default,
};

// innerKey is the React key under which the page's content is mounted for a query.
function innerKey(Page, query) {
  let key;
  function Probe() {
    const child = Page().props.children;
    key = child.type(child.props).key;
    return null;
  }
  const probe = createElement(Probe);
  renderToStaticMarkup(createElement(SearchParamsContext.Provider, { value: new URLSearchParams(query) }, probe));
  return key;
}

for (const [name, Page] of Object.entries(pages)) {
  test(`another ${name} is a new page`, () => {
    assert.notEqual(innerKey(Page, "id=3"), innerKey(Page, "id=4"));
    assert.equal(innerKey(Page, "id=3"), innerKey(Page, "id=3&tab=x"));
  });
}

test("a card of the graph shows words, not the JSON they are kept in", () => {
  const card = (type, state, payload) => nodeSummary({ type, state, payload: JSON.stringify(payload) });
  assert.equal(
    card("hint", "active", { text: "Look at the export first", source: "human" }),
    "Look at the export first",
  );
  assert.equal(card("fact", "origin", { summary: "Task origin: a; Goal: b", description: "a", goal: "b" }), "b");
});

test("a graph opens with every card below the legend and inside its frame", () => {
  const tall = { x: 0, y: 0, width: 2000, height: 1260 };
  const { y, zoom } = getViewportForBounds(tall, 1152, 625, 0.1, FIT_VIEW.maxZoom, FIT_VIEW.padding);
  assert.ok(y >= 100, `the first card starts at ${y}`);
  assert.ok(y + tall.height * zoom < 625, "the last card is cut");
});

// The scope guard opens an added host at once, the agents keep to the constraints
// (artex/server/autoar_added_host_test.go, artex/agent/constraints.go).
test("Add test assets names the one step left for a host outside the scope, and the hosts that stay refused", () => {
  const page = readFileSync(
    new URL("../app/(main)/function/tasks/detail/_tabs/assets-tab.tsx", import.meta.url),
    "utf8",
  );
  assert.match(page, /on Overview, under Operation constraints\. A host the program excludes stays refused\./);
  assert.doesNotMatch(page, /Hunt-level asset intercept/);
});

test("Cancel locate leaves the person in the chat a link to an approval opened", async () => {
  const { initialApprovalRecordsState: state } = await import("@/components/_state/approval-records.reducer");
  const { ApprovalRecords } = await import("@/components/approval-records");
  const { readQuery } = await import("@/lib/navigation");
  const empty = state.list;
  state.list = { ...empty, loaded: true, total: 1, items: [{ id: 7, task_id: "3", tool: "Bash", status: "denied" }] };
  try {
    const html = renderToStaticMarkup(createElement(ApprovalRecords));
    const [, href] = /href="([^"]*approval=7[^"]*)"/.exec(html);
    const query = new URL(href.replaceAll("&amp;", "&"), "http://localhost").searchParams;
    query.delete("approval"); // what the button does, the page then opens its first tab
    assert.equal(readQuery(`?${query}`, "tab", "graph"), "sessions");
  } finally {
    state.list = empty;
  }
});

test("the link to Dreamer's candidates opens their tab on the hunt that is shown", async () => {
  const { DreamerSettings } = await import("@/components/dreamer-settings");
  const { NAVIGATION_EVENT } = await import("@/lib/navigation");
  let link;
  const find = (node) => {
    if (Array.isArray(node)) node.forEach(find);
    else if (node?.props?.href?.includes("tab=broadcast")) link = node.props;
    else if (node?.props) find(node.props.children);
  };
  renderToStaticMarkup(
    createElement(function Probe() {
      find(DreamerSettings({ taskId: "7" }));
      return null;
    }),
  );
  const events = [];
  globalThis.window = {
    location: { href: "http://localhost/function/tasks/detail/?id=7&tab=settings" },
    history: { pushState: (_state, _title, url) => events.push(url.search) },
    dispatchEvent: (event) => events.push(event.type),
  };
  try {
    link.onNavigate?.({ preventDefault: () => events.push("stays on the page") });
  } finally {
    delete globalThis.window;
  }
  assert.deepEqual(events, ["stays on the page", "?id=7&tab=broadcast", NAVIGATION_EVENT]);
});

test("texts have the room they need, on a phone too", () => {
  const page = (file) => readFileSync(new URL(`../app/(main)/${file}`, import.meta.url), "utf8");
  const dashboard = page("dashboard/page.tsx");
  // The table of hunts scrolls in its card, and the longest kind of asset stays on its line.
  assert.match(dashboard, /<div className="overflow-x-auto">\s*<table className="w-full border-collapse text-xs">/);
  assert.match(dashboard, /<span className="w-20 [^"]*">\s*\{ASSET_TYPE_LABELS\[type\]/);
  // "Dec 22, 11:40 PM" is 93 pixels wide.
  assert.match(page("function/findings/_components/findings-table.tsx"), /className="w-28">\{t\("Time"\)\}/);
  // The sheet's own width for its side wins over a plain w-full.
  assert.match(page("system/notify/page.tsx"), /<SheetContent side="right" className="data-\[side=right\]:w-full /);
});
