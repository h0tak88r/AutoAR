import { createElement } from "react";

import { renderToStaticMarkup } from "react-dom/server";

import assert from "node:assert/strict";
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
