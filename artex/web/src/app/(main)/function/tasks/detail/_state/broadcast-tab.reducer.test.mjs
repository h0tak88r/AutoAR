import { broadcastTabReducer, initialBroadcastTabState } from "./broadcast-tab.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = initialBroadcastTabState) => actions.reduce(broadcastTabReducer, state);

test("previous/next page stay within 1..pageCount", () => {
  assert.equal(reduce([{ type: "previousPage" }]).pagination.page, 1);
  const s = reduce([
    { type: "nextPage", pageCount: 2 },
    { type: "nextPage", pageCount: 2 },
  ]);
  assert.equal(s.pagination.page, 2);
  assert.equal(reduce([{ type: "previousPage" }], s).pagination.page, 1);
});

test("page is clamped only when past the last page", () => {
  const s = reduce([{ type: "pagination/pageChanged", page: 5 }]);
  assert.equal(reduce([{ type: "pageClamped", pageCount: 6 }], s), s);
  assert.equal(reduce([{ type: "pageClamped", pageCount: 3 }], s).pagination.page, 3);
});

test("back to live resets order, page and the unread count", () => {
  const s = reduce([
    { type: "orderToggled" },
    { type: "pagination/pageChanged", page: 2 },
    { type: "feedLoaded", total: 30, content: null, freshIDs: null, pending: 4 },
    { type: "backToLive" },
  ]);
  assert.equal(s.filters.order, "desc");
  assert.equal(s.pagination.page, 1);
  assert.equal(s.feed.pending, 0);
});

test("an unchanged poll keeps the same state; a changed one does not", () => {
  const content = { items: [{ id: "n1", title: "a" }], edges: [], refs: {}, assets: {} };
  const loaded = { type: "feedLoaded", total: 1, content, freshIDs: new Set(["n1"]), pending: 0 };
  const s = reduce([loaded]);
  // The poll parses a fresh response every time: equal content, new objects.
  const again = { ...loaded, content: structuredClone(content), freshIDs: new Set(["n1"]) };
  assert.equal(reduce([again], s), s);
  const changed = { ...again, content: { ...again.content, items: [{ id: "n1", title: "b" }] } };
  assert.equal(reduce([changed], s).feed.items[0].title, "b");
  assert.equal(reduce([{ ...again, pending: 2 }], s).feed.items, s.feed.items);
});

test("a search, a type filter or a page-size change returns to page 1", () => {
  const onPage3 = reduce([{ type: "pagination/pageChanged", page: 3 }]);
  const after = (actions) => reduce(actions, onPage3).pagination.page;
  assert.equal(after([{ type: "queryInputChanged", queryInput: "x" }, { type: "queryDebounced" }]), 1);
  assert.equal(after([{ type: "kindToggled", kind: "finding" }]), 1);
  assert.equal(after([{ type: "pagination/sizeChanged", size: 50 }]), 1);
});
