import { initialLinkTrafficState, linkTrafficReducer } from "./link-traffic-dialog.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = initialLinkTrafficState) => actions.reduce(linkTrafficReducer, state);

test("a query edit returns to page 1; the same query on page 1 keeps the state", () => {
  const s = reduce([
    { type: "pagination/pageChanged", page: 3 },
    { type: "queryChanged", query: "sqli" },
  ]);
  assert.equal(s.pagination.page, 1);
  assert.equal(reduce([{ type: "queryChanged", query: "sqli" }], s), s);
});

test("starting a load clears the previous error", () => {
  const failed = reduce([{ type: "loadFailed", error: "offline" }]);
  assert.equal(reduce([{ type: "list/loadStarted" }], failed).error, "");
});
