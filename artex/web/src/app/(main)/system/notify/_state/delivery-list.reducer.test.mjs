import { deliveryListReducer, initialDeliveryListState, PAGE_SIZE } from "./delivery-list.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = initialDeliveryListState) => actions.reduce(deliveryListReducer, state);

test("a filter change returns to page 1, even when the value is picked again", () => {
  const onPage3 = reduce([{ type: "pagination/pageChanged", page: 3 }]);
  const changed = reduce([{ type: "filtersChanged", patch: { state: "failed" } }], onPage3);
  assert.equal(changed.filters.state, "failed");
  assert.equal(changed.pagination.page, 1);
  const repicked = reduce(
    [
      { type: "pagination/pageChanged", page: 2 },
      { type: "filtersChanged", patch: { state: "failed" } },
    ],
    changed,
  );
  assert.equal(repicked.pagination.page, 1);
  assert.equal(repicked.filters, changed.filters);
});

test("picking the current filter on page 1 keeps the same state", () => {
  const s = reduce([{ type: "filtersChanged", patch: { channelID: 7 } }]);
  assert.equal(reduce([{ type: "filtersChanged", patch: { channelID: 7 } }], s), s);
});

test("when the last page disappears, move to the new last page once", () => {
  const onThird = reduce([{ type: "pagination/pageChanged", page: 3 }]);
  const clamped = reduce([{ type: "pageClamped", total: PAGE_SIZE + 1 }], onThird);
  assert.equal(clamped.pagination.page, 2);
  assert.equal(reduce([{ type: "pageClamped", total: PAGE_SIZE + 1 }], clamped), clamped);
  assert.equal(reduce([{ type: "pageClamped", total: 0 }], initialDeliveryListState), initialDeliveryListState);
});
