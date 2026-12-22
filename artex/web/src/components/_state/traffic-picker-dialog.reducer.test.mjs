import { createTrafficPickerState, trafficPickerReducer } from "./traffic-picker-dialog.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = createTrafficPickerState()) => actions.reduce(trafficPickerReducer, state);

test("a filter edit returns to the first page; selections survive paging", () => {
  const first = createTrafficPickerState().pagination.page;
  const s = reduce([
    { type: "selectionChanged", ids: ["a", "b"], checked: true },
    { type: "pagination/pageChanged", page: first + 2 },
    { type: "selectionChanged", ids: ["c"], checked: true },
    { type: "selectionChanged", ids: ["a"], checked: false },
  ]);
  assert.deepEqual([...s.selected].sort(), ["b", "c"]);
  assert.equal(reduce([{ type: "filtersChanged", patch: { host: "x" } }], s).pagination.page, first);
});

test("starting a load clears the previous error", () => {
  const failed = reduce([{ type: "loadFailed", error: "offline" }]);
  assert.equal(reduce([{ type: "list/loadStarted" }], failed).error, "");
});
