import { initialSyncWorkbenchState, syncWorkbenchReducer } from "./sync-workbench.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = initialSyncWorkbenchState) => actions.reduce(syncWorkbenchReducer, state);

test("select-all toggles between this page's rows and nothing; a new search or page drops the selection", () => {
  const all = reduce([
    { type: "selection/toggled", id: "a" },
    { type: "allRowsToggled", ids: ["a", "b"] },
  ]);
  assert.deepEqual([...all.selection], ["a", "b"]);
  assert.equal(syncWorkbenchReducer(all, { type: "allRowsToggled", ids: ["a", "b"] }).selection.size, 0);
  assert.equal(syncWorkbenchReducer(all, { type: "searchChanged", search: "x" }).selection.size, 0);
  assert.equal(syncWorkbenchReducer(all, { type: "pageStepped", delta: 1 }).selection.size, 0);
});

test("select-all uses membership: homonymous rows clear, refreshed list selects", () => {
  // Two rows share one ID: one toggle checks both, the next must clear
  // even though the selection (1) is smaller than the row count (2).
  const homonymous = reduce([{ type: "allRowsToggled", ids: ["same", "same"] }]);
  assert.deepEqual([...homonymous.selection], ["same"]);
  assert.equal(syncWorkbenchReducer(homonymous, { type: "allRowsToggled", ids: ["same", "same"] }).selection.size, 0);

  // A refreshed list with the same length as the stale selection but
  // different members: select-all must select the new rows, not clear.
  const stale = reduce([{ type: "allRowsToggled", ids: ["old-a", "old-b"] }]);
  const refreshed = syncWorkbenchReducer(stale, { type: "allRowsToggled", ids: ["new-a", "new-b"] });
  assert.deepEqual([...refreshed.selection].sort(), ["new-a", "new-b"]);
});
