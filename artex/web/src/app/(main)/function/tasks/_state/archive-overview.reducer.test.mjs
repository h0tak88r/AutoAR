import {
  archiveDeleteControls,
  archiveOverviewReducer,
  initialArchiveOverviewState,
} from "./archive-overview.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const ready = { id: 42, state: "ready" };
const queued = { ...ready, state: "restore_queued" };
const reduce = (actions, state = initialArchiveOverviewState) => actions.reduce(archiveOverviewReducer, state);
const loaded = reduce([
  { type: "requestStarted", request: 1 },
  { type: "requestLoaded", request: 1, archive: ready },
]);

test("a delayed pre-restore detail read cannot undo a confirmed queue response", () => {
  const pending = reduce(
    [
      { type: "requestStarted", request: 2 },
      { type: "operationStarted", request: 3, operation: "restore" },
    ],
    loaded,
  );
  assert.equal(pending.pending, "restore");
  const stale = { type: "requestLoaded", request: 2, archive: ready };
  assert.equal(reduce([stale], pending), pending);
  const confirmed = reduce([{ type: "operationFinished", archive: queued }], pending);
  assert.equal(confirmed.pending, null);
  assert.equal(confirmed.archive.state, "restore_queued");
  assert.equal(reduce([stale], confirmed), confirmed);
  const completed = reduce(
    [
      { type: "requestStarted", request: 4 },
      { type: "requestLoaded", request: 4, archive: { ...ready, state: "restore_failed" } },
    ],
    confirmed,
  );
  assert.equal(completed.archive.state, "restore_failed");
});

test("a failed queue request releases the operation lock and preserves the retryable record", () => {
  const failed = reduce(
    [{ type: "operationStarted", request: 2, operation: "restore" }, { type: "operationFinished" }],
    loaded,
  );
  assert.equal(failed.pending, null);
  assert.equal(failed.archive, ready);
});

test("a missing archive clears the snapshot; a transient error preserves it for display only", () => {
  const transient = reduce(
    [
      { type: "requestStarted", request: 2 },
      { type: "requestFailed", request: 2, error: "service unavailable", missing: false },
    ],
    loaded,
  );
  assert.equal(transient.archive, ready);
  assert.equal(transient.error, "service unavailable");
  const missing = reduce(
    [
      { type: "requestStarted", request: 3 },
      { type: "requestFailed", request: 3, error: "archive not found", missing: true },
    ],
    transient,
  );
  assert.equal(missing.archive, null);
  assert.equal(missing.error, null);
  assert.equal(missing.missing, true);
});

test("delete confirmation remains eligible but disabled after a transient read failure", () => {
  assert.deepEqual(archiveDeleteControls(loaded), { visible: true, disabled: false });
  const stale = reduce(
    [
      { type: "requestStarted", request: 2 },
      { type: "requestFailed", request: 2, error: "service unavailable", missing: false },
    ],
    loaded,
  );
  assert.deepEqual(archiveDeleteControls(stale), { visible: true, disabled: true });
  const recovered = reduce(
    [
      { type: "requestStarted", request: 3 },
      { type: "requestLoaded", request: 3, archive: ready },
    ],
    stale,
  );
  assert.deepEqual(archiveDeleteControls(recovered), { visible: true, disabled: false });
  const pending = reduce([{ type: "operationStarted", request: 4, operation: "delete" }], recovered);
  assert.deepEqual(archiveDeleteControls(pending), { visible: true, disabled: true });
  const retryable = reduce([{ type: "operationFinished" }], pending);
  assert.deepEqual(archiveDeleteControls(retryable), { visible: true, disabled: false });
  const missing = reduce(
    [
      { type: "requestStarted", request: 5 },
      { type: "requestFailed", request: 5, error: "archive not found", missing: true },
    ],
    retryable,
  );
  assert.deepEqual(archiveDeleteControls(missing), { visible: false, disabled: true });
});
