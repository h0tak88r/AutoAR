import { createTrafficPageState, normalizeTrafficTaskId, trafficPageReducer } from "./traffic-page.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = createTrafficPageState()) => actions.reduce(trafficPageReducer, state);
const input = (field, value) => ({ type: "filterInputChanged", field, value });

test("debounce applies every input trimmed and resets to the first page", () => {
  const s = reduce([
    { type: "pagination/pageChanged", page: 3 },
    input("host", " example.test "),
    input("taskId", " 0042 "),
    input("respMax", "1024 "),
    input("since", "2026-06-01T08:00:00"),
    input("until", "2026-06-01T09:00:00"),
    { type: "filtersDebounced" },
  ]);
  assert.deepEqual(s.filters.applied, {
    host: "example.test",
    query: "",
    taskId: "42",
    body: "",
    path: "",
    respMin: "",
    respMax: "1024",
    since: "2026-06-01T08:00:00",
    until: "2026-06-01T09:00:00",
  });
  assert.equal(s.filters.input.host, " example.test ");
  assert.equal(s.pagination.page, 0);
});

test("debounce with unchanged trimmed values returns the same state", () => {
  const applied = reduce([
    input("query", "login"),
    { type: "filtersDebounced" },
    { type: "pagination/pageChanged", page: 2 },
  ]);
  const typed = reduce([input("query", " login  ")], applied);
  assert.equal(trafficPageReducer(typed, { type: "filtersDebounced" }), typed);
  assert.equal(typed.pagination.page, 2);
});

test("clearing advanced filters keeps host/query and resets the page only if something applied", () => {
  const filtered = reduce([
    input("host", "a.test"),
    input("taskId", "42"),
    input("body", "token"),
    input("since", "2026-06-01T08:00:00"),
    input("until", "2026-06-01T09:00:00"),
    { type: "filtersDebounced" },
    { type: "statusFilterChanged", status: "4xx" },
    { type: "pagination/pageChanged", page: 2 },
  ]);
  const cleared = trafficPageReducer(filtered, { type: "advancedFiltersCleared" });
  assert.equal(cleared.filters.applied.host, "a.test");
  assert.equal(cleared.filters.input.taskId, "");
  assert.equal(cleared.filters.applied.taskId, "");
  assert.equal(cleared.filters.input.body, "");
  assert.equal(cleared.filters.applied.body, "");
  for (const slice of [cleared.filters.input, cleared.filters.applied]) {
    assert.equal(slice.since, "");
    assert.equal(slice.until, "");
  }
  assert.equal(cleared.filters.status, "all");
  assert.equal(cleared.pagination.page, 0);

  // Only a pending (not yet applied) advanced input: cleared, page kept.
  const pending = reduce([input("path", "/api"), { type: "pagination/pageChanged", page: 3 }]);
  const s = trafficPageReducer(pending, { type: "advancedFiltersCleared" });
  assert.equal(s.filters.input.path, "");
  assert.equal(s.pagination.page, 3);
});

test("task ID filters preserve exact int64 values and refuse malformed or out-of-range input", () => {
  for (const [raw, normalized] of [
    ["", ""],
    [" 00042 ", "42"],
    ["0", "0"],
    ["9223372036854775807", "9223372036854775807"],
    ["9223372036854775808", null],
    ["99999999999999999999", null],
    ["-1", null],
    ["1.5", null],
    ["1e3", null],
    ["x42", null],
    ["12 34", null],
  ]) {
    assert.equal(normalizeTrafficTaskId(raw), normalized);
  }
  const applied = reduce([input("taskId", "42"), { type: "filtersDebounced" }]);
  const invalid = reduce([input("taskId", "43x"), { type: "filtersDebounced" }], applied);
  assert.equal(invalid.filters.input.taskId, "43x");
  assert.equal(invalid.filters.applied.taskId, "42");
  const cleared = reduce([input("taskId", ""), { type: "filtersDebounced" }], invalid);
  assert.equal(cleared.filters.applied.taskId, "");
});

test("changing a task filter resets page, rows and checked flows and ignores a stale response", () => {
  const snapshot = { enabled: true, exchanges: [{ id: "old", task_id: "21" }] };
  const previous = reduce([
    input("taskId", "21"),
    { type: "filtersDebounced" },
    { type: "trafficLoaded", traffic: snapshot, taskId: "21" },
    { type: "pagination/pageChanged", page: 2 },
    { type: "flowsSelectionChanged", ids: ["old"], checked: true },
  ]);
  const typed = reduce([input("taskId", "42")], previous);
  assert.equal(typed.list.traffic, snapshot);
  const filtered = reduce([{ type: "filtersDebounced" }], typed);
  assert.equal(filtered.pagination.page, 0);
  assert.equal(filtered.list.traffic, null);
  assert.equal(filtered.selection.size, 0);
  assert.equal(reduce([{ type: "trafficLoaded", traffic: snapshot, taskId: "21" }], filtered), filtered);
  const next = { enabled: true, exchanges: [{ id: "new", task_id: "42" }] };
  assert.equal(reduce([{ type: "trafficLoaded", traffic: next, taskId: "42" }], filtered).list.traffic, next);
});

test("task history loading distinguishes a pending request, failed request and an empty result", () => {
  const initial = createTrafficPageState();
  assert.equal(initial.list.traffic, null);
  assert.equal(initial.list.loadFailed, false);
  const filtered = reduce([input("taskId", "42"), { type: "filtersDebounced" }], initial);
  const stale = reduce([{ type: "trafficLoadFailed", taskId: "21" }], filtered);
  assert.equal(stale, filtered);
  const failed = reduce([{ type: "trafficLoadFailed", taskId: "42" }], filtered);
  assert.equal(failed.list.traffic, null);
  assert.equal(failed.list.loadFailed, true);
  const retrying = reduce([{ type: "trafficLoadStarted", taskId: "42" }], failed);
  assert.equal(retrying.list.loadFailed, false);
  const empty = { enabled: false, count: 0, total: 0, exchanges: [] };
  const loaded = reduce([{ type: "trafficLoaded", traffic: empty, taskId: "42" }], retrying);
  assert.equal(loaded.list.traffic, empty);
  assert.equal(loaded.list.loadFailed, false);
  assert.equal(reduce([{ type: "trafficLoadFailed", taskId: "42" }], loaded), loaded);
  const next = reduce([input("taskId", "43"), { type: "filtersDebounced" }], failed);
  assert.equal(next.list.traffic, null);
  assert.equal(next.list.loadFailed, false);
});

test("previous/next page clamp like the old functional updaters", () => {
  assert.equal(reduce([{ type: "previousPageRequested" }]).pagination.page, 0);
  const s = reduce([
    { type: "nextPageRequested", pageCount: 2 },
    { type: "nextPageRequested", pageCount: 2 },
  ]);
  assert.equal(s.pagination.page, 1);
  // Previous does not clamp to the page count (the list may have shrunk under the user).
  const far = reduce([{ type: "pagination/pageChanged", page: 5 }, { type: "previousPageRequested" }]);
  assert.equal(far.pagination.page, 4);
  // Already on the first page: nothing changes.
  const first = createTrafficPageState();
  assert.equal(trafficPageReducer(first, { type: "previousPageRequested" }), first);
});

test("detail lifecycle: loading resets the tab, stream exchanges open on Stream", () => {
  const s = reduce([
    { type: "inspectorChanged", patch: { tab: "replay" } },
    { type: "detailLoadStarted" },
    { type: "detailLoaded", detail: { req: "r", resp: "", stream_kind: "websocket" } },
    { type: "detailLoadFinished" },
  ]);
  assert.equal(s.inspector.tab, "stream");
  assert.equal(s.inspector.loading, false);
  const plain = reduce([{ type: "detailLoadStarted" }, { type: "detailLoaded", detail: { req: "r", resp: "" } }]);
  assert.equal(plain.inspector.tab, "request");
  const cleared = reduce([{ type: "inspectorChanged", patch: { tab: "response" } }, { type: "detailCleared" }], s);
  assert.equal(cleared.inspector.tab, "request");
  assert.equal(cleared.inspector.detail, null);
});

test("delete success clears selection, refetches from the first page; filter mode keeps picked hosts", () => {
  const base = reduce([
    { type: "inspectorChanged", patch: { selected: { id: "x" } } },
    { type: "hostPickerChanged", patch: { selected: ["a"] } },
    { type: "hostPickerChanged", patch: { open: true } },
    { type: "pagination/pageChanged", page: 3 },
    { type: "deleteRequested", mode: "filter" },
    { type: "request/started", key: "delete" },
  ]);
  const byFilter = trafficPageReducer(base, { type: "deleteSucceeded", mode: "filter" });
  assert.equal(byFilter.deleteMode, null);
  assert.equal(byFilter.requests.delete.pending, true);
  assert.equal(byFilter.inspector.selected, null);
  assert.equal(byFilter.pagination.page, 0);
  assert.equal(byFilter.list.reloadTick, base.list.reloadTick + 1);
  assert.deepEqual(byFilter.hostPicker.selected, ["a"]);
  assert.equal(byFilter.hostPicker.open, true);

  const byHosts = trafficPageReducer(base, { type: "deleteSucceeded", mode: "selected" });
  assert.deepEqual(byHosts.hostPicker.selected, []);
  assert.equal(byHosts.hostPicker.open, false);
  assert.equal(reduce([{ type: "request/finished", key: "delete" }], byHosts).requests.delete.pending, false);
});
