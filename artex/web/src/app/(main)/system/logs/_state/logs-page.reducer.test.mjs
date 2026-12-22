import { HISTORY_LINES_MAX, initialLogsPageState, LIVE_LINES_MAX, logsPageReducer } from "./logs-page.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = initialLogsPageState) => actions.reduce(logsPageReducer, state);
const line = (seq, extra = {}) => ({ seq, ts: "", level: "info", tag: "t", text: `line ${seq}`, ...extra });
const rows = (first, count) => Array.from({ length: count }, (_, i) => line(first + i, { db_id: first + i }));
const live = (...lines) => ({ type: "linesReceived", lines });

test("live lines are deduplicated by seq across replays and within a batch", () => {
  const first = live(line(1));
  const start = reduce([first]);
  assert.equal(logsPageReducer(start, first), start);
  const s = logsPageReducer(start, live(line(1), line(2), line(2), line(3)));
  assert.deepEqual(
    s.lines.map((l) => l.seq),
    [1, 2, 3],
  );
  assert.equal(logsPageReducer(s, live(line(2), line(3))), s);
  assert.equal(s.hasMore, false);
});

test("live tail keeps only the newest lines", () => {
  const first = reduce([live(...rows(1, LIVE_LINES_MAX))]);
  assert.equal(first.hasMore, false);
  const s = logsPageReducer(first, live(...rows(LIVE_LINES_MAX + 1, 5)));
  assert.equal(s.lines.length, LIVE_LINES_MAX);
  assert.equal(s.lines[0].seq, 6);
  assert.equal(s.beforeId, 6);
  assert.equal(s.hasMore, true);
});

test("older history is prepended with seq numbers below the minimum and deduped by db_id", () => {
  const s = reduce([
    live(line(5, { db_id: 10 })),
    {
      type: "olderLoaded",
      items: [line(1, { db_id: 8 }), line(2, { db_id: 9 }), line(3, { db_id: 10 })],
      hasMore: true,
    },
  ]);
  assert.deepEqual(
    s.lines.map((l) => [l.seq, l.db_id]),
    [
      [-3, 8],
      [-2, 9],
      [-1, 10],
    ],
  );
  assert.equal(s.hasMore, true);
});

test("an exhausted page stays exhausted on live updates, even if the first ID exceeds one", () => {
  const s = reduce([
    live(...rows(50, 2)),
    { type: "olderLoaded", items: rows(20, 30), hasMore: false },
    live(...rows(52, 4)),
  ]);
  assert.equal(s.beforeId, 20);
  assert.equal(s.hasMore, false);
});

test("loading history at the live cap keeps it across both single and batched arrivals until reset", () => {
  const expanded = reduce([
    live(...rows(201, LIVE_LINES_MAX - 200)),
    { type: "olderLoaded", items: rows(1, 200), hasMore: false },
    { type: "lineReceived", line: line(LIVE_LINES_MAX + 1, { db_id: LIVE_LINES_MAX + 1 }) },
    live(...rows(LIVE_LINES_MAX + 2, 2)),
  ]);
  assert.equal(expanded.lines.length, LIVE_LINES_MAX + 3);
  assert.equal(expanded.beforeId, 1);
  assert.equal(expanded.hasMore, false);
  for (const reset of [{ type: "cleared" }, { type: "linesReplaced", lines: [] }]) {
    const tail = reduce([reset, live(...rows(1, LIVE_LINES_MAX + 1))], expanded);
    assert.equal(tail.lines.length, LIVE_LINES_MAX);
    assert.equal(tail.beforeId, 2);
  }
});

test("history pagination stops when the window is full and the next live line displaces just one row", () => {
  const s = reduce([
    live(...rows(3001, LIVE_LINES_MAX)),
    { type: "olderLoaded", items: rows(1001, HISTORY_LINES_MAX - LIVE_LINES_MAX), hasMore: true },
  ]);
  assert.equal(s.lines.length, HISTORY_LINES_MAX);
  assert.equal(s.beforeId, 1001);
  assert.equal(s.hasMore, false);
  assert.equal(logsPageReducer(s, { type: "olderLoaded", items: rows(801, 200), hasMore: true }), s);
  const next = logsPageReducer(s, live(...rows(6001, 1)));
  assert.equal(next.lines.length, HISTORY_LINES_MAX);
  assert.equal(next.beforeId, 1002);
  assert.equal(next.hasMore, false);
});

test("clear resets history and its pending state, preserving filters and pause", () => {
  const s = reduce([
    live(...rows(25, 2)),
    { type: "queryChanged", q: "test" },
    { type: "pauseToggled" },
    { type: "request/started", key: "history" },
    { type: "cleared" },
    live(line(27)),
  ]);
  assert.deepEqual(s.lines, []);
  assert.equal(s.beforeId, 0);
  assert.equal(s.hasMore, false);
  assert.equal(s.requests.history.pending, false);
  assert.equal(s.filters.q, "test");
  assert.equal(s.paused, true);
});

test("live replay does not duplicate already loaded persisted history", () => {
  const withHistory = reduce([
    live(line(20, { db_id: 20 })),
    { type: "olderLoaded", items: rows(18, 2), hasMore: true },
  ]);
  assert.equal(logsPageReducer(withHistory, { type: "lineReceived", line: line(18, { db_id: 18 }) }), withHistory);

  const replayed = logsPageReducer(
    withHistory,
    live(line(18, { db_id: 18 }), line(19, { db_id: 19 }), line(21, { db_id: 21 }), line(22, { db_id: 21 })),
  );
  assert.deepEqual(
    replayed.lines.map((entry) => entry.db_id),
    [18, 19, 20, 21],
  );
});
