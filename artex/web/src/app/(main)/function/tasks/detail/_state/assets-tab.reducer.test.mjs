import { assetsTabReducer, initialAssetsTabState } from "./assets-tab.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = initialAssetsTabState) => actions.reduce(assetsTabReducer, state);

test("tab change returns to the first page and clears the search and its error", () => {
  const s = reduce([
    { type: "queryChanged", query: "host=x" },
    { type: "pagination/pageChanged", page: 3 },
    { type: "searchFailed", error: "bad dsl" },
    { type: "tabChanged", tab: "ip" },
  ]);
  assert.equal(s.filters.query, "");
  assert.equal(s.pagination.page, 0);
  assert.equal(s.listMeta.dslError, "");
});

test("load cycle fills rows and counts; a failed search empties the rows", () => {
  const loaded = reduce([
    { type: "list/loadStarted" },
    { type: "assetsLoaded", rows: [{ id: 1 }], total: 7, counts: { ip: 7 } },
    { type: "list/loadFinished" },
  ]);
  assert.deepEqual(loaded.list, { items: [{ id: 1 }], total: 7, loading: false, loaded: true });
  assert.deepEqual(loaded.listMeta.counts, { ip: 7 });
  const failed = reduce([{ type: "searchFailed", error: "boom" }], loaded);
  assert.deepEqual(failed.list.items, []);
  assert.equal(failed.list.total, 0);
  assert.equal(failed.listMeta.dslError, "boom");
  assert.deepEqual(failed.listMeta.counts, { ip: 7 });
});

test("an unchanged poll keeps the same state; a changed one does not", () => {
  const loaded = { type: "assetsLoaded", rows: [{ id: 1, value: "a.example" }], total: 1, counts: { domain: 1 } };
  const s = reduce([loaded]);
  assert.equal(reduce([structuredClone(loaded)], s), s);
  assert.notEqual(reduce([{ ...loaded, counts: { domain: 2 } }], s), s);
});

test("a poll that changes one nested field of one row updates that row", () => {
  const rows = [
    { id: 1, value: "a.example", open_ports: [{ port: 80, service: "http" }] },
    { id: 2, value: "b.example", open_ports: [] },
  ];
  const s = reduce([{ type: "assetsLoaded", rows, total: 2, counts: { domain: 2 } }]);
  const next = structuredClone(rows);
  next[0].open_ports[0].service = "https";
  const updated = reduce([{ type: "assetsLoaded", rows: next, total: 2, counts: { domain: 2 } }], s);
  assert.notEqual(updated, s);
  assert.equal(updated.list.items[0].open_ports[0].service, "https");
  assert.deepEqual(updated.list.items[1], rows[1]);
});

test("a successful load after a failed search clears the error and shows the rows", () => {
  const rows = [{ id: 1, value: "a.example" }];
  const s = reduce([
    { type: "searchFailed", error: "bad dsl" },
    { type: "assetsLoaded", rows, total: 1, counts: { domain: 1 } },
  ]);
  assert.equal(s.listMeta.dslError, "");
  assert.deepEqual(s.list.items, rows);
  assert.equal(s.list.total, 1);
});

test("a successful load with the same counts after a failed search still clears the error", () => {
  const counts = { domain: 3 };
  const rows = [{ id: 1, value: "a.example" }];
  const s = reduce([
    { type: "assetsLoaded", rows, total: 1, counts },
    { type: "searchFailed", error: "bad dsl" },
    { type: "assetsLoaded", rows: [], total: 0, counts },
  ]);
  assert.equal(s.listMeta.dslError, "");
  assert.deepEqual(s.list.items, []);
  assert.equal(s.list.total, 0);
});
