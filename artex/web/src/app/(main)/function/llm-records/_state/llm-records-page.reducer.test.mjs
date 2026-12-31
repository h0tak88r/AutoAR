import { createRecordHistoryCache } from "@/hooks/record-history-cache.ts";

import { canDeleteTaskRecords, initialLLMRecordsPageState, llmRecordsPageReducer } from "./llm-records-page.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = initialLLMRecordsPageState) => actions.reduce(llmRecordsPageReducer, state);

test("debounced session trims and resets to the first page", () => {
  const s = reduce([
    { type: "pagination/pageChanged", page: 3 },
    { type: "sessionChanged", session: "  abc " },
    { type: "sessionDebounced" },
  ]);
  assert.equal(s.filters.debouncedSession, "abc");
  assert.equal(s.pagination.page, 0);
});

test("deleting a task's records resets the view", () => {
  const s = reduce([
    { type: "taskFilterChanged", task: "7" },
    { type: "pagination/pageChanged", page: 2 },
    { type: "deleteDialogOpenChanged", open: true },
    { type: "taskRecordsDeleted" },
  ]);
  assert.equal(s.filters.task, "");
  assert.equal(s.pagination.page, 0);
  assert.equal(s.deleteDialogOpen, false);
});

test("changing the model filter goes back to the first page; the same model is a no-op", () => {
  const paged = reduce([{ type: "pagination/pageChanged", page: 2 }]);
  const filtered = reduce([{ type: "modelFilterChanged", model: "gpt" }], paged);
  assert.equal(filtered.filters.model, "gpt");
  assert.equal(filtered.pagination.page, 0);
  assert.equal(reduce([{ type: "modelFilterChanged", model: "gpt" }], filtered), filtered);
});

test("the raw view toggles back and forth", () => {
  const raw = reduce([{ type: "rawViewToggled" }]);
  assert.equal(raw.detail.rawView, !initialLLMRecordsPageState.detail.rawView);
  assert.equal(reduce([{ type: "rawViewToggled" }], raw).detail.rawView, initialLLMRecordsPageState.detail.rawView);
});

test("deletion requires current, non-empty results belonging to the selected task", () => {
  const row = { id: 1, task_id: "A" };
  const ready = { task: "A", session: "", debouncedSession: "", deleting: false, listReady: true, records: [row] };
  assert.equal(canDeleteTaskRecords(ready), true);
  for (const change of [
    { records: [] },
    { records: [row, { id: 2, task_id: "B" }] },
    { task: "" },
    { session: "pending" },
    { deleting: true },
    { listReady: false },
  ]) {
    assert.equal(canDeleteTaskRecords({ ...ready, ...change }), false, JSON.stringify(change));
  }
});

test("recordHistoryCache evicts deleted task rows without touching other tasks or routes", () => {
  const cache = createRecordHistoryCache(3);
  cache.remember("/function/llm-records:record:1", { id: 1, task_id: "task-a" });
  cache.remember("/function/llm-records:record:2", { id: 2, task_id: "task-b" });
  cache.remember("/function/commands:command:1", { id: 1, task_id: "task-a" });

  cache.evict("/function/llm-records:record:", (item) => item.task_id === "task-a");

  assert.equal(cache.get("/function/llm-records:record:1"), undefined);
  assert.deepEqual(cache.get("/function/llm-records:record:2"), { id: 2, task_id: "task-b" });
  assert.deepEqual(cache.get("/function/commands:command:1"), { id: 1, task_id: "task-a" });

  cache.remember("/function/llm-records:record:3", { id: 3, task_id: "task-c" });
  cache.remember("/function/llm-records:record:4", { id: 4, task_id: "task-d" });
  assert.equal(cache.get("/function/llm-records:record:2"), undefined);
  assert.deepEqual(cache.get("/function/llm-records:record:4"), { id: 4, task_id: "task-d" });
});
