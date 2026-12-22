import { credentialsTabReducer, initialCredentialsTabState } from "./credentials-tab.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("an unchanged poll keeps the same state; a changed one or a recovery does not", () => {
  const items = [{ id: 1, domain: "a.example", username: "u" }];
  const s = credentialsTabReducer(initialCredentialsTabState, { type: "listLoaded", items });
  assert.equal(credentialsTabReducer(s, { type: "listLoaded", items: structuredClone(items) }), s);
  assert.equal(credentialsTabReducer(s, { type: "listLoaded", items: [] }).items.length, 0);
  const failed = credentialsTabReducer(s, { type: "failed", error: "offline" });
  assert.equal(credentialsTabReducer(failed, { type: "listLoaded", items }).error, "");
});

test("a poll that changes one field of one row updates that row", () => {
  const items = [
    { id: 1, domain: "a.example", username: "u", note: "" },
    { id: 2, domain: "b.example", username: "v", note: "" },
  ];
  const s = credentialsTabReducer(initialCredentialsTabState, { type: "listLoaded", items });
  const next = structuredClone(items);
  next[1].note = "admin";
  const updated = credentialsTabReducer(s, { type: "listLoaded", items: next });
  assert.notEqual(updated, s);
  assert.equal(updated.items[1].note, "admin");
  assert.deepEqual(updated.items[0], items[0]);
});
