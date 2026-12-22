import { initTaskLLMControlState, taskLLMControlReducer } from "./task-llm-control.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const state = initTaskLLMControlState({ profileIDs: ["a", "b"], rotate: false, activeProfileID: "b" });
const active = (profileIDs) =>
  taskLLMControlReducer(state, { type: "profileIDsChanged", profileIDs }).draft.activeProfileID;

test("editing the chain keeps the active profile while it is still in the chain", () => {
  assert.equal(active(["c", "b"]), "b");
});

test("removing the active profile falls back to the first one, or none", () => {
  assert.equal(active(["c", "a"]), "c");
  assert.equal(active([]), "");
});
