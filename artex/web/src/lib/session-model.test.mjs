import { recordedModel, sessionLane } from "./session-model.ts";
import assert from "node:assert/strict";
import { test } from "node:test";

const record = (id, session_id, model, error) => ({ id, session_id, model, error });

test("sessionLane follows the engine's session ids", () => {
  assert.equal(sessionLane({ role: "planner" }), "planner");
  assert.equal(sessionLane({ role: "mainagent", seg: 0 }), "main");
  assert.equal(sessionLane({ role: "mainagent", seg: 2 }), "main-s2");
  assert.equal(sessionLane({ role: "worker", intent_id: "12" }), "worker-i12");
  assert.equal(sessionLane({ role: "worker" }), undefined);
  assert.equal(sessionLane({ role: "system" }), undefined);
});

test("recordedModel is the newest successful answer of exactly that session", () => {
  const records = [
    record(9, "exp4-worker-i12", "claude-opus-5-6"),
    record(8, "exp4-worker-i1", "deepseek-v4.1-flash", "429"),
    record(5, "exp4-worker-i1", "deepseek-v4.1-flash"),
    record(7, "exp4-worker-i1", "deepseek/deepseek-v4.1-flash"),
    record(3, "conv-1", "claude-opus-5-6"),
  ];
  assert.equal(recordedModel(records, "worker-i1"), "deepseek/deepseek-v4.1-flash");
  assert.equal(recordedModel(records, "conv-1"), "claude-opus-5-6");
  assert.equal(recordedModel(records, "planner"), undefined);
  assert.equal(recordedModel([], "planner"), undefined);
});
