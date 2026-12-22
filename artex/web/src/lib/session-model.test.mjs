import { sessionLane } from "./session-model.ts";
import assert from "node:assert/strict";
import { test } from "node:test";

test("sessionLane follows the engine's session ids", () => {
  assert.equal(sessionLane({ role: "planner" }), "planner");
  assert.equal(sessionLane({ role: "mainagent", seg: 0 }), "main");
  assert.equal(sessionLane({ role: "mainagent", seg: 2 }), "main-s2");
  assert.equal(sessionLane({ role: "worker", intent_id: "12" }), "worker-i12");
  assert.equal(sessionLane({ role: "worker" }), undefined);
  assert.equal(sessionLane({ role: "system" }), undefined);
});
