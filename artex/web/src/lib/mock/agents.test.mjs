import assert from "node:assert/strict";
import test from "node:test";

process.env.NEXT_PUBLIC_MOCK = "1";
const { api } = await import("../api.ts");

test("the demo shows a crew, two rounds, a pause and an end", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 0 });
  const seen = async (task, seconds) => {
    t.mock.timers.setTime(seconds * 1000);
    return api.workingAgents(task);
  };
  const crew = await seen("t-acme-web", 0);
  assert.equal(crew.status, "running");
  const worker = crew.agents.find((a) => a.role === "worker");
  assert.ok(worker.node_id && worker.title && worker.model && worker.since);
  const counts = new Set();
  for (let s = 0; s < 60; s += 5) counts.add((await seen("t-acme-api", s)).agents.length);
  assert.deepEqual([...counts].sort(), [0, 1]);
  assert.deepEqual(await seen("t-shop-pay", 0), { agents: [], status: "paused" });
  assert.deepEqual(await seen("t-vpn-edge", 0), { agents: [], status: "done" });
  await assert.rejects(seen("missing", 0));
});

test("the demo names the model that answered a session", async () => {
  assert.match(await api.answeredModel("worker-i5", "t-acme-web"), /deepseek/);
  assert.match(await api.answeredModel("planner", "t-acme-web"), /claude/);
  assert.equal(await api.answeredModel("system", "t-acme-web"), "");
});
