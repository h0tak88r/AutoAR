import assert from "node:assert/strict";
import test from "node:test";

process.env.NEXT_PUBLIC_MOCK = "1";
const events = [];
globalThis.window = {
  dispatchEvent: (event) => events.push(event.type),
  localStorage: { getItem: () => null },
  navigator: { languages: ["en"], language: "en" },
};
globalThis.Event = class {
  constructor(type) {
    this.type = type;
  }
};

const { http, TARGET_GATE_POSTURE_REFRESH_EVENT } = await import("../api.ts");
const { getMockTargetGatePosture } = await import("./handler.ts");

test("mock task mutations refresh truthful posture", async () => {
  const initial = await http("/target-gate/posture");
  assert.equal(initial.ungated_unfinished_tasks, 1);
  assert.equal(initial.explicit_opt_out_tasks, 1);

  const created = await http("/tasks", {
    method: "POST",
    body: JSON.stringify({ name: "gate demo", description: "gate demo", goal: "fixture", target_gate: false }),
  });
  let posture = await http("/target-gate/posture");
  assert.equal(posture.ungated_unfinished_tasks, 2);
  assert.equal(posture.explicit_opt_out_tasks, 2);

  await http(`/tasks/${created.id}`, { method: "PATCH", body: JSON.stringify({ target_gate: true }) });
  posture = await http("/target-gate/posture");
  assert.equal(posture.ungated_unfinished_tasks, 1);
  assert.equal(posture.explicit_opt_out_tasks, 1);

  await http(`/tasks/${created.id}/control`, { method: "POST", body: JSON.stringify({ action: "pause" }) });
  await http(`/tasks/${created.id}`, { method: "DELETE", body: JSON.stringify({}) });
  posture = await http("/target-gate/posture");
  assert.equal(posture.ungated_unfinished_tasks, 1);
  assert.equal(posture.explicit_opt_out_tasks, 1);

  const automatic = await http("/tasks", {
    method: "POST",
    body: JSON.stringify({ name: "auto gate demo", description: "auto gate demo", goal: "fixture" }),
  });
  posture = await http("/target-gate/posture");
  assert.equal(posture.ungated_unfinished_tasks, 2);
  assert.equal(posture.explicit_opt_out_tasks, 1);
  await http(`/tasks/${automatic.id}`, { method: "DELETE", body: JSON.stringify({}) });
  await assert.rejects(http("/tasks/missing", { method: "PATCH", body: JSON.stringify({ target_gate: false }) }));
  assert.deepEqual(events, Array(6).fill(TARGET_GATE_POSTURE_REFRESH_EVENT));
});

test("mock posture counts unfinished off tasks and only explicit opt-outs", () => {
  const tasks = [
    { status: "created", target_gate: false, target_gate_opt_out: false },
    { status: "paused", target_gate: false, target_gate_opt_out: true },
    { status: "running", target_gate: true, target_gate_opt_out: false },
    { status: "done", target_gate: false, target_gate_opt_out: true },
    { status: "failed", target_gate: false, target_gate_opt_out: true },
    { status: "timeout", target_gate: false, target_gate_opt_out: true },
  ];
  const posture = getMockTargetGatePosture(tasks);
  assert.equal(posture.ungated_unfinished_tasks, 2);
  assert.equal(posture.explicit_opt_out_tasks, 1);
  assert.match(posture.observed_at, /^\d{4}-\d{2}-\d{2}T/);
});

test("mock posture never reports false zero for an unfinished task with unknown gate", () => {
  assert.throws(() => getMockTargetGatePosture([{ status: "running" }]), /unknown target gate/i);
});

test("mock posture recomputes after gate changes and task removal", () => {
  const task = { status: "running", target_gate: true, target_gate_opt_out: false };
  const tasks = [task];
  assert.equal(getMockTargetGatePosture(tasks).ungated_unfinished_tasks, 0);
  task.target_gate = false;
  task.target_gate_opt_out = true;
  assert.equal(getMockTargetGatePosture(tasks).explicit_opt_out_tasks, 1);
  tasks.pop();
  assert.equal(getMockTargetGatePosture(tasks).ungated_unfinished_tasks, 0);
});

test("mock Turbo is counted on its own and its PATCH refreshes posture", async () => {
  const before = events.length;
  const created = await http("/tasks", {
    method: "POST",
    body: JSON.stringify({
      name: "turbo demo",
      description: "turbo demo",
      goal: "fixture",
      target_gate: true,
      turbo: true,
    }),
  });
  assert.equal(created.turbo, true);
  let posture = await http("/target-gate/posture");
  assert.equal(posture.turbo_unfinished_tasks, 1);
  assert.equal(posture.ungated_unfinished_tasks, 1);
  assert.equal(posture.explicit_opt_out_tasks, 1);

  const patched = await http(`/tasks/${created.id}`, { method: "PATCH", body: JSON.stringify({ turbo: false }) });
  assert.equal(patched.turbo, false);
  posture = await http("/target-gate/posture");
  assert.equal(posture.turbo_unfinished_tasks, 0);
  await http(`/tasks/${created.id}`, { method: "DELETE", body: JSON.stringify({}) });
  assert.deepEqual(events.slice(before), Array(3).fill(TARGET_GATE_POSTURE_REFRESH_EVENT));

  const plain = await http("/tasks", {
    method: "POST",
    body: JSON.stringify({ name: "plain", description: "plain", goal: "fixture" }),
  });
  assert.equal(plain.turbo, true);
  await http(`/tasks/${plain.id}`, { method: "DELETE", body: JSON.stringify({}) });

  const manual = await http("/tasks", {
    method: "POST",
    body: JSON.stringify({ name: "manual", description: "manual", goal: "fixture", turbo: false }),
  });
  assert.equal(manual.turbo, false);
  await http(`/tasks/${manual.id}`, { method: "DELETE", body: JSON.stringify({}) });
});

test("mock posture counts unfinished Turbo tasks independently of the gate", () => {
  const posture = getMockTargetGatePosture([
    { status: "running", target_gate: true, target_gate_opt_out: false, turbo: true },
    { status: "paused", target_gate: false, target_gate_opt_out: true, turbo: true },
    { status: "done", target_gate: true, target_gate_opt_out: false, turbo: true },
    { status: "created", target_gate: true, target_gate_opt_out: false },
  ]);
  assert.equal(posture.turbo_unfinished_tasks, 2);
  assert.equal(posture.ungated_unfinished_tasks, 1);
  assert.equal(posture.explicit_opt_out_tasks, 1);
});
