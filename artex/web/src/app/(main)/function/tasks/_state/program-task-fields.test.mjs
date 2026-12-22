import { createElement } from "react";

import { renderToStaticMarkup } from "react-dom/server";

import assert from "node:assert/strict";
import test from "node:test";

const { ProgramAccounts, ProgramRules, ProgramScope } = await import(
  "@/app/(main)/function/tasks/_components/program-task-fields"
);
const { initialProgramTaskState, programTaskReducer } = await import(
  "@/app/(main)/function/tasks/_state/program-task.reducer"
);

const program = { platform: "h1", handle: "acme", name: "Acme" };
const detail = {
  ...program,
  in_scope: ["a.example.com"],
  out_of_scope: ["careers.example.com"],
  policy_notes: ["AutoAR does this on every request of a hunt: X-Bounty: tester"],
  limits: ["One.", "Two."],
};
const show = (part, ...actions) =>
  renderToStaticMarkup(
    createElement(part, {
      state: [{ type: "programChosen", program }, ...actions].reduce(programTaskReducer, initialProgramTaskState),
    }),
  );

test("a program has no test accounts only once the answer says so", () => {
  assert.doesNotMatch(show(ProgramAccounts), /No test accounts saved/);
  assert.match(show(ProgramAccounts, { type: "accountsLoaded", accounts: [] }), /No test accounts saved/);
});

test("the standard limits are a text to edit; what the program says can only be read", () => {
  const loaded = { type: "detailLoaded", detail };
  assert.match(show(ProgramRules, loaded), /<textarea[^>]*id="program-task-limits"[^>]*>One\.\nTwo\.<\/textarea>/);
  const scope = show(ProgramScope, loaded);
  for (const text of [...detail.in_scope, ...detail.out_of_scope, ...detail.policy_notes])
    assert.ok(scope.includes(text));
  assert.doesNotMatch(scope, /<textarea/);
});

test("the whole form goes to AutoAR with a program and to the engine without one", async () => {
  const { api } = await import("@/lib/api");
  const calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push({ url, body: JSON.parse(init.body) });
    return new Response('{"id":"7"}');
  };
  const task = {
    name: "n",
    categoryId: 4,
    description: "d",
    goal: "g",
    llmProfileIds: [3, 1],
    llmRotate: true,
    sourceTaskIds: ["7"],
    companyIds: [5],
    timeoutSeconds: 60,
    seedFirstIntent: true,
    planHeartbeatSeconds: 1200,
    coverageEnabled: true,
    taskMode: "coverage",
    coverageProfile: "android_apk",
    interceptRules: [{ enabled: true, action: "block", kind: "fuzzy_url", pattern: "/logout", note: "" }],
    credentials: [{ domain: "a.example.com", username: "bob", password: "", note: "" }],
    targetGate: false,
    turbo: true,
  };
  const more = { platform: "h1", handle: "acme", targets: [], instructions: "", limits: [], test_account_ids: [2] };
  await api.createTask(task);
  await api.createTask(task, more);
  assert.deepEqual(
    calls.map((call) => call.url),
    ["/hunt/api/tasks", "/api/hunt/engine/tasks"],
  );
  assert.deepEqual(calls[1].body, { ...calls[0].body, ...more });
  assert.equal(Object.keys(calls[0].body).length, Object.keys(task).length);
});
