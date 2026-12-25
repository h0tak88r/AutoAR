import { createElement } from "react";

import { renderToStaticMarkup } from "react-dom/server";

import assert from "node:assert/strict";
import test from "node:test";

const { ProgramAccounts, ProgramInbox, ProgramRules, ProgramScope } = await import(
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

test("the mailbox is used only when its switch is on, and cannot be switched on without one", () => {
  const off = /aria-checked="false"[^>]* disabled=""/;
  assert.match(show(ProgramInbox), off);
  assert.match(show(ProgramInbox), /Loading/);
  const none = show(ProgramInbox, { type: "inboxLoaded", inbox: null });
  assert.match(none, off);
  assert.match(none, /No Gmail can be used/);
  const inbox = { mailboxes: ["tester@example.com"], address: "" };
  const loaded = show(ProgramInbox, { type: "inboxLoaded", inbox });
  assert.match(loaded, /aria-checked="false"/);
  assert.doesNotMatch(loaded, off);
  assert.match(loaded, /tester@example\.com.*up to 5 test accounts with it/s);
  const alias = { type: "inboxLoaded", inbox: { ...inbox, address: "hunter-7@wearehackerone.com" } };
  const on = show(ProgramInbox, alias, { type: "signupsTicked", ticked: true });
  assert.match(on, /up to 5 test accounts with hunter-7@wearehackerone\.com/);
  assert.match(on, /aria-checked="true"/);
});

test("the standard limits are a text to edit; what the program says can only be read", () => {
  const loaded = { type: "detailLoaded", detail };
  assert.match(show(ProgramRules, loaded), /<textarea[^>]*id="program-task-limits"[^>]*>One\.\nTwo\.<\/textarea>/);
  const scope = show(ProgramScope, loaded);
  for (const text of [...detail.in_scope, ...detail.out_of_scope, ...detail.policy_notes])
    assert.ok(scope.includes(text));
  assert.doesNotMatch(scope, /<textarea/);
});

test("the form says when the scope was read, as a warning after two days", () => {
  const line = (scope_from, days) => {
    const scope_read_at = days === undefined ? 0 : Math.floor(Date.now() / 1000) - days * 86400;
    const html = show(ProgramScope, { type: "detailLoaded", detail: { ...detail, scope_from, scope_read_at } });
    return html.match(/<p class="([^"]*)">(Scope read[^<]*)</)?.slice(1) ?? [];
  };
  assert.match(line("HackerOne", 0)[1], /^Scope read from HackerOne today, \d\d:\d\d$/);
  assert.match(line("HackerOne", 0)[0], /muted/);
  assert.match(line("BI.ZONE", 1.5)[1], /^Scope read from BI\.ZONE on \w+ \d+, \d{4}$/);
  assert.match(line("BI.ZONE", 1.5)[0], /muted/);
  assert.match(line("BI.ZONE", 65)[1], /^Scope read from BI\.ZONE on \w+ \d+, \d{4}$/);
  assert.match(line("BI.ZONE", 65)[0], /amber/);
  assert.deepEqual(line(""), []); // added by hand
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
