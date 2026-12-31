import { createElement } from "react";

import { renderToStaticMarkup } from "react-dom/server";

import assert from "node:assert/strict";
import test from "node:test";

const { StartLater } = await import("@/app/(main)/function/tasks/_components/start-later");
const { createTaskSheetReducer, initialCreateTaskSheetState } = await import(
  "@/app/(main)/function/tasks/_state/create-task-sheet.reducer"
);
const { initialProgramTaskState, programTaskInput, programTaskReducer } = await import(
  "@/app/(main)/function/tasks/_state/program-task.reducer"
);
const { laterFrom, scheduleInForm } = await import("@/app/(main)/function/tasks/_state/start-later");

const body = {
  platform: "h1",
  handle: "acme",
  targets: ["b.example.com", "gone.example.com"],
  instructions: "Be kind.",
  limits: ["One.", "Two."],
  test_account_ids: [2, 9],
  workers: 3,
  blind: true,
  signups: false,
  description: "About",
  goal: "Find an IDOR",
  timeout_minutes: 90,
  task_mode: "coverage",
  coverage_profile: "web_api",
  intercept_rules: null,
  credentials: [{ domain: "b.example.com", username: "buyer", password: "" }],
  target_gate: false,
  turbo: true,
};
const schedule = {
  id: 7,
  name: "Weekly",
  starts_at: "2026-12-26T03:00",
  timezone: "Africa/Cairo",
  repeat: "weekly",
  body,
  form: { program: "Acme" },
};
const detail = { in_scope: ["a.example.com", "b.example.com"], out_of_scope: [], policy_notes: [], limits: ["Std."] };
const accounts = [
  { id: 1, sign_in: "ok" },
  { id: 2, sign_in: "" },
];
const open = (s) =>
  [scheduleInForm(s).program, { type: "detailLoaded", detail }, { type: "accountsLoaded", accounts }].reduce(
    programTaskReducer,
    initialProgramTaskState,
  );

test("Start later begins with the next full hour, once", () => {
  const { at, repeat, timezone, id } = laterFrom(new Date(2026, 11, 31, 23, 20));
  assert.deepEqual([at, repeat, id], ["2027-01-01T00:00", "once", undefined]);
  assert.ok(timezone);
});

test("a schedule opens with what it was saved with", () => {
  const { when, form } = scheduleInForm(schedule);
  assert.deepEqual(when, { id: 7, at: "2026-12-26T03:00", timezone: "Africa/Cairo", repeat: "weekly" });
  const state = createTaskSheetReducer(initialCreateTaskSheetState, { type: "formFieldChanged", patch: form });
  const { name, goal, timeoutMin, heartbeatMin, targetGateMode, taskMode, turbo, interceptRules, credentials } =
    state.form;
  assert.deepEqual(
    [name, goal, timeoutMin, heartbeatMin, targetGateMode, taskMode, turbo, interceptRules],
    ["Weekly", "Find an IDOR", "90", "10", "off", "coverage", true, []],
  );
  assert.equal(credentials[0].note, "");
  assert.equal(state.form.bugHunt, true); // saved before there was a choice
  assert.equal(scheduleInForm({ ...schedule, body: { ...body, bug_hunt: false } }).form.bugHunt, false);
  assert.equal(state.form.noAccounts, false);
  assert.equal(scheduleInForm({ ...schedule, body: { ...body, no_accounts: true } }).form.noAccounts, true);

  const { input } = programTaskInput(open(schedule));
  assert.deepEqual(input, {
    platform: "h1",
    handle: "acme",
    targets: ["b.example.com"], // what left the scope is no longer sent
    targets_only: true,
    instructions: "Be kind.",
    limits: ["One.", "Two."],
    test_account_ids: [2],
    workers: 3,
    blind: true,
    signups: false,
  });
});

test("a schedule without targets, limits and accounts follows the program", () => {
  const { input } = programTaskInput(
    open({ ...schedule, body: { ...body, targets: null, limits: null, test_account_ids: null } }),
  );
  assert.deepEqual([input.targets, input.limits, input.test_account_ids], [[], ["Std."], [1]]);
});

test("the time is asked only when the hunt starts later, and always when a schedule is edited", () => {
  const show = (value) => renderToStaticMarkup(createElement(StartLater, { value }));
  assert.doesNotMatch(show(null), /datetime-local/);
  assert.match(show(null), /Start later/);
  const { id, ...fresh } = scheduleInForm(schedule).when;
  assert.match(show(fresh), /datetime-local[^>]*value="2026-12-26T03:00"/);
  assert.match(show(fresh), /Africa\/Cairo time/);
  assert.match(show(fresh), /role="switch"/);
  assert.doesNotMatch(show({ id, ...fresh }), /role="switch"/);
});
