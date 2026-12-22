import { initialProgramTaskState, programTaskInput, programTaskReducer } from "./program-task.reducer.ts";
import assert from "node:assert/strict";
import { test } from "node:test";

const program = { platform: "h1", handle: "acme", name: "Acme", in_scope: 2, paused: false };
const detail = {
  ...program,
  url: "",
  in_scope: ["a.example.com", "b.example.com"],
  out_of_scope: [],
  policy_notes: [],
  limits: ["No load tests.", "Own accounts only."],
};
const run = (...actions) => actions.reduce(programTaskReducer, initialProgramTaskState);
const chosen = [
  { type: "programChosen", program },
  { type: "detailLoaded", detail },
  { type: "fieldChanged", field: "goal", value: " find idor " },
];

test("a paused program cannot be chosen", () => {
  const state = run({ type: "programChosen", program: { ...program, paused: true } });
  assert.equal(state.program, null);
});

test("every asset is ticked at first and sent as an empty list", () => {
  const { input } = programTaskInput(run(...chosen));
  assert.deepEqual(input, {
    name: "",
    goal: "find idor",
    platform: "h1",
    handle: "acme",
    targets: [],
    instructions: "",
    limits: ["No load tests.", "Own accounts only."],
    test_account_ids: [],
    workers: 0,
    timeout_minutes: 0,
    blind: false,
  });
});

test("a blind hunt stays blind when another program is chosen", () => {
  const state = run(...chosen, { type: "blindTicked", ticked: true });
  assert.equal(programTaskInput(state).input.blind, true);
  assert.equal(programTaskReducer(state, { type: "programChosen", program }).blind, true);
});

test("the standard limits are sent until somebody edits them, none included", () => {
  const typed = (value) => run(...chosen, { type: "fieldChanged", field: "limits", value });
  const edited = typed(" No load tests. \n\nNo requests at night.\n");
  assert.deepEqual(programTaskInput(edited).input.limits, ["No load tests.", "No requests at night."]);
  assert.deepEqual(programTaskInput(typed("")).input.limits, []);
  const other = programTaskReducer(edited, { type: "programChosen", program: { ...program, handle: "other" } });
  assert.equal(other.limits, edited.limits);
});

test("only the ticked assets are sent, and none ticked never becomes all", () => {
  const one = run(...chosen, { type: "targetsTicked", targets: ["a.example.com"], ticked: false });
  assert.deepEqual(programTaskInput(one).input.targets, ["b.example.com"]);
  const none = programTaskReducer(one, { type: "targetsTicked", targets: ["b.example.com"], ticked: false });
  assert.equal(programTaskInput(none).problem, "targets");
  assert.equal(programTaskInput(none).input, undefined);
});

test("nothing is sent without a scope or a goal", () => {
  assert.equal(programTaskInput(run({ type: "programChosen", program })).problem, "scope");
  const empty = run({ type: "programChosen", program }, { type: "detailLoaded", detail: { ...detail, in_scope: [] } });
  assert.equal(programTaskInput(empty).problem, "scope");
  assert.equal(programTaskInput(run(...chosen.slice(0, 2))).problem, "goal");
});

test("a number AutoAR would change or refuse is named, not sent", () => {
  const typed = (field, value) => programTaskInput(run(...chosen, { type: "fieldChanged", field, value }));
  for (const value of ["0", "-3", "1.5", "21"]) assert.equal(typed("workers", value).problem, "workers", value);
  for (const value of ["-30", "0.5", "10081"]) assert.equal(typed("timeoutMin", value).problem, "timeout", value);
  assert.equal(typed("workers", "20").input.workers, 20);
  assert.equal(typed("workers", " ").input.workers, 0);
  assert.equal(typed("timeoutMin", "0").input.timeout_minutes, 0);
});

test("another program keeps the text and drops the scope and the accounts", () => {
  const state = run(
    ...chosen,
    { type: "accountsLoaded", accounts: [{ id: 4, host: "", login: "a", role: "", note: "" }] },
    { type: "accountTicked", id: 4, ticked: true },
    { type: "programChosen", program: { ...program, handle: "other" } },
  );
  assert.equal(state.goal, " find idor ");
  assert.equal(state.detail, null);
  assert.equal(state.targets.size, 0);
  assert.equal(state.accountIDs.size, 0);
});

test("an account that is gone after a reload is not sent", () => {
  const account = (id) => ({ id, host: "", login: "", role: "", note: "" });
  const state = run(
    ...chosen,
    { type: "accountsLoaded", accounts: [account(4), account(5)] },
    { type: "accountTicked", id: 4, ticked: true },
    { type: "accountTicked", id: 5, ticked: true },
    { type: "accountsLoaded", accounts: [account(5)] },
  );
  assert.deepEqual(programTaskInput(state).input.test_account_ids, [5]);
});
