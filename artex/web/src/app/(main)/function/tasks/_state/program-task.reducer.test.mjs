import { initialProgramTaskState, programTaskInput, programTaskReducer } from "./program-task.reducer.ts";
import assert from "node:assert/strict";
import { test } from "node:test";

const program = { platform: "h1", handle: "acme", name: "Acme" };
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
  { type: "fieldChanged", field: "instructions", value: " Test accounts only. " },
];

test("without a program there is nothing to add and nothing to complain about", () => {
  assert.deepEqual(programTaskInput(initialProgramTaskState), {});
});

test("every asset is ticked at first and sent as an empty list", () => {
  const { input } = programTaskInput(run(...chosen));
  assert.deepEqual(input, {
    platform: "h1",
    handle: "acme",
    targets: [],
    instructions: "Test accounts only.",
    limits: ["No load tests.", "Own accounts only."],
    test_account_ids: [],
    workers: 0,
    blind: false,
    signups: false,
  });
});

test("a hunt signs up only when that is ticked for it", () => {
  const loaded = { type: "inboxLoaded", inbox: { mailboxes: ["tester@example.com"], address: "", all_mail: false } };
  const offered = [...chosen, loaded];
  assert.equal(programTaskInput(run(...offered)).input.signups, false);
  const state = run(...offered, { type: "signupsTicked", ticked: true });
  assert.equal(programTaskInput(state).input.signups, true);
  for (const next of [
    { type: "programChosen", program: { ...program, handle: "other" } },
    { type: "inboxLoaded", inbox: null },
    { type: "signupsTicked", ticked: false },
    { type: "taskCreated" },
  ]) {
    assert.equal(programTaskReducer(state, next).signups, false, next.type);
  }
  assert.equal(programTaskReducer(state, loaded).signups, true);
});

test("the address chosen for sign-ups is sent while the hunt signs up and AutoAR has it", () => {
  const [first, second] = ["hunter-7@wearehackerone.com", "hunter-8@wearehackerone.com"];
  const loaded = (...addresses) => ({
    type: "inboxLoaded",
    inbox: { mailboxes: ["tester@example.com"], address: first, addresses, all_mail: false },
  });
  const on = { type: "signupsTicked", ticked: true };
  const sent = (...actions) => programTaskInput(run(...chosen, loaded(first, second), ...actions)).input.signup_address;
  const choice = { type: "signupAddressChosen", address: second };
  assert.equal(sent(on), undefined);
  assert.equal(sent(on, choice), second);
  assert.equal(sent(on, choice, loaded(first, second)), second);
  assert.equal(sent(on, choice, loaded(first)), undefined);
  assert.equal(sent(choice), undefined);
  const input = { ...programTaskInput(run(...chosen)).input, signups: true, signup_address: second };
  assert.equal(run({ type: "restored", program, input }, loaded(first, second)).signupAddress, second);
});

test("a blind hunt stays blind when another program is chosen", () => {
  const state = run(...chosen, { type: "blindTicked", ticked: true });
  assert.equal(programTaskInput(state).input.blind, true);
  assert.equal(
    programTaskReducer(state, { type: "programChosen", program: { ...program, handle: "other" } }).blind,
    true,
  );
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

test("the run covers the ticked assets alone, until the person wants the rest of the scope too", () => {
  const some = [...chosen, { type: "targetsTicked", targets: ["a.example.com"], ticked: false }];
  assert.equal(programTaskInput(run(...some)).input.targets_only, true);
  const rest = [...some, { type: "targetsOnlyTicked", ticked: false }];
  assert.equal(programTaskInput(run(...rest)).input.targets_only, false);
  const all = [...rest, { type: "targetsTicked", targets: ["a.example.com"], ticked: true }];
  assert.equal("targets_only" in programTaskInput(run(...all)).input, false);
});

test("the same program again, from a template, does not tick again what was unticked", () => {
  const state = run(...chosen, { type: "targetsTicked", targets: ["a.example.com"], ticked: false });
  assert.equal(programTaskReducer(state, { type: "programChosen", program: { ...program } }), state);
});

test("nothing is sent without a scope", () => {
  assert.equal(programTaskInput(run({ type: "programChosen", program })).problem, "scope");
  const empty = run({ type: "programChosen", program }, { type: "detailLoaded", detail: { ...detail, in_scope: [] } });
  assert.equal(programTaskInput(empty).problem, "scope");
});

test("a number of workers AutoAR would refuse is named, not sent", () => {
  const typed = (value) => programTaskInput(run(...chosen, { type: "fieldChanged", field: "workers", value }));
  for (const value of ["0", "-3", "1.5", "21"]) assert.equal(typed(value).problem, "workers", value);
  assert.equal(typed("20").input.workers, 20);
  assert.equal(typed(" ").input.workers, 0);
});

test("another program keeps the text and drops the scope and the accounts", () => {
  const state = run(
    ...chosen,
    { type: "accountsLoaded", accounts: [{ id: 4, host: "", login: "a", role: "", note: "" }] },
    { type: "accountTicked", id: 4, ticked: true },
    { type: "programChosen", program: { ...program, handle: "other" } },
  );
  assert.equal(state.instructions, " Test accounts only. ");
  assert.equal(state.detail, null);
  assert.equal(state.targets.size, 0);
  assert.equal(state.accountIDs.size, 0);
});

test("a hunt starts with the accounts whose sign-in is saved, until the person chooses others", () => {
  const accounts = [
    { id: 4, host: "", login: "a", role: "", note: "", sign_in: "ok" },
    { id: 5, host: "", login: "b", role: "", note: "", sign_in: "expired" },
    { id: 6, host: "", login: "c", role: "", note: "", sign_in: "" },
  ];
  const first = [...chosen, { type: "accountsLoaded", accounts }];
  assert.deepEqual(programTaskInput(run(...first)).input.test_account_ids, [4, 5]);
  const changed = [...first, { type: "accountTicked", id: 4, ticked: false }, { type: "accountsLoaded", accounts }];
  assert.deepEqual(programTaskInput(run(...changed)).input.test_account_ids, [5]);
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
