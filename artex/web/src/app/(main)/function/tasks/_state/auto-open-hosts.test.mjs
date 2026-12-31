import assert from "node:assert/strict";
import test from "node:test";

process.env.NEXT_PUBLIC_MOCK = "1";
globalThis.window = {
  dispatchEvent: () => true,
  localStorage: { getItem: () => null },
  navigator: { languages: ["en"], language: "en" },
};

const { api, http } = await import("@/lib/api");
const { createTaskSheetReducer, initialCreateTaskSheetState } = await import(
  "@/app/(main)/function/tasks/_state/create-task-sheet.reducer"
);

test("a new hunt asks for its hosts, also the one after a hunt that did not", () => {
  assert.equal(initialCreateTaskSheetState.form.autoOpenHosts, false);
  assert.equal(initialCreateTaskSheetState.form.noAccounts, false);
  const actions = [
    { type: "openChanged", open: true },
    { type: "formFieldChanged", patch: { autoOpenHosts: true } },
  ];
  const chosen = actions.reduce(createTaskSheetReducer, initialCreateTaskSheetState);
  assert.equal(chosen.form.autoOpenHosts, true);
  assert.equal(createTaskSheetReducer(chosen, { type: "taskCreated" }).form.autoOpenHosts, false);
});

test("the demo keeps the switch of a hunt as the server does", async () => {
  const body = JSON.stringify({ name: "plain", description: "plain", goal: "fixture" });
  const hunt = await http("/tasks", { method: "POST", body });
  assert.equal(hunt.auto_open_hosts, false);
  assert.equal((await api.setTaskAutoOpenHosts(hunt.id, true)).auto_open_hosts, true);
  assert.equal((await api.setTaskAutoOpenHosts(hunt.id, false)).auto_open_hosts, false);
  assert.equal(hunt.no_accounts, false);
  assert.equal((await api.setTaskNoAccounts(hunt.id, true)).no_accounts, true);
  assert.equal((await api.setTaskNoAccounts(hunt.id, false)).no_accounts, false);
});

test("a new run is a bug hunt, and the demo keeps the mode a person chooses", async () => {
  assert.equal(initialCreateTaskSheetState.form.bugHunt, true);
  const run = await api.createTask({ description: "plain", goal: "fixture", bugHunt: true });
  assert.equal((await api.task(run.id)).bug_hunt, true);
  assert.equal((await api.setTaskBugHunt(run.id, false)).bug_hunt, false);
});
