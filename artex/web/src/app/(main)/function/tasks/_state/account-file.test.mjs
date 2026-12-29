import { createElement } from "react";

import { renderToStaticMarkup } from "react-dom/server";

import assert from "node:assert/strict";
import test from "node:test";

const { AccountsRead } = await import("@/app/(main)/function/tasks/_components/account-file");
const { usualSite } = await import("@/app/(main)/function/tasks/_state/account-file");
const { initialProgramTaskState, programTaskReducer } = await import(
  "@/app/(main)/function/tasks/_state/program-task.reducer"
);
const { api } = await import("@/lib/api");

const program = { platform: "h1", handle: "acme", name: "Acme" };
const file = { name: "accounts.csv", text: "one:fixture" };

test("the site offered is the first one among the ticked assets", () => {
  assert.equal(
    usualSite(["*.example.com", "192.0.2.0/24", "192.0.2.7", "com.example.app/", "https://App.example.com/x"]),
    "com.example.app",
  );
  assert.equal(usualSite(["*.example.com", "https://App.example.com:8443/x", "b.example.com"]), "app.example.com");
  assert.equal(usualSite([]), "");
});

test("imported accounts are ticked beside those that were", () => {
  const account = (id) => ({ id, host: "app.example.com", login: `n${id}`, role: "", note: "" });
  const state = [
    { type: "programChosen", program },
    { type: "accountsLoaded", accounts: [account(1), account(2)] },
    { type: "accountTicked", id: 1, ticked: true },
  ].reduce(programTaskReducer, initialProgramTaskState);
  const accounts = [1, 2, 3].map(account);
  const next = programTaskReducer(state, { type: "accountsImported", program, accounts, ids: [3, 9] });
  assert.deepEqual([[...next.accountIDs], next.accounts], [[1, 3], accounts]);
  // The form went on to another program while the file was saved.
  const other = programTaskReducer(state, { type: "programChosen", program: { ...program, handle: "beta" } });
  assert.equal(programTaskReducer(other, { type: "accountsImported", program, accounts, ids: [3] }), other);
});

test("the file goes to AutoAR for the hunt's program, first to be read only", async () => {
  const sent = [];
  globalThis.fetch = async (url, init) => {
    sent.push([url, JSON.parse(init.body)]);
    return new Response('{"added":1,"updated":0,"needs_site":1}');
  };
  const whole = { text: "one:fixture", file: "accounts.csv", platform: "h1", program: "acme", hunt: true };
  assert.deepEqual(await api.importHuntAccounts(program, file, { check: true }), {
    rows: [],
    ids: [],
    skipped: [],
    left_out: [],
    needs_site: 1,
  });
  await api.importHuntAccounts(program, file, { site: "app.example.com" });
  assert.deepEqual(sent, [
    ["/api/test-accounts/import", { ...whole, check: true }],
    ["/api/test-accounts/import", { ...whole, site: "app.example.com" }],
  ]);
});

test("what was read is shown, and the import waits for a site that is missing", () => {
  const show = (found, site = "") =>
    renderToStaticMarkup(
      createElement(AccountsRead, {
        read: { program, file, site, found: { rows: [], ids: [], skipped: [], left_out: [], needs_site: 0, ...found } },
        busy: false,
      }),
    );
  const none = show({ skipped: [{ line: 4, why: "no password" }], left_out: ["totp"] });
  assert.match(none, /No account found in accounts\.csv.*Line 4 is left out: no password.*columns: totp/s);
  assert.doesNotMatch(none, />Import</);
  const rows = [{ line: 1, host: "", login: "one", known: true }];
  assert.match(show({ rows }), /Accounts in accounts\.csv: 1.*one.*saved already/s);
  assert.match(show({ rows, needs_site: 1 }), /account-file-site.*disabled=""[^>]*>Import</s);
  assert.doesNotMatch(show({ rows, needs_site: 1 }, "app.example.com"), /disabled=""[^>]*>Import</);
});
