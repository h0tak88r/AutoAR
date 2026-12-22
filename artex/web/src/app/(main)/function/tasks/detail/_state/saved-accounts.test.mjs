import { createElement } from "react";

import { renderToStaticMarkup } from "react-dom/server";

import assert from "node:assert/strict";
import test from "node:test";

const { SavedAccounts } = await import("@/app/(main)/function/tasks/detail/_components/saved-accounts");
const { api } = await import("@/lib/api");

const account = { id: 7, host: "app.example.com", login: "hunter+a", role: "attacker", note: "" };
const show = (props) =>
  renderToStaticMarkup(createElement(SavedAccounts, { accounts: [], error: "", disabled: false, ...props }));

test("saved accounts are offered only while there is one to add", () => {
  assert.equal(show(), "");
  assert.match(show({ accounts: [account] }), /<button[^>]*>.*Add a saved account/s);
  assert.doesNotMatch(show({ accounts: [account] }), /disabled=""/);
  assert.match(show({ accounts: [account], disabled: true }), /disabled=""/);
  assert.match(show({ error: "offline" }), /role="alert">Could not load the test accounts: offline</);
});

test("a saved account is added by its number: no password passes through the page", async () => {
  const calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push([init?.method ?? "GET", url, init?.body]);
    return new Response(JSON.stringify({ accounts: [account] }));
  };
  assert.deepEqual(await api.savedTaskAccounts("12"), [account]);
  await api.addSavedTaskAccount("12", 7);
  assert.deepEqual(calls, [
    ["GET", "/api/hunt/engine/tasks/12/test-accounts", undefined],
    ["POST", "/api/hunt/engine/tasks/12/test-accounts", '{"id":7}'],
  ]);
});
