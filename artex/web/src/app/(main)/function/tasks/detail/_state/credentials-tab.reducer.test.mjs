import { createElement } from "react";

import { renderToStaticMarkup } from "react-dom/server";

import { CredentialsTab } from "../_tabs/credentials-tab.tsx";
import { credentialsTabReducer, initialCredentialsTabState } from "./credentials-tab.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("an unchanged poll keeps the same state; a changed one or a recovery does not", () => {
  const items = [{ id: 1, domain: "a.example", username: "u" }];
  const s = credentialsTabReducer(initialCredentialsTabState, { type: "listLoaded", items });
  assert.equal(credentialsTabReducer(s, { type: "listLoaded", items: structuredClone(items) }), s);
  assert.equal(credentialsTabReducer(s, { type: "listLoaded", items: [] }).items.length, 0);
  const failed = credentialsTabReducer(s, { type: "failed", error: "offline" });
  assert.equal(credentialsTabReducer(failed, { type: "listLoaded", items }).error, "");
});

test("a poll that changes one field of one row updates that row", () => {
  const items = [
    { id: 1, domain: "a.example", username: "u", note: "" },
    { id: 2, domain: "b.example", username: "v", note: "" },
  ];
  const s = credentialsTabReducer(initialCredentialsTabState, { type: "listLoaded", items });
  const next = structuredClone(items);
  next[1].note = "admin";
  const updated = credentialsTabReducer(s, { type: "listLoaded", items: next });
  assert.notEqual(updated, s);
  assert.equal(updated.items[1].note, "admin");
  assert.deepEqual(updated.items[0], items[0]);
});

test("the saved accounts follow each poll; one that fails keeps the hunt's own list", () => {
  const items = [{ id: 1, domain: "a.example", username: "u" }];
  const accounts = [{ id: 7, host: "b.example", login: "v", role: "user", note: "" }];
  const s = [
    { type: "listLoaded", items },
    { type: "savedLoaded", accounts },
  ].reduce(credentialsTabReducer, initialCredentialsTabState);
  assert.deepEqual(s.saved, accounts);
  assert.equal(credentialsTabReducer(s, { type: "savedLoaded", accounts: structuredClone(accounts) }), s);
  assert.deepEqual(credentialsTabReducer(s, { type: "savedLoaded", accounts: [] }).saved, []);
  const failed = credentialsTabReducer(s, { type: "savedFailed", error: "offline" });
  assert.deepEqual([failed.items, failed.error, failed.savedError], [items, "", "offline"]);
  assert.equal(credentialsTabReducer(failed, { type: "savedLoaded", accounts }).savedError, "");
});

test("the add form masks the password and shows where the account is sent", () => {
  const html = renderToStaticMarkup(createElement(CredentialsTab, { taskId: "t1" }));
  const password = html.match(/<input[^>]*placeholder="password[^>]*>/)?.[0] ?? "";
  assert.match(password, /type="password"/);
  assert.match(password, /autocomplete="new-password"/i);
  assert.match(html, /sent to the AI models/);
});
