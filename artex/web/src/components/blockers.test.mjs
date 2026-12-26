import { createElement } from "react";

import { renderToStaticMarkup } from "react-dom/server";

import assert from "node:assert/strict";
import test from "node:test";

const { accountsFor, Blockers, giveAccount, GiveAccount } = await import(
  "@/app/(main)/function/tasks/detail/_components/blockers"
);
const { QuestionList } = await import("@/app/(main)/function/tasks/detail/_components/question-banner");

const since = "2026-11-14T03:00:00Z";
const question = { id: "7", kind: "question", text: "Which code arrived?", since, intent_id: "7", intent: "Sign in" };
const failed = { id: "8", kind: "failed", text: "llm_quota_exhausted", since, intent_id: "8", intent: "Read orders" };
const fact = { id: "12", kind: "fact", text: "No paid order", needs: "one paid order", since, intent_id: "9" };

const host = { id: "8", kind: "host", text: "the form sends its data there", since, host: "pay.example.org" };

const show = (blockers, standsStill = false) =>
  renderToStaticMarkup(
    createElement(Blockers, {
      taskId: "3",
      blockers,
      standsStill,
      offerSaved: true,
      now: Date.parse(since) + 7_200_000,
      onChanged: () => Promise.resolve(),
      onShow: () => undefined,
    }),
  );
const buttons = (html) =>
  [...html.matchAll(/<button([^>]*)>(.*?)<\/button>/g)].map(([, attributes, label]) => [
    label
      .split(/<[^>]*>/)
      .join("")
      .trim(),
    / disabled=""/.test(attributes),
  ]);

test("a hunt without blockers shows nothing about them", () => {
  assert.equal(show([]), "");
});

test("a blocker says what stopped, which check, since when and what is needed", () => {
  const html = show([question, failed, fact]).replaceAll("<!-- -->", "");
  for (const words of ["Which code arrived?", "Intent #7 Sign in", "Fact #12", "2 hours ago", "one paid order"]) {
    assert.ok(html.includes(words), words);
  }
  for (const label of ["Tried:", "Result:", "I need:"]) assert.equal(html.split(label).length - 1, 3, label);
  assert.match(html, /Configuration chain quota exhausted/);
  assert.equal(html.match(/<textarea/g).length, 3);
});

test("an answer needs words, a failed check runs again without", () => {
  assert.deepEqual(buttons(show([question])).slice(1), [
    ["Send to the hunt", true],
    ["Not needed", false],
  ]);
  assert.deepEqual(buttons(show([failed])).slice(1), [
    ["Re-run", false],
    ["Not needed", false],
  ]);
});

test("a host opens with one click, and needs no words", () => {
  const html = show([host]).replaceAll("<!-- -->", "");
  assert.match(html, /Connect to pay\.example\.org: the form sends its data there/);
  assert.match(html, /The program does not list it\./);
  assert.doesNotMatch(html, /<textarea/);
  assert.deepEqual(buttons(html), [
    ["Allow", false],
    ["Deny", false],
  ]);
  assert.doesNotMatch(show([{ ...host, listed: true }]), /does not list/);
  // The same click runs a call that waits for its host.
  const call = "raw_http DELETE https://pay.example.org/orders/7";
  const both = show([{ ...host, text: "It deletes an order", call }]).replaceAll("<!-- -->", "");
  for (const words of [
    "Connect to pay.example.org: It deletes an order",
    call,
    "lets this call run, if it still waits",
  ]) {
    assert.ok(both.includes(words), words);
  }
  // An approval and a check can have the same number.
  assert.equal(show([host, failed]).match(/<li/g).length, 2);
});

test("a question says until when it waits, and what else its answer settles", () => {
  const html = show([{ ...question, until: "2026-11-14T03:30:00Z", same: ["12"] }]).replaceAll("<!-- -->", "");
  assert.match(html, /Without an answer it goes on at/);
  assert.match(html, /Also settles:.*#12/);
  assert.doesNotMatch(show([{ ...question, until: "2026-11-14T03:30:00Z" }], true), /goes on at/);
});

test("a hunt that stands still keeps the answer for its next run", () => {
  for (const blocker of [question, failed, fact]) {
    const labels = buttons(show([blocker], true)).map(([label]) => label);
    assert.ok(labels.includes("Save for when it runs again"), blocker.kind);
    assert.ok(!labels.includes("Send to the hunt") && !labels.includes("Re-run"), blocker.kind);
  }
});

test("a long list is folded", () => {
  const html = show(["1", "2", "3", "4", "5"].map((id) => ({ ...question, id })));
  assert.equal(html.match(/<textarea/g).length, 5); // hidden, so what is typed stays
  assert.equal(html.match(/<li class="hidden"/g).length, 2);
  assert.match(html, /Show all 5/);
});

test("the banner leaves a worker's question to the blockers, not what the whole hunt waits for", () => {
  const banner = (key) =>
    renderToStaticMarkup(
      createElement(QuestionList, { questions: [{ key, text: "Which code?" }], openSession: "", blockersShown: true }),
    );
  assert.equal(banner("intent:7"), "");
  assert.match(banner("main:0"), /Which code\?/);
});

test("an account that is saved is given with one click when one fits, else chosen", () => {
  const accounts = [
    { id: 1, host: "app.example.com", login: "Buyer@example.com", role: "user", note: "" },
    { id: 2, host: "shop.example.com", login: "buyer@example.com", role: "user", note: "" },
    { id: -3, host: "Acme", login: "seller", role: "user", note: "The program hands it out", fits: true },
    { id: 4, host: "sso.example.net", login: "far", role: "user", note: "", fits: false },
  ];
  const fits = (needs, text = "one account only") => accountsFor({ ...fact, text, needs }, accounts).map((a) => a.id);
  assert.deepEqual(fits("a second test account"), [1, 2, -3]);
  assert.deepEqual(fits("the login buyer@example.com."), [1, 2]);
  assert.deepEqual(fits("the login buyer@example.com on shop.example.com"), [2]);
  assert.deepEqual(fits("the login `seller`"), [-3]);
  assert.deepEqual(fits("an account of a bestseller"), [1, 2, -3]);

  const give = (list, disabled = false) =>
    renderToStaticMarkup(createElement(GiveAccount, { accounts: list, disabled, onGive: () => undefined }));
  assert.equal(give([]), "");
  assert.deepEqual(buttons(give([accounts[1]])), [["Give it buyer@example.com", false]]);
  assert.match(give([accounts[1]]), /title="shop\.example\.com\. The agents sign in with it/);
  assert.deepEqual(buttons(give([accounts[1]], true)), [["Give it buyer@example.com", true]]);
  assert.deepEqual(buttons(give(accounts)), [["Add a saved account", false]]);
  // Before they are read, and for a member who never gets them, the need stands there alone.
  const need = show([{ ...fact, account: true }]);
  assert.match(need, /one paid order/);
  assert.doesNotMatch(need, /Give it|Add a saved account/);
});

test("the check that waited is told only once the hunt has the account", async () => {
  const calls = [];
  let refused = false;
  globalThis.fetch = async (url, init) => {
    calls.push([url, init.body]);
    return refused ? new Response('{"error":"not in the scope"}', { status: 400 }) : new Response("{}");
  };
  const account = { id: -3, host: "app.example.com", login: "buyer", role: "user", note: "" };
  await giveAccount("7", "12", account);
  assert.deepEqual(calls[0], ["/api/hunt/engine/tasks/7/test-accounts", '{"id":-3}']);
  assert.equal(calls[1][0], "/hunt/api/tasks/7/blockers/12");
  assert.match(calls[1][1], /The account you need for app\.example\.com is now among the test accounts of this hunt/);
  refused = true;
  await assert.rejects(giveAccount("7", "12", account), /not in the scope/);
  assert.equal(calls.length, 3);
});
