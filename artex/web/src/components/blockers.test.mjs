import { createElement } from "react";

import { renderToStaticMarkup } from "react-dom/server";

import assert from "node:assert/strict";
import test from "node:test";

const { accountsFor, Blockers, giveAccount, GiveAccount, MoreSignups, raiseSignups, tellMoreSignups } = await import(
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
    ["", false], // a file for the answer
    ["Send to the AutoAi run", true],
    ["Not needed", false],
  ]);
  assert.deepEqual(buttons(show([failed])).slice(1), [
    ["", false],
    ["Re-run", false],
    ["Not needed", false],
  ]);
  assert.match(show([question]), /<input type="file" multiple="" class="hidden"\/>.*aria-label="Upload file"/);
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
    "Allow lets this AutoAi run test the host and runs the waiting call, Deny keeps it closed.",
  ]) {
    assert.ok(both.includes(words), words);
  }
  // An approval and a check can have the same number.
  assert.equal(show([host, failed]).match(/<li/g).length, 2);
});

test("a blocker that asks for a closed host has a button with its whole name", () => {
  const needs = "The operator opens the host of the orders";
  const long = `${"orders-".repeat(8)}eu.example.org`;
  const html = show([{ ...fact, needs, host: long }]).replaceAll("<!-- -->", "");
  assert.deepEqual(buttons(html).slice(2), [
    [`Open ${long}`, false],
    ["", false],
    ["Send to the AutoAi run", true],
    ["Not needed", false],
  ]);
  assert.match(html, /The program does not list it\./);
  assert.doesNotMatch(html, /truncate[^>]*>[^<]*orders-/);
  const listed = show([{ ...question, host: "pay.example.org", listed: true }]);
  assert.match(listed, /The program lists it\./);
  assert.match(listed, /Open pay\.example\.org/);
  assert.doesNotMatch(show([fact]), /Open |The program/);
});

test("up to three closed hosts have a button each, more are ticked in a list where none is ticked", () => {
  const names = ["pay.example.org", "id.example.net", "api-1.example.info", "files.example.org"];
  const hosts = names.map((name, i) => ({ host: name, listed: i === 2 }));
  const three = show([{ ...fact, hosts: hosts.slice(0, 3) }]).replaceAll("<!-- -->", "");
  assert.deepEqual(buttons(three).slice(2, 5), [
    ["Open pay.example.org", false],
    ["Open id.example.net", false],
    ["Open api-1.example.info", false],
  ]);
  assert.equal(three.match(/The program does not list it\./g).length, 2);
  assert.equal(three.match(/The program lists it\./g).length, 1);
  assert.doesNotMatch(three, /role="checkbox"|Open selected/);

  const four = show([{ ...fact, hosts }]).replaceAll("<!-- -->", "");
  assert.equal(four.match(/role="checkbox" aria-checked="false"/g).length, 4);
  assert.doesNotMatch(four, /aria-checked="true"|Open pay\./);
  assert.ok(names.every((name) => four.includes(name)));
  assert.deepEqual(buttons(four).slice(-4), [
    ["Open selected", true],
    ["", false],
    ["Send to the AutoAi run", true],
    ["Not needed", false],
  ]);
});

test("5 more sign-ups are offered once all are used, up to the most a hunt gets", () => {
  const more = (used, limit, disabled = false) =>
    renderToStaticMarkup(
      createElement(MoreSignups, { signups: { used, limit, max: 20 }, disabled, onAllow: () => undefined }),
    );
  assert.match(more(5, 5), /5 of 5 sign-ups used/);
  assert.deepEqual(buttons(more(5, 5)), [["Allow 5 more", false]]);
  assert.deepEqual(buttons(more(15, 15, true)), [["Allow 5 more", true]]);
  assert.deepEqual(buttons(more(5, 10)), []);
  assert.deepEqual(buttons(more(20, 20)), []);
  // Before AutoAR has said how many, and for a member, the need stands there alone.
  assert.doesNotMatch(show([{ ...fact, signups: true }]), /sign-ups used|Allow/);
});

test("the check that ran out of sign-ups hears how many there are now", async () => {
  const calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push([url, init?.method, init?.body]);
    return new Response('{"used":5,"limit":10,"max":20}');
  };
  const { api } = await import("@/lib/api");
  await tellMoreSignups("7", "12", await api.allowMoreSignups("7"));
  await api.answerBlocker("7", "13", "It is there", false, {
    open: "pay.example.org",
    attachments: [{ name: "app.apk", path: "uploads/app.apk", size: 3 }],
  });
  assert.deepEqual(calls[0].slice(0, 2), ["/api/hunt/engine/signups/7/more", "POST"]);
  assert.equal(calls[1][0], "/hunt/api/tasks/7/blockers/12");
  assert.match(calls[1][2], /5 more sign-ups\. It has 5 left/);
  assert.deepEqual(JSON.parse(calls[2][2]), {
    answer: "It is there",
    not_needed: false,
    open: "pay.example.org",
    attachments: [{ name: "app.apk", path: "uploads/app.apk", size: 3 }],
  });
  await api.answerBlocker("7", "14", "", false, { open_hosts: ["pay.example.org", "id.example.net"] });
  assert.deepEqual(JSON.parse(calls[3][2]), {
    answer: "",
    not_needed: false,
    open_hosts: ["pay.example.org", "id.example.net"],
  });
});

test("a raise whose answer was lost is not made twice", async () => {
  let limit = 10;
  globalThis.fetch = async (_, init) => {
    if (init?.method === "POST") throw new TypeError("Failed to fetch");
    return new Response(JSON.stringify({ used: 5, limit, max: 20 }));
  };
  assert.deepEqual(await raiseSignups("7", 5), { used: 5, limit: 10, max: 20 });
  limit = 5; // it never arrived
  await assert.rejects(raiseSignups("7", 5));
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
    assert.ok(!labels.includes("Send to the AutoAi run") && !labels.includes("Re-run"), blocker.kind);
  }
});

test("a long list is folded", () => {
  const html = show(["1", "2", "3", "4", "5"].map((id) => ({ ...question, id })));
  assert.equal(html.match(/<textarea/g).length, 5); // hidden, so what is typed stays
  assert.equal(html.match(/<li class="hidden"/g).length, 2);
  assert.match(html, /Show all 5/);
});

test("answered blockers show what was asked and answered, and an admin changes or opens them again", async () => {
  const answered = [
    { id: "12", kind: "fact", text: "No paid order", answer: "Paid it", at: since, by: "demo" },
    { id: "14", kind: "question", text: "Which code arrived?", answer: "", at: since, not_needed: true },
  ];
  const showAnswered = (list, offerSaved = true, blockers = []) =>
    renderToStaticMarkup(
      createElement(Blockers, {
        taskId: "3",
        blockers,
        answered: list,
        standsStill: false,
        offerSaved,
        now: Date.parse(since) + 7_200_000,
        onChanged: () => Promise.resolve(),
        onShow: () => undefined,
      }),
    );
  const html = showAnswered(answered).replaceAll("<!-- -->", "");
  assert.match(html, /<details/);
  assert.match(html, /Answered \(2\)/);
  for (const words of ["No paid order", "Paid it", "by demo", "Which code arrived?", "Not needed"]) {
    assert.ok(html.includes(words), words);
  }
  assert.equal(html.match(/2 hours ago/g).length, 2);
  assert.deepEqual(buttons(html), [
    ["Change answer", false],
    ["Open again", false],
    ["Change answer", false],
    ["Open again", false],
  ]);
  const member = showAnswered(answered, false).replaceAll("<!-- -->", "");
  assert.match(member, /Answered \(2\)/);
  assert.doesNotMatch(member, /Change answer|Open again/);
  assert.equal(showAnswered([]), "");

  const calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push([url, init.method, init.body]);
    return new Response('{"id":"12","saved":false,"reopened":true}');
  };
  const { api } = await import("@/lib/api");
  await api.answerBlocker("7", "12", "Paid it", false, { reopen: true });
  assert.deepEqual(JSON.parse(calls[0][2]), { answer: "Paid it", not_needed: false, reopen: true });
  await api.reopenBlocker("7", "12");
  assert.equal(calls[1][0], "/hunt/api/tasks/7/blockers/12");
  assert.deepEqual(JSON.parse(calls[1][2]), { reopen: true });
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

test("the automatic approval of new hosts shows what the server has, and rests with the hunt", async () => {
  const { TaskAutoOpenHosts } = await import("@/components/auto-open-hosts");
  const show = (value, finished) =>
    renderToStaticMarkup(createElement(TaskAutoOpenHosts, { taskId: "3", value, finished }));
  assert.match(show(false, false), /aria-checked="false"/);
  assert.match(show(true, false), /aria-checked="true"/);
  assert.match(show(false, false), /Approve new hosts automatically/);
  assert.match(show(false, false), /hosts you refused or closed again stay closed/);
  assert.deepEqual(
    [show(true, false), show(true, true)].map((html) => / disabled=""/.test(html)),
    [false, true],
  );
});

test("the mode of a run shows what the server has, and rests with the run", async () => {
  const { TaskBugHunt } = await import("@/components/bug-hunt");
  const show = (value, finished) => renderToStaticMarkup(createElement(TaskBugHunt, { taskId: "3", value, finished }));
  const chosen = (html) => /<button[^>]*aria-checked="true"[^>]*>/.exec(html)[0];
  assert.match(chosen(show(true, false)), /value="bug"/);
  assert.match(chosen(show(false, false)), /value="pentest"/);
  assert.match(show(true, false), /records no lows/);
  assert.match(show(true, false), /What was recorded stays/);
  assert.doesNotMatch(show(true, false), / disabled=""/);
  assert.match(show(true, true), / disabled=""/);
  assert.doesNotMatch(show(true, true), /What was recorded stays/);
});
