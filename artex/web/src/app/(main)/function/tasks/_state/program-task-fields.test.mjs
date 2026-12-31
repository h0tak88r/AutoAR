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

test("whether only the ticked assets count is asked once some are not ticked", () => {
  const two = { type: "detailLoaded", detail: { ...detail, in_scope: ["a.example.com", "b.example.com"] } };
  const untick = (...targets) => ({ type: "targetsTicked", targets, ticked: false });
  assert.doesNotMatch(show(ProgramScope, two), /Only the ticked assets/);
  assert.doesNotMatch(show(ProgramScope, two, untick("a.example.com", "b.example.com")), /Only the ticked assets/);
  const some = show(ProgramScope, two, untick("a.example.com"));
  assert.match(some, /Covers them and nothing else/);
  const rest = show(ProgramScope, two, untick("a.example.com"), { type: "targetsOnlyTicked", ticked: false });
  assert.match(rest, /covers the rest of the scope too/);
});

test("the mailbox is used only when its switch is on, and cannot be switched on without one", () => {
  const off = /aria-checked="false"[^>]* disabled=""/;
  assert.match(show(ProgramInbox), off);
  assert.match(show(ProgramInbox), /Loading/);
  const none = show(ProgramInbox, { type: "inboxLoaded", inbox: null });
  assert.match(none, off);
  assert.match(none, /Could not check whether the AutoAi run can sign up/);
  const inbox = { mailboxes: ["tester@example.com"], address: "", all_mail: false };
  const loaded = show(ProgramInbox, { type: "inboxLoaded", inbox });
  assert.match(loaded, /aria-checked="false"/);
  assert.doesNotMatch(loaded, off);
  assert.match(loaded, /tester@example\.com.*up to 5 test accounts with it/s);
  assert.match(loaded, /Off: the AutoAi run makes no test accounts itself/);
  const alias = { type: "inboxLoaded", inbox: { ...inbox, address: "hunter-7@wearehackerone.com" } };
  const on = show(ProgramInbox, alias, { type: "signupsTicked", ticked: true });
  assert.match(on, /up to 5 test accounts with hunter-7@wearehackerone\.com/);
  assert.match(on, /aria-checked="true"/);
  assert.doesNotMatch(on, /Off:/);
});

test("one of several researcher addresses is chosen for a hunt that signs up", () => {
  const [first, second] = ["hunter-7@wearehackerone.com", "hunter-8@wearehackerone.com"];
  const inbox = { mailboxes: ["tester@example.com"], address: first, addresses: [first, second], all_mail: false };
  const loaded = { type: "inboxLoaded", inbox };
  const on = { type: "signupsTicked", ticked: true };
  const choice = { type: "signupAddressChosen", address: second };
  const list = /<select[^>]*aria-label="Sign up with"/;
  assert.doesNotMatch(show(ProgramInbox, loaded), list);
  assert.doesNotMatch(show(ProgramInbox, { type: "inboxLoaded", inbox: { ...inbox, addresses: [first] } }, on), list);
  const chosen = show(ProgramInbox, loaded, on, choice);
  assert.match(chosen, list);
  assert.match(chosen, /up to 5 test accounts with hunter-8@wearehackerone\.com/);
  assert.match(chosen, /<option[^>]*selected=""[^>]*>hunter-8@/);
});

test("the form names the switch that keeps a hunt from signing up", () => {
  const without = (...missing) =>
    show(
      ProgramInbox,
      { type: "signupsTicked", ticked: true },
      { type: "inboxLoaded", inbox: { mailboxes: [], address: "", all_mail: false, missing } },
    );
  const server = /Sign-ups are off on AutoAR(?:&#x27;|')s server: it needs AUTOAR_HUNT_ALLOW_SENSITIVE=1\./;
  const mailbox = /No Gmail can be used/;
  for (const [html, says, not] of [
    [without("server"), server, mailbox],
    [without("mailbox"), mailbox, server],
  ]) {
    assert.match(html, says);
    assert.doesNotMatch(html, not);
    assert.match(html, /aria-checked="false"[^>]* disabled=""/);
  }
  assert.match(without("server", "mailbox"), new RegExp(`${server.source} ${mailbox.source}`));
});

test("the accounts are asked for with the platform, for those the program hands out", async () => {
  const { api } = await import("@/lib/api");
  let asked = "";
  globalThis.fetch = async (url) => {
    asked = url;
    return new Response('{"accounts":[]}');
  };
  await api.huntTestAccounts("h1", "acme");
  assert.equal(asked, "/api/hunt/engine/test-accounts?platform=h1&program=acme");
});

test("the form says that the hunt reads all mail, and only when AutoAR says so", async () => {
  const inbox = { mailboxes: ["tester@example.com"], address: "", all_mail: false };
  const about = (more) => show(ProgramInbox, { type: "inboxLoaded", inbox: { ...inbox, ...more } });
  const all = /reads the mails to them\. It also reads all other mail in these mailboxes\./;
  for (const address of ["", "hunter-7@wearehackerone.com"]) {
    assert.match(about({ address }), /reads the mails to them\.</);
    assert.match(about({ address, all_mail: true }), all);
  }
  const { api } = await import("@/lib/api");
  const answer = { available: true, mailboxes: ["tester@example.com"], address: "" };
  for (const [more, want] of [
    [{ all_mail: true }, true],
    [{ all_mail: false }, false],
    [{}, false],
  ]) {
    globalThis.fetch = async () => new Response(JSON.stringify({ ...answer, ...more }));
    assert.equal((await api.huntInbox("h1", "acme")).all_mail, want);
  }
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
    autoOpenHosts: true,
  };
  const more = { platform: "h1", handle: "acme", targets: [], instructions: "", limits: [], test_account_ids: [2] };
  await api.createTask(task);
  await api.createTask(task, more);
  assert.deepEqual(
    calls.map((call) => call.url),
    ["/hunt/api/tasks", "/api/hunt/engine/tasks"],
  );
  assert.equal(calls[0].body.auto_open_hosts, true);
  assert.deepEqual(calls[1].body, { ...calls[0].body, ...more });
  assert.equal(Object.keys(calls[0].body).length, Object.keys(task).length);
});
