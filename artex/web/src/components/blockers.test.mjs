import { createElement } from "react";

import { renderToStaticMarkup } from "react-dom/server";

import assert from "node:assert/strict";
import test from "node:test";

const { Blockers } = await import("@/app/(main)/function/tasks/detail/_components/blockers");
const { QuestionList } = await import("@/app/(main)/function/tasks/detail/_components/question-banner");

const since = "2026-11-14T03:00:00Z";
const question = { id: "7", kind: "question", text: "Which code arrived?", since, intent_id: "7", intent: "Sign in" };
const failed = { id: "8", kind: "failed", text: "llm_quota_exhausted", since, intent_id: "8", intent: "Read orders" };
const fact = { id: "12", kind: "fact", text: "No paid order", needs: "one paid order", since, intent_id: "9" };

const show = (blockers, standsStill = false) =>
  renderToStaticMarkup(
    createElement(Blockers, {
      taskId: "3",
      blockers,
      standsStill,
      now: Date.parse(since) + 7_200_000,
      onChanged: () => Promise.resolve(),
      onShow: () => undefined,
    }),
  );
const buttons = (html) =>
  [...html.matchAll(/<button([^>]*)>(.*?)<\/button>/g)].map(([, attributes, label]) => [
    label.replace(/<[^>]*>|<!--.*?-->/g, "").trim(),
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
