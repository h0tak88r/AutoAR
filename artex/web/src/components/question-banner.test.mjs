import { createElement } from "react";

import { renderToStaticMarkup } from "react-dom/server";

import assert from "node:assert/strict";
import test from "node:test";

const { QuestionList } = await import("@/app/(main)/function/tasks/detail/_components/question-banner");

const show = (key, openSession) =>
  renderToStaticMarkup(
    createElement(QuestionList, { questions: [{ key, text: "Which code did you get?" }], openSession }),
  );

test("a question of a worker is shown with a way to answer it", () => {
  const html = show("intent:9", "");
  assert.match(html, /A worker waits for your answer:/);
  assert.match(html, /Which code did you get\?/);
  assert.match(html, /<button[^>]*>Answer<\/button>/);
});

test("a question leaves the banner where the open session shows it", () => {
  assert.equal(show("intent:9", "intent:9"), "");
  const html = show("main:0", "main:0"); // no session holds what the whole hunt waits for
  assert.match(html, /The hunt waits for your answer:/);
  assert.match(html, /Which code did you get\?/);
  assert.doesNotMatch(html, /<button/);
});

test("without a question there is no banner", () => {
  assert.equal(renderToStaticMarkup(createElement(QuestionList, { questions: [], openSession: "" })), "");
});
