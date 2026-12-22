import { createElement } from "react";

import { renderToStaticMarkup } from "react-dom/server";

import assert from "node:assert/strict";
import test from "node:test";

const { QuestionList } = await import("@/app/(main)/function/tasks/detail/_components/question-banner");

test("a question of a worker is shown with a way to answer it", () => {
  const html = renderToStaticMarkup(
    createElement(QuestionList, { questions: [{ key: "intent:9", text: "Which code did you get?" }] }),
  );
  assert.match(html, /A worker waits for your answer:/);
  assert.match(html, /Which code did you get\?/);
  assert.match(html, /<button[^>]*>Answer<\/button>/);
});

test("without a question there is no banner", () => {
  assert.equal(renderToStaticMarkup(createElement(QuestionList, { questions: [] })), "");
});
