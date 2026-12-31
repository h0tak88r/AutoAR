import { createElement } from "react";

import { renderToStaticMarkup } from "react-dom/server";

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const { QuestionList } = await import("@/app/(main)/function/tasks/detail/_components/question-banner");
const { askWorkingAgents, useQuestionStore } = await import("@/hooks/use-working-agents");
const { api } = await import("@/lib/api");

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
  assert.match(html, /The AutoAi run waits for your answer:/);
  assert.match(html, /Which code did you get\?/);
  assert.doesNotMatch(html, /<button/);
});

test("without a question there is no banner", () => {
  assert.equal(renderToStaticMarkup(createElement(QuestionList, { questions: [], openSession: "" })), "");
});

// The strip of agents says "See the top of the page" as soon as it knows of a question. The band
// there asks less often, so it has to take what the strip was told.
test("the band and the strip of agents show the same answer", async (t) => {
  const question = { key: "intent:9", text: "Which code did you get?" };
  t.mock.method(api, "workingAgents", async (task) => ({
    agents: [],
    status: "running",
    ...(task === "7" && { questions: [{ ...question }] }),
  }));
  assert.deepEqual((await askWorkingAgents("7")).questions, [question]);
  await askWorkingAgents("8"); // an answer about another hunt changes nothing here
  const shown = useQuestionStore.getState()["7"];
  assert.deepEqual(shown, [question]);
  await askWorkingAgents("7");
  assert.equal(useQuestionStore.getState()["7"], shown, "the same questions must not draw the page again");

  const read = (file) => readFileSync(new URL(`../app/(main)/function/tasks/detail/${file}`, import.meta.url), "utf8");
  for (const file of ["_components/question-banner.tsx", "_tabs/graph-tab.tsx"]) {
    assert.match(read(file), /const questions = useOpenQuestions\(taskId\);/, file);
    assert.doesNotMatch(read(file), /api\s*\.workingAgents/, file);
  }
});
