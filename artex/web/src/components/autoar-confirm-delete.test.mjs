import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const { confirmDelete, useQuestion } = await import("@/components/autoar-confirm-delete");
globalThis.document = { activeElement: null };

test("nothing is deleted until a person says so", async () => {
  const refused = confirmDelete("Block metadata");
  assert.deepEqual([useQuestion.getState().open, useQuestion.getState().name], [true, "Block metadata"]);
  useQuestion.getState().answer(false);
  assert.equal(await refused, false);
  assert.equal(useQuestion.getState().open, false);

  const agreed = confirmDelete("Block metadata");
  useQuestion.getState().answer(true);
  assert.equal(await agreed, true);
});

test("a second question answers the first with no", async () => {
  const first = confirmDelete("one");
  const second = confirmDelete("two");
  assert.equal(await first, false);
  assert.equal(useQuestion.getState().name, "two");
  useQuestion.getState().answer(true);
  assert.equal(await second, true);
});

// The bins that have no dialog of their own: the function that deletes asks first.
const main = "../app/(main)/";
for (const [file, call] of [
  [`${main}system/intercept/rules/page.tsx`, "api.deleteInterceptRule("],
  [`${main}system/intercept/assets/page.tsx`, "api.deleteAssetInterceptRule("],
  [`${main}function/tasks/detail/_tabs/overview-tab.tsx`, "api.deleteTaskInterceptRule("],
  [`${main}function/tasks/detail/_tabs/overview-tab.tsx`, "api.deleteConstraint("],
  [`${main}function/tasks/detail/_tabs/overview-tab.tsx`, "api.deleteTaskScope("],
  [`${main}function/tasks/detail/_tabs/overview-tab.tsx`, "api.deleteGoal("],
  [`${main}function/tasks/detail/_tabs/credentials-tab.tsx`, "api.deleteTaskCredential("],
  [`${main}system/notify/page.tsx`, "api.notifyDeleteChannel("],
  [`${main}system/llm/page.tsx`, "api.deleteLLMProfile("],
  [`${main}system/tools/page.tsx`, "api.deleteCustomTool("],
  [`${main}system/mcp/page.tsx`, "api.deleteMcpServer("],
  ["./agent-editor.tsx", "api.deleteTrigger("],
]) {
  test(`${call}…) is asked about first`, () => {
    const before = readFileSync(new URL(file, import.meta.url), "utf8").split(call);
    assert.equal(before.length, 2, `${call} is called ${before.length - 1} times in ${file}`);
    const start = Math.max(before[0].lastIndexOf("async function "), before[0].lastIndexOf(" = async ("));
    assert.match(before[0].slice(start), /if \(.*!\(await confirmDelete\(.*\)\)\) return;\n/);
  });
}
