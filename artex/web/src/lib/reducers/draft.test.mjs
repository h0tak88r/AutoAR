import { rebaseDraft } from "./draft.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("untouched fields move to the newer values, edited ones stay", () => {
  const base = { prompt: "v1", turns: "1", tags: ["a"] };
  const draft = { prompt: "mine", turns: "1", tags: ["a"] };
  assert.deepEqual(rebaseDraft(draft, base, { prompt: "v3", turns: "3", tags: ["b"] }), {
    prompt: "mine",
    turns: "3",
    tags: ["b"],
  });
});

test("an unchanged read keeps the same draft object", () => {
  const draft = { prompt: "v1", tags: ["a"] };
  assert.equal(rebaseDraft(draft, { prompt: "v1", tags: ["a"] }, { prompt: "v1", tags: ["a"] }), draft);
});
