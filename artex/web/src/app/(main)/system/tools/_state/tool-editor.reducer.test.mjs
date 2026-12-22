import { createToolEditorState, toolEditorReducer } from "./tool-editor.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const tool = (description, agents) => ({ key: "x", description, agents, enabled: true });

test("a newer read updates untouched fields and keeps edits", () => {
  let s = createToolEditorState(tool("v1", ["a"]), []);
  s = toolEditorReducer(s, { type: "formFieldChanged", patch: { description: "mine" } });
  s = toolEditorReducer(s, { type: "toolLoaded", tool: tool("v3", ["a", "b"]), rows: [] });
  assert.equal(s.form.description, "mine");
  assert.deepEqual(s.form.bound, ["a", "b"]);
});
