import { initialInterceptPageState, interceptPageReducer } from "./intercept-page.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = initialInterceptPageState) => actions.reduce(interceptPageReducer, state);

const _rule = {
  id: 7,
  name: "no rm",
  enabled: true,
  priority: 5,
  match_target: "tool_input",
  match_type: "regex",
  pattern: "rm -rf",
  action: "ask",
  message: "careful",
  timeout_enabled: false,
  timeout_seconds: 30,
  timeout_action: "allow",
  created_at: "x",
};

test("the scope dialog starts from the loaded tools and toggles one tool at a time", () => {
  const loaded = reduce([
    { type: "scopeOpenChanged", open: true },
    { type: "scopeLoaded", enabledTools: ["Bash", "Read"] },
  ]);
  assert.equal(loaded.scope.open, true);
  assert.deepEqual([...loaded.scope.enabledTools].sort(), ["Bash", "Read"]);
  const off = reduce([{ type: "scopeToolChecked", key: "Read", checked: false }], loaded);
  assert.deepEqual([...off.scope.enabledTools], ["Bash"]);
  assert.equal(reduce([{ type: "scopeToolChecked", key: "Bash", checked: true }], off), off);
});

test("editing a rule fills the form from it; a new rule starts from the defaults", () => {
  const editing = reduce([{ type: "editRuleOpened", rule: _rule }]);
  assert.equal(editing.editor.editing, _rule);
  assert.equal(editing.editor.form.pattern, "rm -rf");
  const fresh = reduce([{ type: "newRuleOpened" }], editing);
  assert.equal(fresh.editor.editing, null);
  assert.equal(fresh.editor.form.pattern, initialInterceptPageState.editor.form.pattern);
});
