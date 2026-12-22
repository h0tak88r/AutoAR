import { agentTriggersTabReducer, initialAgentTriggersTabState } from "./agent-triggers-tab.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = initialAgentTriggersTabState) => actions.reduce(agentTriggersTabReducer, state);

const trigger = {
  id: 9,
  enabled: false,
  interval_sec: 0,
  on_finding: true,
  on_goal_met: false,
  on_task_timeout: false,
  on_tool_call: true,
  on_task_create: false,
  interval_message: "",
  finding_message: "found",
  goal_message: "",
  task_timeout_message: "",
  tool_call_message: "called",
  task_create_message: "",
  tool_names: null,
};

test("editing a trigger fills the form and reset returns to create mode", () => {
  const s = reduce([{ type: "editStarted", trigger }]);
  assert.equal(s.editor.editingId, 9);
  assert.deepEqual(s.editor.form.toolNames, []);
  assert.equal(reduce([{ type: "formReset" }], s).editor.editingId, null);
});

test("typed max concurrency is kept until cleared", () => {
  const s = reduce([{ type: "maxParallelChanged", draft: "12" }]);
  assert.equal(s.maxParallelDraft, "12");
  assert.equal(agentTriggersTabReducer(s, { type: "maxParallelChanged", draft: "12" }), s);
  assert.equal(reduce([{ type: "maxParallelChanged", draft: null }], s).maxParallelDraft, null);
});
