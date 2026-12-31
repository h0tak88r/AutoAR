import {
  initialTaskTemplateControlsState,
  taskTemplateControlsReducer,
  templateApplyNeedsConfirm,
} from "./task-template-controls.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const tpl = (id, name = `t${id}`) => ({ id, name });
const reduce = (actions, state = initialTaskTemplateControlsState) =>
  actions.reduce(taskTemplateControlsReducer, state);

test("upsert moves the template to the top; remove drops it", () => {
  let s = reduce([{ type: "list/loaded", items: [tpl(1), tpl(2), tpl(3)] }]);
  s = taskTemplateControlsReducer(s, { type: "templateUpserted", template: tpl(3, "new") });
  assert.deepEqual(
    s.templates.items.map((x) => x.name),
    ["new", "t1", "t2"],
  );
  s = taskTemplateControlsReducer(s, { type: "templateRemoved", id: 1 });
  assert.deepEqual(
    s.templates.items.map((x) => x.id),
    [3, 2],
  );
});

test("dismissing the overwrite confirmation restores the combobox text", () => {
  const s = reduce([
    { type: "inputValueChanged", value: "t2" },
    { type: "confirmRequested", template: tpl(2) },
    { type: "confirmDismissed", inputValue: "t1" },
  ]);
  assert.deepEqual(s.picker, { inputValue: "t1", pending: null });
});

test("applying a template over entered rules or category needs confirmation", () => {
  // A built-in template: text, no category, no task-level rules.
  const builtin = {
    id: 1,
    name: "Web application baseline",
    description: "d",
    goal: "g",
    category_id: null,
    intercept_rules: [],
  };
  const rule = { action: "allow", kind: "domain", pattern: "example.com", note: "", enabled: true };
  // Rules alone (empty text fields) must not be dropped silently.
  assert.equal(templateApplyNeedsConfirm({ description: "", goal: "", interceptRules: [rule] }, builtin), true);
  assert.equal(templateApplyNeedsConfirm({ description: "", goal: "", categoryID: 3 }, builtin), true);
  assert.equal(templateApplyNeedsConfirm({ description: "mine", goal: "" }, builtin), true);
  // Nothing entered, or the form already matches the template: no prompt.
  assert.equal(templateApplyNeedsConfirm({ description: "", goal: "", interceptRules: [] }, builtin), false);
  assert.equal(templateApplyNeedsConfirm({ description: "d", goal: "g", interceptRules: [] }, builtin), false);
  const withRule = { ...builtin, intercept_rules: [rule] };
  assert.equal(templateApplyNeedsConfirm({ description: "d", goal: "g", interceptRules: [rule] }, withRule), false);
  // The API returns saved rules with `enabled` first while the editor builds
  // them with `enabled` last; equal values must not prompt just because the
  // property order differs, but a differing field still must.
  const apiRule = { enabled: true, note: "", pattern: "example.com", kind: "domain", action: "allow" };
  const savedFromForm = { ...builtin, intercept_rules: [apiRule] };
  assert.equal(
    templateApplyNeedsConfirm({ description: "d", goal: "g", interceptRules: [rule] }, savedFromForm),
    false,
  );
  const disabledSaved = { ...builtin, intercept_rules: [{ ...apiRule, enabled: false }] };
  assert.equal(templateApplyNeedsConfirm({ description: "d", goal: "g", interceptRules: [rule] }, disabledSaved), true);
});
