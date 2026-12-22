import { initialTaskTemplateManagerState, taskTemplateManagerReducer } from "./task-template-manager.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const tpl = (id) => ({ id, name: `t${id}`, description: "d", goal: "g", category_id: 2, intercept_rules: [] });
const reduce = (actions, state = initialTaskTemplateManagerState) => actions.reduce(taskTemplateManagerReducer, state);

test("opening without a seed edits the first template, or a blank one", () => {
  let s = reduce([{ type: "managerOpened", seed: null, templates: [tpl(7), tpl(8)] }]);
  assert.deepEqual([s.editor.selectedID, s.editor.draft.name, s.editor.draft.categoryID], [7, "t7", 2]);
  s = reduce([{ type: "managerOpened", seed: null, templates: [] }]);
  assert.deepEqual([s.editor.selectedID, s.editor.draft.name], [null, ""]);
});

test("deleting moves to another template from the old list and closes the confirmation", () => {
  let s = reduce([
    { type: "templateSelected", template: tpl(1) },
    { type: "deleteOpenChanged", open: true },
    { type: "templateDeleted", id: 1, templates: [tpl(1), tpl(2)] },
  ]);
  assert.deepEqual([s.editor.selectedID, s.deleteOpen], [2, false]);
  s = reduce([{ type: "templateDeleted", id: 1, templates: [tpl(1)] }]);
  assert.equal(s.editor.selectedID, null);
});

test("an update refreshes the draft but keeps the selection", () => {
  const before = reduce([{ type: "templateSelected", template: tpl(3) }]);
  const s = reduce(
    [{ type: "templateUpdated", template: { ...tpl(3), name: "renamed" }, submitted: before.editor }],
    before,
  );
  assert.deepEqual([s.editor.selectedID, s.editor.draft.name], [3, "renamed"]);
});

for (const type of ["templateCreated", "templateUpdated"]) {
  test(`${type} cannot overwrite a draft edited or selected during the request`, () => {
    const before = reduce([{ type: "templateSelected", template: tpl(3) }]);
    for (const action of [
      { type: "draftChanged", patch: { name: "newer edit" } },
      { type: "newStarted" },
      { type: "templateSelected", template: tpl(4) },
    ]) {
      const changed = reduce([action], before);
      assert.equal(reduce([{ type, template: tpl(3), submitted: before.editor }], changed), changed);
    }
  });
}

test("successful creation selects the saved template if its draft is still current", () => {
  const before = reduce([{ type: "newStarted" }, { type: "draftChanged", patch: { name: "t3" } }]);
  const after = reduce([{ type: "templateCreated", template: tpl(3), submitted: before.editor }], before);
  assert.equal(after.editor.selectedID, 3);
});

test("a template keeps its program, and one saved from the form gets the form's", () => {
  const program = { platform: "h1", handle: "acme", name: "Acme" };
  let s = reduce([{ type: "templateSelected", template: { ...tpl(1), program } }]);
  assert.deepEqual(s.editor.draft.program, program);
  assert.equal(reduce([{ type: "templateSelected", template: tpl(2) }], s).editor.draft.program, null);
  const seed = { description: "", goal: "g", categoryID: null, interceptRules: [], program };
  s = reduce([{ type: "managerOpened", seed, templates: [tpl(1)] }]);
  assert.deepEqual(s.editor, { selectedID: null, draft: { name: "", ...seed } });
});
