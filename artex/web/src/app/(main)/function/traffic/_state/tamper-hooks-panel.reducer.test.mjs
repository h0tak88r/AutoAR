import { initialTamperHooksPanelState, tamperHooksPanelReducer } from "./tamper-hooks-panel.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const rest = {
  phase: "request",
  methods: "",
  urlRegex: "",
  headers: "",
  bodyRegex: "",
  status: "",
  respHeaders: "",
  respBodyRegex: "",
};
const base = { ...rest, name: "n1", priority: "1", host: "a.test", source: "v1" };
const next = { ...rest, name: "n2", priority: "2", host: "*", source: "v2" };
const reduce = (...actions) =>
  actions.reduce(tamperHooksPanelReducer, { ...initialTamperHooksPanelState, editor: base }).editor;
const edit = (patch) => ({ type: "editorFieldsChanged", patch });
const read = (from, to) => ({ type: "editorRebased", base: from, next: to });

test("an edited hook keeps its own source and matchers together", () => {
  const { definitionEdited, ...mine } = reduce(
    edit({ source: "v2" }),
    read(base, next),
    read(next, { ...next, source: "v3" }),
  );
  assert.equal(definitionEdited, true);
  assert.deepEqual(mine, { ...next, host: "a.test", source: "v2" });
  assert.deepEqual(reduce(edit({ name: "mine" }), read(base, next)), {
    ...next,
    name: "mine",
    definitionEdited: undefined,
  });
});
