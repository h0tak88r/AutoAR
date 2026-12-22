import { agentEditorReducer, createAgentEditorState } from "./agent-editor.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = createAgentEditorState()) => actions.reduce(agentEditorReducer, state);

const v1 = { version: 1, template_text: "old", note: "", ts: "" };
const v2 = { version: 2, template_text: "new", note: "", ts: "" };

const detail = (prompt, max_turns, wrapup_prompt = "") => ({ prompt, agent: { max_turns }, wrapup_prompt });

test("agentLoaded fills the form, falling back on missing fields", () => {
  const s = reduce([
    {
      type: "agentLoaded",
      detail: {
        prompt: "hello",
        agent: { max_turns: 7, llm_profile_id: 3, web_search: true },
        versions: null,
        variables: null,
        visibility: { mcp: [1], skill: null },
        wrapup_max_turns: 2,
        task_timeout_wrapup_supported: true,
      },
    },
  ]);
  assert.equal(s.form.prompt, "hello");
  assert.equal(s.form.maxTurns, "7");
  assert.equal(s.form.runSecs, "600");
  assert.equal(s.form.llmProfileId, "3");
  assert.equal(s.form.webSearch, true);
  assert.equal(s.form.interactiveShell, false);
  assert.equal(s.form.wrapupTurns, "2");
  assert.equal(s.form.ttTurns, "0");
});

test("a later response keeps the draft and refreshes the untouched fields", () => {
  const s = reduce([
    { type: "agentLoaded", detail: detail("v1", 1) },
    { type: "formFieldChanged", patch: { prompt: "draft" } },
    { type: "agentLoaded", detail: detail("v3", 3) },
  ]);
  assert.equal(s.form.prompt, "draft");
  assert.equal(s.form.maxTurns, "3");
});

test("an untouched form follows every newer revision", () => {
  const s = reduce([
    { type: "agentLoaded", detail: detail("v1", 1) },
    { type: "agentLoaded", detail: detail("v3", 3) },
  ]);
  assert.equal(s.form.prompt, "v3");
  assert.equal(reduce([{ type: "agentLoaded", detail: detail("v3", 3) }], s), s);
});

test("saving one section keeps unsaved edits in another and takes the server's version of the saved one", () => {
  const s = reduce([
    { type: "agentLoaded", detail: detail("v1", 1) },
    { type: "formFieldChanged", patch: { prompt: "draft", maxTurns: "5.0" } },
    { type: "formSubmitted", submitted: { maxTurns: "5.0" } },
    { type: "agentLoaded", detail: detail("v1", 5) },
  ]);
  assert.equal(s.form.maxTurns, "5");
  assert.equal(s.form.prompt, "draft");
});

test("text typed while a save is running survives the read-back", () => {
  const s = reduce([
    { type: "agentLoaded", detail: detail("v1", 1) },
    { type: "formFieldChanged", patch: { prompt: "v2 and more" } },
    { type: "formSubmitted", submitted: { prompt: "v2" } },
    { type: "agentLoaded", detail: detail("v2", 1) },
  ]);
  assert.equal(s.form.prompt, "v2 and more");
});

test("viewed version can be compared or loaded into the editor", () => {
  const viewing = reduce([
    { type: "versionDialogsChanged", patch: { viewing: v1 } },
    { type: "versionDialogsChanged", patch: { diffing: v2 } },
  ]);
  const compared = reduce([{ type: "viewedVersionCompared" }], viewing);
  assert.deepEqual(compared.versionDialogs, { viewing: null, diffing: v1 });
  const loaded = reduce([{ type: "viewedVersionLoaded" }], viewing);
  assert.equal(loaded.form.prompt, "old");
  assert.deepEqual(loaded.versionDialogs, { viewing: null, diffing: v2 });
});

test("a form opened on cached data follows the first read", () => {
  const s = createAgentEditorState(detail("cached", 3));
  assert.equal(s.form.prompt, "cached");
  assert.equal(reduce([{ type: "agentLoaded", detail: detail("new", 3) }], s).form.prompt, "new");
});

test("an agent re-created under the same key starts without the old draft", () => {
  const agent = (id) => ({ prompt: "v1", agent: { id, interactive_shell: false } });
  const edit = { type: "formFieldChanged", patch: { prompt: "draft", interactiveShell: true } };
  const draft = reduce([{ type: "agentLoaded", detail: agent("1") }, edit]);
  assert.equal(reduce([{ type: "agentLoaded", detail: agent("1") }], draft).form.prompt, "draft");
  const replaced = reduce([{ type: "agentLoaded", detail: agent("2") }], draft);
  assert.equal(replaced.form.prompt, "v1");
  assert.equal(replaced.form.interactiveShell, false);
});
