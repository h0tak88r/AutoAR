import { createProfileSheetState, profileAffinityModes, profileSheetReducer } from "./profile-sheet.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const form = {
  name: "",
  format: "anthropic",
  model: "",
  baseUrl: "",
  proxy: "",
  apiKey: "",
  rps: "0",
  rpm: "0",
  cw: "0",
  thinkingType: "none",
  effort: "none",
  priority: "0",
  poolExclude: false,
  streaming: true,
  maxTokens: "0",
  maxTokensField: "none",
  ...profileAffinityModes(),
  sessionHeaderKey: "",
  userAgent: "",
  customHeaders: "",
  clearCustomHeaders: false,
  retry: {},
};
const initial = createProfileSheetState(form, "");
const reduce = (actions, state = initial) => actions.reduce(profileSheetReducer, state);

test("custom headers: typing cancels clear; ticking clear empties the typed headers", () => {
  const cleared = reduce([
    { type: "customHeadersChanged", customHeaders: "A: b" },
    { type: "clearCustomHeadersChanged", clear: true },
  ]);
  assert.equal(cleared.form.customHeaders, "");
  assert.equal(cleared.form.clearCustomHeaders, true);
  const typed = reduce([{ type: "customHeadersChanged", customHeaders: "C: d" }], cleared);
  assert.equal(typed.form.clearCustomHeaders, false);
  const unticked = reduce(
    [
      { type: "customHeadersChanged", customHeaders: "E: f" },
      { type: "clearCustomHeadersChanged", clear: false },
    ],
    cleared,
  );
  assert.equal(unticked.form.customHeaders, "E: f");
});

test("model picker: loading clears the list and filter, closing clears the filter, picking sets the model", () => {
  const loaded = reduce([
    { type: "modelsLoadStarted" },
    { type: "modelsLoaded", models: ["a", "b"] },
    { type: "modelQueryChanged", query: "a" },
  ]);
  assert.deepEqual(loaded.models, { items: ["a", "b"], open: true, query: "a" });
  const restarted = reduce([{ type: "modelsLoadStarted" }], loaded);
  assert.deepEqual(restarted.models.items, []);
  assert.equal(restarted.models.query, "");
  assert.equal(reduce([{ type: "modelsOpenChanged", open: false }], loaded).models.query, "");
  assert.equal(reduce([{ type: "modelsOpenChanged", open: true }], loaded).models.query, "a");
  const picked = reduce([{ type: "modelPicked", model: "b" }], loaded);
  assert.equal(picked.form.model, "b");
  assert.equal(picked.models.open, false);
});

test("opened replaces the form and drops the model list", () => {
  const busy = reduce([
    { type: "modelsLoaded", models: ["x"] },
    { type: "formFieldChanged", patch: { name: "old" } },
  ]);
  const s = reduce([{ type: "opened", form: { ...form, name: "new" }, keyHint: "sk-…1234" }], busy);
  assert.equal(s.form.name, "new");
  assert.equal(s.keyHint, "sk-…1234");
  assert.deepEqual(s.models, { items: [], open: false, query: "" });
});

test("affinity changes preserve output caps and reopening resets all policy modes", () => {
  const configured = { ...form, maxTokens: "32768", maxTokensField: "max_completion_tokens" };
  const edited = reduce([
    { type: "opened", form: configured, keyHint: "" },
    { type: "formFieldChanged", patch: { sessionHeaderMode: "custom", sessionHeaderKey: "x-session-id" } },
    { type: "formFieldChanged", patch: { sessionRecoveryMode: "off", promptCacheKeyMode: "session" } },
  ]);
  assert.equal(edited.form.sessionHeaderMode, "custom");
  assert.equal(edited.form.sessionHeaderKey, "x-session-id");
  assert.equal(edited.form.sessionRecoveryMode, "off");
  assert.equal(edited.form.promptCacheKeyMode, "session");
  assert.equal(edited.form.maxTokens, "32768");
  assert.equal(edited.form.maxTokensField, "max_completion_tokens");
  const reopened = reduce([{ type: "opened", form: { ...form }, keyHint: "new" }], edited);
  assert.equal(reopened.form.sessionHeaderMode, "off");
  assert.equal(reopened.form.sessionRecoveryMode, "off");
  assert.equal(reopened.form.promptCacheKeyMode, "off");
  assert.equal(reopened.form.sessionHeaderKey, "");
});

test("affinity requires opt-in for new and legacy profiles and preserves explicit modes", () => {
  const off = { sessionHeaderMode: "off", sessionRecoveryMode: "off", promptCacheKeyMode: "off" };
  for (const profile of [undefined, null, {}, { session_header_key: " " }]) {
    assert.deepEqual(profileAffinityModes(profile), off);
  }
  assert.deepEqual(profileAffinityModes({ session_header_key: "X-Legacy" }), { ...off, sessionHeaderMode: "custom" });
  assert.deepEqual(profileAffinityModes({ session_header_key: "X-Legacy", session_header_mode: "off" }), off);
  assert.deepEqual(profileAffinityModes({ prompt_cache_key_mode: "session" }), {
    ...off,
    promptCacheKeyMode: "session",
  });
  assert.deepEqual(
    profileAffinityModes({ session_header_mode: "auto", session_recovery_mode: "auto", prompt_cache_key_mode: "auto" }),
    { sessionHeaderMode: "auto", sessionRecoveryMode: "auto", promptCacheKeyMode: "auto" },
  );
});
