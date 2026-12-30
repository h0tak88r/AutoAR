import { catalogNeedsBaseUrl, MODEL_CATALOG, profileWindow, suggestedBaseUrlFor } from "./model-catalog.ts";
import {
  createProfileSheetState,
  profileAffinityModes,
  profileSheetReducer,
  profileTimeoutConfirmed,
  profileTimeoutInput,
  profileTimeoutSaveStatus,
  profileTimeoutUpdate,
} from "./profile-sheet.reducer.ts";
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
  contextMode: "detect",
  thinkingType: "__unset__",
  effort: "__unset__",
  priority: "0",
  poolExclude: false,
  streaming: true,
  maxTokens: "0",
  maxTokensField: "__unset__",
  requestTimeout: "0",
  ...profileAffinityModes(),
  sessionHeaderKey: "",
  userAgent: "",
  customHeaders: "",
  clearCustomHeaders: false,
  retry: {},
};
const initial = createProfileSheetState(form, "");
const reduce = (actions, state = initial) => actions.reduce(profileSheetReducer, state);

const preset = MODEL_CATALOG.find((p) => p.id === "deepseek-v4-pro");
const pick = { type: "catalogPicked", isNew: true, preset };
const loaded = {
  type: "modelsLoaded",
  models: [preset.id],
  limits: { [preset.id]: { context_window: 65536, max_output_tokens: 8192 } },
  silent: true,
};

test("catalog IDs are unique, versioned choices with no baked endpoints", () => {
  assert.equal(new Set(MODEL_CATALOG.map((m) => m.id)).size, 15);
  for (const model of MODEL_CATALOG) {
    const state = reduce([{ ...pick, preset: model }]);
    assert.equal(state.form.model, model.id);
    assert.equal(state.form.baseUrl, "");
    assert.equal(state.form.apiKey, "");
    assert.equal(state.form.maxTokens, "0");
    assert.equal(profileWindow(state.form).cw, String(model.contextK));
    assert.ok(model.contextK > 0 && model.contextK <= 1000);
  }
});

test("detected context wins over a preset, rounds down, and never changes the output cap", () => {
  const state = reduce([pick, loaded]);
  assert.equal(state.models.open, false);
  assert.equal(state.form.compatPreset, true);
  assert.equal(profileWindow(state.form).cw, "65");
  assert.equal(profileWindow(state.form).maxOutput, 8192);
  assert.equal(state.form.maxTokens, "0");
  assert.equal(profileWindow({ ...state.form, limits: { context_window: 1048576 } }).cw, "1000");
  assert.equal(profileWindow({ ...state.form, limits: { context_window: 512 } }).cw, "0");
});

test("saved profiles and manual edits including zero are never silently resized", () => {
  for (const cw of ["0", "96"]) {
    const saved = { ...form, contextMode: "manual", cw, format: "openai", model: preset.id };
    const edit = reduce([{ type: "opened", form: saved, keyHint: "masked" }, { ...pick, isNew: false }, loaded]);
    assert.equal(profileWindow(edit.form).cw, cw);
    assert.equal(edit.keyHint, "masked");
    const manual = reduce([pick, { type: "formFieldChanged", patch: { cw } }, loaded]);
    assert.equal(profileWindow(manual.form).cw, cw);
    const accepted = reduce([{ type: "useSuggestedContext" }], manual);
    assert.equal(profileWindow(accepted.form).cw, "65");
  }
});

test("catalog selection leaves an existing key, format and route alone", () => {
  for (const patch of [{ apiKey: "fixture" }, { baseUrl: "https://example.test" }, { format: "ollama" }]) {
    const current = reduce([{ type: "formFieldChanged", patch }]);
    const next = reduce([pick], current);
    assert.equal(catalogNeedsBaseUrl(next.form), patch.format !== "ollama");
    for (const field of ["format", "apiKey", "baseUrl"]) assert.equal(next.form[field], current.form[field]);
  }
});

test("compatible catalog presets offer an optional official base URL only when baseUrl is empty", () => {
  for (const model of MODEL_CATALOG) {
    const state = reduce([{ ...pick, preset: model }]);
    assert.equal(state.form.baseUrl, "");
    const suggested = suggestedBaseUrlFor(state.form);
    if (model.format === "compatible") {
      assert.ok(suggested?.startsWith("https://"), `missing suggestedBaseUrl for ${model.id}`);
      const applied = reduce([{ type: "formFieldChanged", patch: { baseUrl: suggested } }], state);
      assert.equal(applied.form.baseUrl, suggested);
      assert.equal(suggestedBaseUrlFor(applied.form), undefined);
    } else {
      assert.equal(suggested, undefined);
    }
  }
  const deepseek = reduce([pick]);
  assert.equal(suggestedBaseUrlFor(deepseek.form), "https://api.deepseek.com/v1");
  for (const format of ["ollama", "bedrock-gateway", "anthropic", "openai-responses"]) {
    const switched = reduce([{ type: "formFieldChanged", patch: { format } }], deepseek);
    assert.equal(suggestedBaseUrlFor(switched.form), undefined);
  }
});

test("local and Bedrock deployments only use a public context when explicitly accepted", () => {
  for (const format of ["ollama", "bedrock-gateway"]) {
    const change = { type: "formFieldChanged", patch: { format } };
    for (const state of [reduce([pick, change]), reduce([change, pick])]) {
      assert.equal(state.form.format, format);
      assert.equal(profileWindow(state.form).cw, "0");
      const accepted = reduce([{ type: "useSuggestedContext" }], state);
      assert.equal(profileWindow(accepted.form).cw, "1000");
    }
  }
});

test("reselecting the same ID in a metadata-free list keeps an accepted catalog window", () => {
  const state = reduce([
    pick,
    { type: "formFieldChanged", patch: { cw: "32" } },
    { type: "useSuggestedContext" },
    { type: "modelsLoaded", models: [preset.id] },
    { type: "modelPicked", model: preset.id },
  ]);
  assert.equal(profileWindow(state.form).cw, "1000");
  assert.equal(catalogNeedsBaseUrl(state.form), true);
});

test("model-list metadata belongs to the exact model and endpoint", () => {
  const state = reduce([loaded, { type: "modelPicked", model: preset.id }]);
  assert.equal(profileWindow(state.form).cw, "65");
  for (const patch of [{ baseUrl: "other" }, { apiKey: "other" }, { proxy: "other" }, { format: "openai" }]) {
    const changed = reduce([{ type: "formFieldChanged", patch }], state);
    assert.equal(changed.form.limits, undefined);
    assert.deepEqual(changed.models.items, []);
    assert.equal(profileWindow(changed.form).cw, "0");
  }
  const typed = reduce([{ type: "formFieldChanged", patch: { model: `gateway/${preset.id}` } }], state);
  assert.equal(profileWindow(typed.form).cw, "0");
  assert.equal(profileWindow(typed.form).suggestedK, undefined);
});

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
  const configured = { ...form, maxTokens: "32768", maxTokensField: "max_completion_tokens", requestTimeout: "300" };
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
  assert.equal(edited.form.requestTimeout, "300");
  const reopened = reduce([{ type: "opened", form: { ...form }, keyHint: "new" }], edited);
  assert.equal(reopened.form.sessionHeaderMode, "off");
  assert.equal(reopened.form.sessionRecoveryMode, "off");
  assert.equal(reopened.form.promptCacheKeyMode, "off");
  assert.equal(reopened.form.sessionHeaderKey, "");
});

test("new and existing profiles inherit both server timeouts unless overridden", () => {
  assert.equal(profileTimeoutInput(null), "0");
  assert.equal(profileTimeoutInput({}), "0");
  assert.equal(profileTimeoutInput({ request_timeout_seconds: 0 }), "0");
  assert.equal(profileTimeoutInput({ request_timeout_seconds: -1 }), "-1");
  assert.equal(profileTimeoutInput({ request_timeout_seconds: 600 }), "600");
});

test("saving other fields leaves a concurrent timeout change intact", () => {
  const opened = { request_timeout_seconds: 600 };
  assert.equal(profileTimeoutUpdate(opened, 600), undefined);
  assert.equal(profileTimeoutUpdate({}, 0), undefined);
  assert.equal(profileTimeoutUpdate(opened, 0), 0);
  assert.equal(profileTimeoutUpdate(opened, -1), -1);
  assert.equal(profileTimeoutUpdate({ request_timeout_seconds: -1 }, 600), 600);
  assert.equal(profileTimeoutUpdate(null, 600), 600);
});

test("a timeout needs confirmation only when explicitly submitted", () => {
  assert.equal(profileTimeoutConfirmed(undefined, 90), true);
  assert.equal(profileTimeoutConfirmed(0, undefined), false);
  assert.equal(profileTimeoutConfirmed(600, undefined), false);
  assert.equal(profileTimeoutConfirmed(600, 90), false);
  assert.equal(profileTimeoutConfirmed(-1, -1), true);
  assert.equal(profileTimeoutConfirmed(600, 600), true);
});

test("a saved timeout can differ from a tested draft when another editor updated it", () => {
  assert.equal(profileTimeoutSaveStatus(600, undefined, 90), "changed");
  assert.equal(profileTimeoutSaveStatus(-1, undefined, 0), "changed");
  assert.equal(profileTimeoutSaveStatus(600, undefined, 600), "saved");
  assert.equal(profileTimeoutSaveStatus(600, 600, undefined), "unconfirmed");
  assert.equal(profileTimeoutSaveStatus(0, 0, 90), "unconfirmed");
});

test("mock tests confirm the draft without overwriting the saved timeout", async () => {
  const { mockHandle } = await import("@/lib/mock/handler");
  const post = (path, body) => mockHandle("POST", path, JSON.stringify(body));
  const saved = await post("/llm/profiles", { id: 1, request_timeout_seconds: 600 });
  assert.equal(saved.active_profile_reload, "applied");
  assert.equal((await post("/llm/profiles/reload", {})).active_profile_reload, "applied");
  assert.equal(saved.request_timeout_seconds, 600);
  const draft = await post("/llm/test", { profile_id: 1, request_timeout_seconds: -1 });
  assert.equal(draft.request_timeout_seconds, -1);
  const { profiles } = await mockHandle("GET", "/llm/profiles");
  assert.equal(profiles.find((p) => p.id === "1").request_timeout_seconds, 600);
  assert.equal((await post("/llm/profiles", { id: 1 })).request_timeout_seconds, 600);
  assert.equal((await post("/llm/test", { profile_id: 1 })).request_timeout_seconds, 600);
  assert.equal((await post("/llm/profiles", { id: 1, request_timeout_seconds: 0 })).request_timeout_seconds, 0);
  assert.equal((await post("/llm/profiles", {})).request_timeout_seconds, 0);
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
