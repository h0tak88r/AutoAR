import {
  initialSystemSettingsPageState,
  showSandboxGlobalProxyWarning,
  systemSettingsPageReducer,
} from "./system-settings-page.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = initialSystemSettingsPageState) => actions.reduce(systemSettingsPageReducer, state);

const settings = {
  traffic_capture: true,
  agent_traffic_binding: false,
  web_search_enabled: true,
  web_search_backend: "tavily",
  brave_key_set: false,
  tavily_key_set: true,
  keenable_key_set: false,
  web_search_proxy: "http://proxy:8080",
  global_proxy: "",
  workers: 5,
  constraints_inject_planner: false,
};

test("traffic retention days round-trip through settings and edits", () => {
  const loaded = reduce([{ type: "settingsLoaded", settings: { ...settings, traffic_retention_days: 30 } }]);
  assert.equal(loaded.trafficRetention, "30");
  assert.equal(reduce([{ type: "settingsLoaded", settings }]).trafficRetention, "0");
  assert.equal(reduce([{ type: "retentionChanged", value: "7" }], loaded).trafficRetention, "7");
});

test("settingsLoaded keeps typed keys and returns the same state when nothing changed", () => {
  const typed = reduce([
    { type: "settingsLoaded", settings },
    { type: "apiKeyInputChanged", provider: "brave", input: "secret" },
  ]);
  const again = systemSettingsPageReducer(typed, { type: "settingsLoaded", settings });
  assert.equal(again, typed);
  assert.equal(again.apiKeys.brave.input, "secret");
});

test("apiKeySaved applies settings and clears only that provider's input", () => {
  const s = reduce([
    { type: "apiKeyInputChanged", provider: "brave", input: "b" },
    { type: "apiKeyInputChanged", provider: "keenable", input: "k" },
    { type: "apiKeySaved", provider: "brave", settings: { ...settings, brave_key_set: true } },
  ]);
  assert.deepEqual(s.apiKeys.brave, { set: true, input: "" });
  assert.equal(s.apiKeys.keenable.input, "k");
  assert.equal(s.switches.trafficCapture, true);
});

test("a dirty retention draft survives unrelated settings saves and syncs after its own save", () => {
  const loaded = reduce([{ type: "settingsLoaded", settings: { ...settings, traffic_retention_days: 7 } }]);
  const typed = reduce([{ type: "retentionChanged", value: "30" }], loaded);
  const other = reduce([{ type: "settingsLoaded", settings: { ...settings, traffic_retention_days: 7 } }], typed);
  assert.equal(other.trafficRetention, "30");
  const saved = reduce([{ type: "retentionSaved", days: 30 }], typed);
  assert.equal(saved.trafficRetention, "30");
  assert.equal(saved.retentionDirty, false);
  const reload = reduce([{ type: "settingsLoaded", settings: { ...settings, traffic_retention_days: 9 } }], saved);
  assert.equal(reload.trafficRetention, "9");
});

test("unsaved inputs survive the save of another setting and follow their own save", () => {
  const typed = reduce([
    { type: "settingsLoaded", settings },
    { type: "runtimeChanged", patch: { workers: "8" } },
    { type: "runtimeChanged", patch: { pythonInterpreter: "/opt/venv/bin/python" } },
    { type: "webSearchChanged", patch: { proxy: "socks5://draft:1080" } },
  ]);
  // Another setting is toggled: its response carries every stored value.
  const toggled = reduce([{ type: "settingsLoaded", settings: { ...settings, noa_compaction: true } }], typed);
  assert.equal(toggled.switches.noaCompaction, true);
  assert.deepEqual(toggled.runtime, { workers: "8", pythonInterpreter: "/opt/venv/bin/python" });
  assert.equal(toggled.webSearch.proxy, "socks5://draft:1080");

  // Saving one input stores that one only.
  const saved = reduce(
    [{ type: "settingsLoaded", saved: "webSearchProxy", settings: { ...settings, web_search_proxy: "__masked__" } }],
    toggled,
  );
  assert.equal(saved.webSearch.proxy, "__masked__");
  assert.equal(saved.runtime.workers, "8");
  const reloaded = reduce([{ type: "settingsLoaded", settings: { ...settings, web_search_proxy: "" } }], saved);
  assert.equal(reloaded.webSearch.proxy, "");
});

test("an unsaved global proxy edit survives settings changes until it is saved", () => {
  const typed = reduce([
    { type: "settingsLoaded", settings },
    { type: "globalProxyChanged", value: "socks5://draft:1080" },
  ]);
  assert.equal(reduce([{ type: "globalProxySynced", value: "__masked__" }], typed), typed);
  const reloaded = systemSettingsPageReducer(typed, {
    type: "settingsLoaded",
    settings: { ...settings, global_proxy: "__masked__", workers: 7 },
  });
  assert.equal(reloaded.globalProxy, "socks5://draft:1080");
  assert.equal(reloaded.runtime.workers, "7");
  // Clean or not, settingsLoaded never sets the draft: only the cache does.
  const clean = reduce([{ type: "globalProxySaved", value: "__masked__" }], reloaded);
  const stale = systemSettingsPageReducer(clean, {
    type: "settingsLoaded",
    settings: { ...settings, global_proxy: "" },
  });
  assert.equal(stale.globalProxy, "__masked__");
  assert.equal(reduce([{ type: "globalProxySynced", value: "" }], stale).globalProxy, "");
  const saved = reduce([{ type: "globalProxySaved", value: "__masked__" }], reloaded);
  assert.equal(saved.globalProxyDirty, false);
  assert.equal(saved.globalProxy, "__masked__");
});

test("showSandboxGlobalProxyWarning only warns when global proxy is set, sandbox is required, and upstream proxy is explicitly false", () => {
  const base = {
    ...settings,
    global_proxy: "__masked__",
    sandbox_mode: "required",
    egress_upstream_proxy_configured: false,
  };
  assert.equal(showSandboxGlobalProxyWarning(base, true), true);
  assert.equal(showSandboxGlobalProxyWarning(base, false), false);
  assert.equal(showSandboxGlobalProxyWarning({ ...base, global_proxy: "" }, true), false);
  assert.equal(showSandboxGlobalProxyWarning({ ...base, sandbox_mode: "off" }, true), false);
  assert.equal(showSandboxGlobalProxyWarning({ ...base, sandbox_mode: "" }, true), false);
  assert.equal(showSandboxGlobalProxyWarning({ ...base, egress_upstream_proxy_configured: true }, true), false);
  assert.equal(showSandboxGlobalProxyWarning({ ...base, egress_upstream_proxy_configured: null }, true), false);
  assert.equal(showSandboxGlobalProxyWarning({ ...base, egress_upstream_proxy_configured: undefined }, true), false);
  assert.equal(showSandboxGlobalProxyWarning(undefined, true), false);
});
