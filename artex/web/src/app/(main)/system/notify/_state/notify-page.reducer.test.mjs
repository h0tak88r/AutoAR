import { initNotifyPageState, notifyPageReducer } from "./notify-page.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const form = (kind) => ({
  name: "",
  kind,
  mode: "realtime",
  enabled: true,
  ratePerMin: "",
  config: {},
  minSeverity: "",
  includeText: "",
  excludeText: "",
  taskIDsText: "",
  assetIDsText: "",
  onStatusChange: false,
});
const initial = initNotifyPageState(form("dingtalk"));
const reduce = (actions, state = initial) => actions.reduce(notifyPageReducer, state);

const meta = { enabled: false, public_base_url: "https://x", digest_interval_min: "15", kinds: [], stats: {} };

const globalsLoaded = {
  type: "globalsLoaded",
  meta,
  settings: { notify_summary_max_runes: 0, notify_assets_max_shown: 3 },
};

test("the global form waits for both reads and can recover from a failed load", () => {
  const edit = { type: "globalsChanged", patch: { baseURL: "typed" } };
  const partial = initial;
  assert.equal(partial.globalLoad, "loading");
  assert.equal(reduce([edit], partial), partial);
  const failed = reduce([{ type: "globalsLoadFailed" }], partial);
  assert.equal(failed.globalLoad, "failed");
  assert.equal(reduce([edit], failed), failed);
  const ready = reduce([{ type: "globalsRetried" }, globalsLoaded], failed);
  assert.equal(ready.globalLoad, "ready");
  assert.deepEqual(ready.globals, { baseURL: "https://x", digestMin: "15", summaryMax: "0", assetsMax: "3" });
});

test("fresh reads recover a failed load without a separate retry action", () => {
  const failed = reduce([{ type: "globalsLoadFailed" }]);
  const ready = reduce([globalsLoaded], failed);
  assert.equal(ready.globalLoad, "ready");
  assert.equal(ready.globals.baseURL, "https://x");
});

test("late initial reads preserve unsaved global edits", () => {
  const draft = { baseURL: "", digestMin: "9", summaryMax: "92", assetsMax: "0" };
  const edited = reduce([globalsLoaded, { type: "globalsChanged", patch: draft }]);
  const refreshed = reduce([globalsLoaded, { type: "globalsLoadFailed" }], edited);
  assert.deepEqual(refreshed.globals, draft);
  assert.equal(refreshed.globalLoad, "ready");
});

test("a save uses the values normalized by the server, including zero", () => {
  const loaded = reduce([globalsLoaded]);
  const settings = { notify_public_base_url: "", notify_digest_interval_min: 7, notify_assets_max_shown: 0 };
  const saved = reduce([{ type: "globalsSaved", settings }], loaded);
  assert.deepEqual(saved.globals, { baseURL: "", digestMin: "7", summaryMax: "0", assetsMax: "0" });
});

test("config fields merge into the form config", () => {
  const s = reduce([
    { type: "formConfigChanged", key: "a", value: 1 },
    { type: "formConfigChanged", key: "b", value: true },
  ]);
  assert.deepEqual(s.editor.form.config, { a: 1, b: true });
});
