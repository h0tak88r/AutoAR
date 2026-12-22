import { dashboardPageReducer, initialDashboardPageState } from "./dashboard-page.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const live = { ...initialDashboardPageState.live, findings: [{ id: 1, severity: "high" }], pending: [{ id: 9 }] };
const system = { ...initialDashboardPageState.system, assetCounts: { domain: 3 } };

test("unchanged live and system polls keep the same state", () => {
  const s = [
    { type: "liveLoaded", live },
    { type: "systemLoaded", system },
  ].reduce(dashboardPageReducer, initialDashboardPageState);
  const again = [
    { type: "liveLoaded", live: structuredClone(live) },
    { type: "systemLoaded", system: structuredClone(system) },
  ].reduce(dashboardPageReducer, s);
  assert.equal(again, s);
});

test("a poll that changes one nested field updates it", () => {
  const s = dashboardPageReducer(initialDashboardPageState, { type: "liveLoaded", live });
  const next = structuredClone(live);
  next.findings[0].severity = "low";
  assert.equal(dashboardPageReducer(s, { type: "liveLoaded", live: next }).live.findings[0].severity, "low");
});

test("a profile refresh keeps the selected ID across renames and falls back to All when it disappears", () => {
  const refresh = (state, llmProfiles) =>
    dashboardPageReducer(state, { type: "systemLoaded", system: { ...system, llmProfiles } });
  const profile = { id: "2", name: "Beta" };
  const selected = dashboardPageReducer(refresh(initialDashboardPageState, [profile]), {
    type: "tokenViewChanged",
    patch: { tab: 2, version: "new", days: 7 },
  });
  const renamed = refresh(selected, [{ ...profile, name: "Renamed" }]);
  assert.equal(renamed.tokenView, selected.tokenView);
  const defaultBucket = dashboardPageReducer(selected, { type: "tokenViewChanged", patch: { tab: null } });
  assert.equal(refresh(defaultBucket, []).tokenView.tab, null);

  for (const profiles of [[], [{ id: "3", name: "Renamed" }]]) {
    const next = refresh(renamed, profiles);
    assert.deepEqual(next.tokenView, { tab: "all", version: "new", days: 7 });
    assert.deepEqual(next.system.llmProfiles, profiles);
    assert.equal(refresh(next, [profile]).tokenView.tab, "all");
  }
});
