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
