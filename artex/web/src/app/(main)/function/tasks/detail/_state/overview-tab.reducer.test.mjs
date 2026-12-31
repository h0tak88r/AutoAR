import { initialOverviewTabState, overviewTabReducer } from "./overview-tab.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = initialOverviewTabState) => actions.reduce(overviewTabReducer, state);

const sampleCell = {
  surface: "https://api.example.com/v1/orders",
  risk_area: "idor_bola",
  actor: "user_a",
  state: "untested",
  updated_at: "2026-12-10T10:00:00Z",
};

const sampleReport = {
  task_mode: "coverage",
  coverage_profile: "web_api",
  coverage_risk_classes: ["idor_bola", "injection"],
  counts_by_state: { untested: 2, verified_clean: 1 },
  open_count: 2,
  total_count: 3,
  top_uncovered: [sampleCell],
};

test("frontier load and inline waive lifecycle updates report and clears editor", () => {
  const opened = reduce([
    { type: "frontierLoaded", frontier: sampleReport },
    { type: "frontierWaiveOpened", cell: sampleCell },
    { type: "frontierWaiveReasonChanged", reason: "deferred to next engagement" },
  ]);
  assert.equal(opened.data.frontier?.open_count, 2);
  assert.equal(opened.frontierWaive.cell?.risk_area, "idor_bola");
  assert.equal(opened.frontierWaive.reason, "deferred to next engagement");

  const updatedReport = {
    ...sampleReport,
    counts_by_state: { untested: 1, verified_clean: 1, waived: 1 },
    open_count: 1,
    top_uncovered: [],
  };
  const waived = reduce([{ type: "frontierWaived", frontier: updatedReport }], opened);
  assert.equal(waived.data.frontier?.open_count, 1);
  assert.equal(waived.frontierWaive.cell, null);
  assert.equal(waived.frontierWaive.reason, "");
});

test("opening a new waiver cell clears any prior frontierWaive error and closing resets state", () => {
  const failed = reduce([
    { type: "frontierWaiveOpened", cell: sampleCell },
    { type: "request/failed", key: "frontierWaive", error: "waiver reason is required" },
  ]);
  assert.equal(failed.requests.frontierWaive.error, "waiver reason is required");

  const reopened = reduce([{ type: "frontierWaiveOpened", cell: sampleCell }], failed);
  assert.equal(reopened.requests.frontierWaive.error, "");

  const closed = reduce([{ type: "frontierWaiveClosed" }], reopened);
  assert.equal(closed.frontierWaive.cell, null);
  assert.equal(closed.frontierWaive.reason, "");
});

test("scope form tracks optional port, clears it for non-port kinds, and resets on add", () => {
  const withPort = reduce([
    { type: "scopeFormChanged", patch: { kind: "subdomain", value: "api.example.com", port: "8443" } },
  ]);
  assert.deepEqual(withPort.scope.form, { kind: "subdomain", value: "api.example.com", port: "8443" });

  const switchedToCompany = reduce([{ type: "scopeFormChanged", patch: { kind: "company" } }], withPort);
  assert.equal(switchedToCompany.scope.form.port, "");

  const added = reduce([{ type: "scopeAdded" }], withPort);
  assert.deepEqual(added.scope.form, { kind: "subdomain", value: "", port: "" });
});
