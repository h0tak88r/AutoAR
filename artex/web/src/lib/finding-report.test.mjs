import { findingReportMarkdown } from "./finding-report.ts";
import assert from "node:assert/strict";
import test from "node:test";

const report = "## Evidence\n\n```http\nHTTP/1.1 200 OK\n```";

test("a displayed or copied HTTP excerpt keeps the finding's linked traffic context", () => {
  const unbound = findingReportMarkdown({ report, traffic_count: 0 });
  assert.match(unbound, /No linked traffic/);
  assert.doesNotMatch(unbound, /See linked traffic/);
  assert.ok(unbound.endsWith(report));

  const bound = findingReportMarkdown({ report, traffic_count: 2 });
  assert.match(bound, /Traffic evidence: 2/);
  assert.match(bound, /See linked traffic/);
  assert.ok(bound.endsWith(report));

  const unknown = findingReportMarkdown({ report });
  assert.doesNotMatch(unknown, /See linked traffic/);
  assert.doesNotMatch(unknown, /No linked traffic|Traffic evidence: 0/);
  assert.ok(unknown.endsWith(report));
});

test("an absent or blank report stays empty even when traffic is linked", () => {
  for (const report of [undefined, "", "  \n"]) {
    assert.equal(findingReportMarkdown({ report, traffic_count: 1 }), "");
  }
});
