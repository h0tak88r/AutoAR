import { firstTokenDay } from "./token-chart.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("the daily chart counts today as one of the selected days", () => {
  const now = Date.parse("2026-01-03T00:30:00Z");
  assert.equal(firstTokenDay(7, now), "2025-12-28");
  assert.equal(firstTokenDay(30, now), "2025-12-05");
  assert.equal(firstTokenDay(90, now), "2025-10-06");
  assert.equal(firstTokenDay(180, now), "2025-07-08");
  assert.equal(firstTokenDay(365, now), "2025-01-04");
});

test("the daily chart advances at UTC midnight across leap days and daylight saving changes", () => {
  assert.equal(firstTokenDay(7, Date.parse("2024-03-05T23:59:59Z")), "2024-02-28");
  assert.equal(firstTokenDay(7, Date.parse("2024-03-06T00:00:00Z")), "2024-02-29");
  assert.equal(firstTokenDay(7, Date.parse("2026-11-02T00:30:00Z")), "2026-10-27");
});
