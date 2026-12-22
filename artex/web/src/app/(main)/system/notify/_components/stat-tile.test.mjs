import { formatBacklog } from "./stat-tile.tsx";
import assert from "node:assert/strict";
import test from "node:test";

test("formatBacklog picks seconds, minutes or hours by magnitude", () => {
  assert.equal(formatBacklog(42_000), "42s");
  assert.equal(formatBacklog(5 * 60_000), "5min");
  assert.equal(formatBacklog(90 * 60_000), "1.5h");
});

test("formatBacklog moves to minutes when the seconds round up to 60", () => {
  assert.equal(formatBacklog(59_499), "59s");
  assert.equal(formatBacklog(59_500), "1min");
  assert.equal(formatBacklog(59_999), "1min");
});

test("formatBacklog moves to hours when the minutes round up to 60", () => {
  assert.equal(formatBacklog(59 * 60_000 + 29_999), "59min");
  assert.equal(formatBacklog(59 * 60_000 + 30_000), "1.0h");
  assert.equal(formatBacklog(3_599_999), "1.0h");
});
