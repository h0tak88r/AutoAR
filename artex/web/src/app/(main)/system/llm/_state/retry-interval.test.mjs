import { humanMs } from "./retry-interval.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("humanMs leaves an empty or invalid interval blank", () => {
  assert.equal(humanMs(0), "");
  assert.equal(humanMs(-1), "");
  assert.equal(humanMs(Number.NaN), "");
});

test("humanMs picks milliseconds, seconds or minutes by magnitude", () => {
  assert.equal(humanMs(500), "500ms");
  assert.equal(humanMs(999), "999ms");
  assert.equal(humanMs(1000), "1s");
  assert.equal(humanMs(1500), "1.5s");
  assert.equal(humanMs(59_990), "59.99s");
  assert.equal(humanMs(60_000), "1min");
  assert.equal(humanMs(90_000), "1.5min");
});

test("humanMs moves to minutes when the seconds round up to 60", () => {
  assert.equal(humanMs(59_994), "59.99s");
  assert.equal(humanMs(59_996), "1min");
  assert.equal(humanMs(59_999), "1min");
});
