import { parseIDs } from "./channel-fields.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("parseIDs reads ids separated by commas or whitespace", () => {
  assert.deepEqual(parseIDs("1, 2 3\n4"), [1, 2, 3, 4]);
});

test("parseIDs refuses a list that holds anything but ids", () => {
  assert.equal(parseIDs("12;13"), null);
  assert.equal(parseIDs("#12"), null);
  assert.equal(parseIDs("12, abc"), null);
});

test("parseIDs takes an empty field as no restriction and only positive whole numbers as ids", () => {
  assert.deepEqual(parseIDs(""), []);
  assert.deepEqual(parseIDs(" , "), []);
  for (const text of ["0", "-1", "1.5", "1e3", "0x10", "9007199254740993"]) assert.equal(parseIDs(text), null, text);
});
