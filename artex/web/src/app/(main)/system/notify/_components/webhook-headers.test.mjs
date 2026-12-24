import { parseKV } from "./channel-fields.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("webhook headers keep empty values and split only at the first equals sign", () => {
  const { headers } = parseKV(" X-First = abc== \r\n\r\nX-Empty=\nX-Other=a:b");
  assert.deepEqual({ ...headers }, { "X-First": "abc==", "X-Empty": "", "X-Other": "a:b" });
});

test("a blank field clears webhook headers", () => {
  assert.deepEqual(Object.entries(parseKV(" \n\t").headers), []);
});

test("a malformed webhook header reports only its line number instead of returning a partial set", () => {
  for (const line of ["X-Region: west", "X-Region: west==", "=west", "Bad Name=west"]) {
    assert.deepEqual(parseKV(`X-First=ok\r\n\r\n${line}\nX-Last=ok`), { invalidLine: 3 });
  }
});
