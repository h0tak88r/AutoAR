import { sendInOrder } from "./in-order.ts";
import assert from "node:assert/strict";
import test from "node:test";
import { setTimeout as sleep } from "node:timers/promises";

test("letters keep their order while a request is slow", async () => {
  const got = [];
  const slow = [150, 60, 0];
  const add = sendInOrder(async (part) => {
    await sleep(slow.shift() ?? 0);
    got.push(...part);
  }, assert.fail);
  for (const letter of "typed by a person") {
    add(letter);
    await sleep(15);
  }
  await sleep(300);
  assert.equal(got.join(""), "typed by a person");
});

test("a part is never larger than the server takes, and a failed one does not stop the rest", async () => {
  const sizes = [];
  const errors = [];
  const add = sendInOrder(
    async (part) => {
      sizes.push(part.length);
      if (sizes.length === 1) throw new Error("409");
    },
    (e) => errors.push(e.message),
  );
  for (let i = 0; i < 450; i++) add(i);
  await sleep(80);
  assert.deepEqual(sizes, [200, 200, 50]);
  assert.deepEqual(errors, ["409"]);
});
